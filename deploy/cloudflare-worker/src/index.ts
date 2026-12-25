// Free-tier Cloudflare Worker + SQLite Durable Object signaling & optional blind E2EE relay.
// Uses WebSocket Hibernation API (20:1 incoming WS billing ratio, zero idle duration cost).

export interface Env {
  SIGNAL_ROOM: DurableObjectNamespace;
  ENABLE_RELAY?: string;
  ALLOWED_ORIGINS?: string;
}

interface PeerAttachment {
  role: "host" | "client";
  peerId: string;
  roomId: string;
  authId: string;
  sessionId: string;
  nonce: string;
  authed: boolean;
}

const ROOM_RE = /^[A-Za-z0-9_-]{8,128}$/;
const MAX_SIGNALS_PER_MINUTE = 300;
const MAX_RELAY_BYTES_PER_MINUTE = 64 * 1024 * 1024;

function timingSafeEqualStr(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ba = enc.encode(a);
  const bb = enc.encode(b);
  if (ba.byteLength !== bb.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < ba.byteLength; i++) diff |= ba[i]! ^ bb[i]!;
  return diff === 0;
}

async function hmacBase64Url(secret: string, message: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
  let bin = "";
  for (const b of sig) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomBase64Url(bytes = 24): string {
  const buf = crypto.getRandomValues(new Uint8Array(bytes));
  let bin = "";
  for (const b of buf) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export class SignalRoom implements DurableObject {
  private readonly ctx: DurableObjectState;
  private readonly env: Env;
  private pinnedAuthId: string | null = null;
  private signalWindowStart = 0;
  private signalCount = 0;
  private relayWindowStart = 0;
  private relayBytes = 0;

  constructor(ctx: DurableObjectState, env: Env) {
    this.ctx = ctx;
    this.env = env;
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  async fetch(request: Request): Promise<Response> {
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("Expected WebSocket", { status: 426 });
    }
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    const nonce = randomBase64Url(24);
    const attachment: PeerAttachment = {
      role: "client",
      peerId: "",
      roomId: "",
      authId: "",
      sessionId: "",
      nonce,
      authed: false,
    };
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment(attachment);
    server.send(JSON.stringify({ type: "challenge", nonce, serverTime: Date.now() }));
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws: WebSocket, rawMsg: string | ArrayBuffer): Promise<void> {
    if (typeof rawMsg !== "string" || rawMsg.length > 131_072) {
      ws.close(4002, "INVALID_FRAME");
      return;
    }
    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(rawMsg) as Record<string, unknown>;
    } catch {
      ws.close(4002, "INVALID_FRAME");
      return;
    }
    const att = ws.deserializeAttachment() as PeerAttachment;
    if (msg["type"] === "ping") {
      ws.send(JSON.stringify({ type: "pong", ts: msg["ts"], serverTime: Date.now() }));
      return;
    }

    if (!att.authed) {
      if (msg["type"] !== "auth") {
        ws.close(4003, "AUTH_REQUIRED");
        return;
      }
      const roomId = String(msg["roomId"] ?? "");
      const role = msg["role"];
      const peerId = String(msg["peerId"] ?? "");
      const authId = String(msg["authId"] ?? "");
      const mac = String(msg["mac"] ?? "");
      if (!ROOM_RE.test(roomId) || (role !== "host" && role !== "client") || !peerId || authId.length < 32) {
        ws.close(4002, "INVALID_FRAME");
        return;
      }
      const expected = await hmacBase64Url(authId, `${role}|${roomId}|${peerId}|${att.nonce}`);
      if (!timingSafeEqualStr(expected, mac)) {
        ws.close(4003, "AUTH_FAILED");
        return;
      }
      if (this.pinnedAuthId === null) {
        this.pinnedAuthId = authId;
      } else if (!timingSafeEqualStr(this.pinnedAuthId, authId)) {
        ws.close(4003, "AUTH_FAILED");
        return;
      }

      const sockets = this.ctx.getWebSockets();
      let otherWs: WebSocket | null = null;
      let otherAtt: PeerAttachment | null = null;
      for (const s of sockets) {
        if (s === ws) continue;
        const sa = s.deserializeAttachment() as PeerAttachment;
        if (!sa.authed) continue;
        if (sa.role === role) {
          ws.close(4009, "ROLE_OCCUPIED");
          return;
        }
        otherWs = s;
        otherAtt = sa;
      }

      att.roomId = roomId;
      att.role = role;
      att.peerId = peerId;
      att.authId = authId;
      att.sessionId = randomBase64Url(12);
      att.authed = true;
      ws.serializeAttachment(att);

      const relayEnabled = this.env.ENABLE_RELAY !== "false";
      ws.send(
        JSON.stringify({
          type: "welcome",
          sessionId: att.sessionId,
          peerId: otherAtt ? otherAtt.peerId : null,
          peerPresent: otherAtt !== null,
          relayEnabled,
          serverTime: Date.now(),
        }),
      );
      if (otherWs) {
        otherWs.send(JSON.stringify({ type: "peer-joined", role: att.role, peerId: att.peerId }));
      }
      return;
    }

    const sockets = this.ctx.getWebSockets();
    const other = sockets.find((s) => s !== ws && (s.deserializeAttachment() as PeerAttachment).authed);
    const now = Date.now();
    if (msg["type"] === "signal" && other) {
      if (now - this.signalWindowStart >= 60_000) {
        this.signalWindowStart = now;
        this.signalCount = 0;
      }
      if (++this.signalCount > MAX_SIGNALS_PER_MINUTE) {
        ws.close(4029, "RATE_LIMITED");
        return;
      }
      const otherAtt = other.deserializeAttachment() as PeerAttachment;
      if (otherAtt.peerId === msg["to"]) {
        other.send(
          JSON.stringify({
            type: "signal",
            from: att.peerId,
            signalType: msg["signalType"],
            payload: msg["payload"],
          }),
        );
      }
      return;
    }
    if (msg["type"] === "relay") {
      if (this.env.ENABLE_RELAY === "false") {
        ws.close(4005, "RELAY_DISABLED");
        return;
      }
      if (other && typeof msg["data"] === "string") {
        if (now - this.relayWindowStart >= 60_000) {
          this.relayWindowStart = now;
          this.relayBytes = 0;
        }
        this.relayBytes += msg["data"].length;
        if (this.relayBytes > MAX_RELAY_BYTES_PER_MINUTE) {
          ws.close(4029, "RATE_LIMITED");
          return;
        }
        other.send(JSON.stringify({ type: "relay", from: att.peerId, data: msg["data"] }));
      }
    }
  }

  async webSocketClose(ws: WebSocket): Promise<void> {
    const att = ws.deserializeAttachment() as PeerAttachment;
    if (!att.authed) return;
    const sockets = this.ctx.getWebSockets();
    let remaining = 0;
    for (const s of sockets) {
      if (s === ws) continue;
      const sa = s.deserializeAttachment() as PeerAttachment;
      if (!sa.authed) continue;
      remaining++;
      s.send(JSON.stringify({ type: "peer-left", role: att.role, peerId: att.peerId }));
    }
    if (remaining === 0) this.pinnedAuthId = null;
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/healthz" || url.pathname === "/readyz") {
      return Response.json({
        ok: true,
        relayEnabled: env.ENABLE_RELAY !== "false",
        serverTime: Date.now(),
      });
    }
    if (url.pathname !== "/ws") {
      return new Response("Not Found", { status: 404 });
    }
    const origin = request.headers.get("Origin");
    if (origin) {
      const allowed = (env.ALLOWED_ORIGINS ?? "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      if (!allowed.includes(origin)) {
        return new Response("Forbidden", { status: 403 });
      }
    }
    const roomParam = url.searchParams.get("room") ?? "default-room";
    const id = env.SIGNAL_ROOM.idFromName(roomParam);
    return env.SIGNAL_ROOM.get(id).fetch(request);
  },
};
