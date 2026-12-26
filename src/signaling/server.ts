import { randomBytes } from "node:crypto";
import { createServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http";
import { WebSocket, WebSocketServer } from "ws";
import { DEFAULT_LIMITS, DEFAULT_SIGNAL_PATH, DEFAULT_SIGNAL_PORT, safeEqualUtf8 } from "../config.js";
import { errorMessage, log } from "../logging.js";
import {
  parseClientSignalFrame,
  type PeerRole,
  type ServerSignalFrame,
} from "../protocol/signal-types.js";
import { computeSignalAuthMac } from "../security/pairing.js";

export interface SignalServerOptions {
  readonly port?: number | undefined;
  readonly host?: string | undefined;
  readonly path?: string | undefined;
  readonly enableRelay?: boolean | undefined;
  readonly allowedOrigins?: readonly string[] | undefined;
  readonly maxRooms?: number | undefined;
  readonly maxConnectionsPerIp?: number | undefined;
  readonly maxSignalsPerMinute?: number | undefined;
  readonly maxRelayBytesPerMinute?: number | undefined;
  readonly authTimeoutMs?: number | undefined;
  readonly heartbeatIntervalMs?: number | undefined;
  readonly emptyRoomTtlMs?: number | undefined;
  readonly maxPayloadBytes?: number | undefined;
}

interface AuthedPeer {
  readonly ws: WebSocket;
  readonly sessionId: string;
  readonly roomId: string;
  readonly role: PeerRole;
  readonly peerId: string;
  readonly ip: string;
  isAlive: boolean;
  signalWindowStart: number;
  signalCount: number;
  relayWindowStart: number;
  relayBytes: number;
}

interface RoomState {
  readonly roomId: string;
  readonly authId: string;
  host: AuthedPeer | null;
  client: AuthedPeer | null;
  evictTimer: NodeJS.Timeout | null;
}

export interface SignalServerHandle {
  readonly httpServer: HttpServer;
  readonly wss: WebSocketServer;
  readonly port: number;
  readonly url: string;
  getStats(): { rooms: number; connections: number; relayEnabled: boolean };
  close(): Promise<void>;
}

function sendFrame(ws: WebSocket, frame: ServerSignalFrame): void {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(frame));
  }
}

function sendErrorAndClose(ws: WebSocket, code: string, message: string, closeCode = 4000): void {
  if (ws.readyState === WebSocket.OPEN) {
    sendFrame(ws, { type: "error", code, message });
    ws.close(closeCode, code);
  }
}

function getClientIp(req: IncomingMessage): string {
  // Do not trust X-Forwarded-For blindly; operators behind a proxy should enforce IP limits there.
  return req.socket.remoteAddress ?? "unknown";
}

function isOriginAllowed(origin: string | undefined, allowedOrigins: ReadonlySet<string> | null): boolean {
  // Non-browser CLI/Node clients omit Origin. Reject browser origins unless explicitly allowlisted.
  if (!origin) return true;
  if (!allowedOrigins) return false;
  return allowedOrigins.has(origin);
}

export async function createSignalServer(opts: SignalServerOptions = {}): Promise<SignalServerHandle> {
  const host = opts.host ?? "127.0.0.1";
  const path = opts.path ?? DEFAULT_SIGNAL_PATH;
  const requestedPort = opts.port ?? DEFAULT_SIGNAL_PORT;
  const enableRelay = Boolean(opts.enableRelay);
  const allowedOrigins =
    opts.allowedOrigins && opts.allowedOrigins.length > 0 ? new Set(opts.allowedOrigins) : null;
  const maxRooms = opts.maxRooms ?? 1024;
  const maxConnectionsPerIp = opts.maxConnectionsPerIp ?? 32;
  const maxSignalsPerMinute = opts.maxSignalsPerMinute ?? 300;
  const maxRelayBytesPerMinute = opts.maxRelayBytesPerMinute ?? 64 * 1024 * 1024;
  const authTimeoutMs = opts.authTimeoutMs ?? DEFAULT_LIMITS.signalAuthTimeoutMs;
  const heartbeatIntervalMs = opts.heartbeatIntervalMs ?? 20_000;
  const emptyRoomTtlMs = opts.emptyRoomTtlMs ?? 60_000;
  const maxPayloadBytes =
    opts.maxPayloadBytes ??
    (enableRelay ? DEFAULT_LIMITS.relayMaxPayloadBytes : DEFAULT_LIMITS.signalMaxPayloadBytes);

  const rooms = new Map<string, RoomState>();
  const ipCounts = new Map<string, number>();
  const allSockets = new Set<WebSocket>();
  let totalAuthed = 0;

  const httpServer = createServer((req: IncomingMessage, res: ServerResponse) => {
    let reqUrl: URL;
    try {
      reqUrl = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
    } catch {
      res.writeHead(400, { "content-type": "text/plain" });
      res.end("Bad Request");
      return;
    }
    if (req.method === "GET" && (reqUrl.pathname === "/healthz" || reqUrl.pathname === "/readyz")) {
      const body = JSON.stringify({
        ok: true,
        rooms: rooms.size,
        connections: totalAuthed,
        relayEnabled: enableRelay,
        serverTime: Date.now(),
      });
      res.writeHead(200, {
        "content-type": "application/json",
        "cache-control": "no-store",
      });
      res.end(body);
      return;
    }
    res.writeHead(404, { "content-type": "text/plain" });
    res.end("Not Found");
  });

  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: maxPayloadBytes,
    perMessageDeflate: false, // Prevents BREACH/CRIME-style compression side channels and zip bombs.
  });

  const cleanupPeer = (peer: AuthedPeer): void => {
    const room = rooms.get(peer.roomId);
    if (!room) return;
    if (peer.role === "host" && room.host === peer) room.host = null;
    if (peer.role === "client" && room.client === peer) room.client = null;
    const other = peer.role === "host" ? room.client : room.host;
    if (other) {
      sendFrame(other.ws, { type: "peer-left", role: peer.role, peerId: peer.peerId });
    }
    if (!room.host && !room.client && !room.evictTimer) {
      room.evictTimer = setTimeout(() => {
        if (!room.host && !room.client) {
          rooms.delete(room.roomId);
        }
      }, emptyRoomTtlMs);
      room.evictTimer.unref?.();
    }
  };

  httpServer.on("upgrade", (req, socket, head) => {
    let reqUrl: URL;
    try {
      reqUrl = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
    } catch {
      socket.write("HTTP/1.1 400 Bad Request\r\n\r\n");
      socket.destroy();
      return;
    }
    if (reqUrl.pathname !== path) {
      socket.write("HTTP/1.1 404 Not Found\r\n\r\n");
      socket.destroy();
      return;
    }
    if (!isOriginAllowed(req.headers.origin, allowedOrigins)) {
      log("warn", "signal-server", "Rejected WS upgrade with disallowed Origin", {
        origin: req.headers.origin ?? "",
      });
      socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
      socket.destroy();
      return;
    }
    const ip = getClientIp(req);
    const currentIpCount = ipCounts.get(ip) ?? 0;
    if (currentIpCount >= maxConnectionsPerIp) {
      socket.write("HTTP/1.1 429 Too Many Requests\r\n\r\n");
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit("connection", ws, req);
    });
  });

  wss.on("connection", (ws, req) => {
    const ip = getClientIp(req);
    ipCounts.set(ip, (ipCounts.get(ip) ?? 0) + 1);
    allSockets.add(ws);

    const serverNonce = randomBytes(24).toString("base64url");
    let peer: AuthedPeer | null = null;
    let isAlive = true;
    (ws as WebSocket & { __alAlive?: boolean }).__alAlive = true;

    const authTimer = setTimeout(() => {
      if (!peer) {
        sendErrorAndClose(ws, "AUTH_TIMEOUT", "Authentication timed out.", 4001);
      }
    }, authTimeoutMs);
    authTimer.unref?.();

    ws.on("pong", () => {
      isAlive = true;
      (ws as WebSocket & { __alAlive?: boolean }).__alAlive = true;
      if (peer) peer.isAlive = true;
    });

    sendFrame(ws, { type: "challenge", nonce: serverNonce, serverTime: Date.now() });

    ws.on("message", (data, isBinary) => {
      if (isBinary) {
        sendErrorAndClose(ws, "INVALID_FRAME", "Binary signaling frames are not allowed.", 4002);
        return;
      }
      const raw = typeof data === "string" ? data : data.toString("utf8");
      const frame = parseClientSignalFrame(raw);
      if (!frame) {
        sendErrorAndClose(ws, "INVALID_FRAME", "Malformed signaling frame.", 4002);
        return;
      }

      if (frame.type === "ping") {
        sendFrame(ws, { type: "pong", ts: frame.ts, serverTime: Date.now() });
        return;
      }

      if (!peer) {
        if (frame.type !== "auth") {
          sendErrorAndClose(ws, "AUTH_REQUIRED", "First frame must be auth.", 4003);
          return;
        }
        const expectedMac = computeSignalAuthMac(
          frame.authId,
          frame.role,
          frame.roomId,
          frame.peerId,
          serverNonce,
        );
        if (!safeEqualUtf8(expectedMac, frame.mac)) {
          sendErrorAndClose(ws, "AUTH_FAILED", "Invalid challenge-response MAC.", 4003);
          return;
        }

        let room = rooms.get(frame.roomId);
        if (!room) {
          if (rooms.size >= maxRooms) {
            sendErrorAndClose(ws, "CAPACITY_FULL", "Signaling server room limit reached.", 4008);
            return;
          }
          room = {
            roomId: frame.roomId,
            authId: frame.authId,
            host: null,
            client: null,
            evictTimer: null,
          };
          rooms.set(frame.roomId, room);
        } else if (!safeEqualUtf8(room.authId, frame.authId)) {
          sendErrorAndClose(ws, "AUTH_FAILED", "Room auth verifier mismatch.", 4003);
          return;
        }

        if (room.evictTimer) {
          clearTimeout(room.evictTimer);
          room.evictTimer = null;
        }

        const existing = frame.role === "host" ? room.host : room.client;
        if (existing) {
          // Reject hijacking active slots until old socket closes cleanly.
          sendErrorAndClose(ws, "ROLE_OCCUPIED", `Role "${frame.role}" is already occupied.`, 4009);
          return;
        }

        const now = Date.now();
        peer = {
          ws,
          sessionId: randomBytes(12).toString("base64url"),
          roomId: frame.roomId,
          role: frame.role,
          peerId: frame.peerId,
          ip,
          isAlive,
          signalWindowStart: now,
          signalCount: 0,
          relayWindowStart: now,
          relayBytes: 0,
        };
        if (frame.role === "host") room.host = peer;
        else room.client = peer;
        totalAuthed++;
        clearTimeout(authTimer);

        const other = frame.role === "host" ? room.client : room.host;
        sendFrame(ws, {
          type: "welcome",
          sessionId: peer.sessionId,
          peerId: other ? other.peerId : null,
          peerPresent: other !== null,
          relayEnabled: enableRelay,
          serverTime: Date.now(),
        });
        if (other) {
          sendFrame(other.ws, { type: "peer-joined", role: peer.role, peerId: peer.peerId });
        }
        return;
      }

      if (frame.type === "auth") {
        sendErrorAndClose(ws, "ALREADY_AUTHED", "Duplicate auth frame.", 4002);
        return;
      }

      const room = rooms.get(peer.roomId);
      if (!room) {
        sendErrorAndClose(ws, "ROOM_CLOSED", "Room no longer exists.", 4004);
        return;
      }
      const other = peer.role === "host" ? room.client : room.host;
      const now = Date.now();

      if (frame.type === "signal") {
        if (now - peer.signalWindowStart >= 60_000) {
          peer.signalWindowStart = now;
          peer.signalCount = 0;
        }
        peer.signalCount++;
        if (peer.signalCount > maxSignalsPerMinute) {
          sendErrorAndClose(ws, "RATE_LIMITED", "Signal rate limit exceeded.", 4029);
          return;
        }
        if (other && other.peerId === frame.to) {
          sendFrame(other.ws, {
            type: "signal",
            from: peer.peerId,
            signalType: frame.signalType,
            payload: frame.payload,
          });
        }
        return;
      }

      if (frame.type === "relay") {
        if (!enableRelay) {
          sendErrorAndClose(ws, "RELAY_DISABLED", "Blind relay is disabled on this server.", 4005);
          return;
        }
        if (now - peer.relayWindowStart >= 60_000) {
          peer.relayWindowStart = now;
          peer.relayBytes = 0;
        }
        peer.relayBytes += frame.data.length;
        if (peer.relayBytes > maxRelayBytesPerMinute) {
          sendErrorAndClose(ws, "RATE_LIMITED", "Relay bandwidth rate limit exceeded.", 4029);
          return;
        }
        if (other) {
          sendFrame(other.ws, {
            type: "relay",
            from: peer.peerId,
            data: frame.data,
          });
        }
      }
    });

    ws.on("close", () => {
      clearTimeout(authTimer);
      allSockets.delete(ws);
      const count = (ipCounts.get(ip) ?? 1) - 1;
      if (count <= 0) ipCounts.delete(ip);
      else ipCounts.set(ip, count);
      if (peer) {
        totalAuthed = Math.max(0, totalAuthed - 1);
        cleanupPeer(peer);
      }
    });

    ws.on("error", (err) => {
      log("debug", "signal-server", "WebSocket error", { err: errorMessage(err) });
    });
  });

  const heartbeat = setInterval(() => {
    for (const ws of allSockets) {
      const peerAlive = (ws as WebSocket & { __alAlive?: boolean }).__alAlive;
      if (peerAlive === false) {
        ws.terminate();
        continue;
      }
      (ws as WebSocket & { __alAlive?: boolean }).__alAlive = false;
      try {
        ws.ping();
      } catch {
        ws.terminate();
      }
    }
  }, heartbeatIntervalMs);
  heartbeat.unref?.();

  await new Promise<void>((resolve, reject) => {
    httpServer.once("error", reject);
    httpServer.listen(requestedPort, host, () => {
      httpServer.off("error", reject);
      resolve();
    });
  });

  const addr = httpServer.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : requestedPort;
  const hostForUrl = host.includes(":") ? `[${host}]` : host;
  const url = `ws://${hostForUrl}:${actualPort}${path}`;

  return {
    httpServer,
    wss,
    port: actualPort,
    url,
    getStats() {
      return { rooms: rooms.size, connections: totalAuthed, relayEnabled: enableRelay };
    },
    async close() {
      clearInterval(heartbeat);
      for (const room of rooms.values()) {
        if (room.evictTimer) clearTimeout(room.evictTimer);
      }
      for (const ws of allSockets) {
        try {
          ws.close(1001, "SERVER_SHUTDOWN");
        } catch {
          ws.terminate();
        }
      }
      await new Promise<void>((resolve) => {
        const force = setTimeout(() => {
          for (const ws of allSockets) ws.terminate();
          resolve();
        }, 1500);
        force.unref?.();
        wss.close(() => {
          httpServer.close(() => {
            clearTimeout(force);
            resolve();
          });
        });
      });
      rooms.clear();
      ipCounts.clear();
    },
  };
}
