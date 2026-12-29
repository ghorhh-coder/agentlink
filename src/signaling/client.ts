import { EventEmitter } from "node:events";
import WebSocket from "ws";
import { validateSignalUrl } from "../config.js";
import { errorMessage, log } from "../logging.js";
import {
  parseServerSignalFrame,
  type ClientSignalFrame,
  type PeerRole,
} from "../protocol/signal-types.js";
import { computeSignalAuthMac } from "../security/pairing.js";

export interface SignalClientOptions {
  readonly url: string;
  readonly roomId: string;
  readonly role: PeerRole;
  readonly peerId: string;
  readonly authId: string;
  readonly allowInsecureWs?: boolean | undefined;
  readonly pingIntervalMs?: number | undefined;
  readonly reconnectBaseMs?: number | undefined;
  readonly reconnectMaxMs?: number | undefined;
  readonly maxReconnectAttempts?: number | undefined;
}

export interface WelcomeInfo {
  readonly sessionId: string;
  readonly peerId: string | null;
  readonly peerPresent: boolean;
  readonly relayEnabled: boolean;
  readonly serverTime: number;
  readonly clockSkewMs: number;
}

export class AgentLinkSignalClient extends EventEmitter {
  private readonly opts: SignalClientOptions;
  private readonly validatedUrl: URL;
  private ws: WebSocket | null = null;
  private pingTimer: NodeJS.Timeout | null = null;
  private reconnectTimer: NodeJS.Timeout | null = null;
  private closed = false;
  private authed = false;
  private reconnectAttempt = 0;
  private activePeerId: string | null = null;
  private relayEnabled = false;
  private clockSkewMs = 0;

  constructor(opts: SignalClientOptions) {
    super();
    this.opts = opts;
    this.validatedUrl = validateSignalUrl(opts.url, opts.allowInsecureWs);
  }

  public get peerId(): string {
    return this.opts.peerId;
  }

  public get remotePeerId(): string | null {
    return this.activePeerId;
  }

  public get isRelayEnabled(): boolean {
    return this.relayEnabled;
  }

  public get estimatedClockSkewMs(): number {
    return this.clockSkewMs;
  }

  public get isAuthenticated(): boolean {
    return this.authed && this.ws !== null && this.ws.readyState === WebSocket.OPEN;
  }

  public async connect(): Promise<WelcomeInfo> {
    this.closed = false;
    return this.openOnce(true);
  }

  private openOnce(isInitial: boolean): Promise<WelcomeInfo> {
    return new Promise<WelcomeInfo>((resolve, reject) => {
      let settled = false;
      const ws = new WebSocket(this.validatedUrl, {
        perMessageDeflate: false,
      });
      this.ws = ws;
      this.authed = false;

      const fail = (err: Error): void => {
        if (isInitial && !settled) {
          settled = true;
          reject(err);
        } else {
          this.emit("error", err);
        }
      };

      ws.on("message", (data, isBinary) => {
        if (isBinary) {
          ws.close(1002, "UNEXPECTED_BINARY");
          return;
        }
        const raw = typeof data === "string" ? data : data.toString("utf8");
        const frame = parseServerSignalFrame(raw);
        if (!frame) {
          log("warn", "signal-client", "Dropped malformed server frame");
          return;
        }

        switch (frame.type) {
          case "challenge": {
            const skew = Date.now() - frame.serverTime;
            this.clockSkewMs = skew;
            const mac = computeSignalAuthMac(
              this.opts.authId,
              this.opts.role,
              this.opts.roomId,
              this.opts.peerId,
              frame.nonce,
            );
            this.sendRaw({
              type: "auth",
              roomId: this.opts.roomId,
              role: this.opts.role,
              peerId: this.opts.peerId,
              authId: this.opts.authId,
              mac,
            });
            break;
          }
          case "welcome": {
            this.authed = true;
            this.reconnectAttempt = 0;
            this.activePeerId = frame.peerId;
            this.relayEnabled = frame.relayEnabled;
            this.clockSkewMs = Date.now() - frame.serverTime;
            this.startHeartbeat();
            const info: WelcomeInfo = {
              sessionId: frame.sessionId,
              peerId: frame.peerId,
              peerPresent: frame.peerPresent,
              relayEnabled: frame.relayEnabled,
              serverTime: frame.serverTime,
              clockSkewMs: this.clockSkewMs,
            };
            if (isInitial && !settled) {
              settled = true;
              resolve(info);
            }
            this.emit("welcome", info);
            break;
          }
          case "peer-joined":
            this.activePeerId = frame.peerId;
            this.emit("peer-joined", frame.peerId, frame.role);
            break;
          case "peer-left":
            if (this.activePeerId === frame.peerId) {
              this.activePeerId = null;
            }
            this.emit("peer-left", frame.peerId, frame.role);
            break;
          case "signal":
            this.emit("signal", frame.from, frame.signalType, frame.payload);
            break;
          case "relay":
            this.emit("relay", frame.from, frame.data);
            break;
          case "pong":
            this.clockSkewMs = Date.now() - frame.serverTime;
            break;
          case "error": {
            const err = new Error(`Signaling error [${frame.code}]: ${frame.message}`);
            // Never auto-retry fatal auth or occupation errors.
            if (
              frame.code === "AUTH_FAILED" ||
              frame.code === "ROLE_OCCUPIED" ||
              frame.code === "AUTH_REQUIRED"
            ) {
              this.closed = true;
            }
            fail(err);
            break;
          }
        }
      });

      ws.on("error", (err) => {
        if (isInitial && !settled) {
          settled = true;
          reject(err);
        } else {
          this.emit("error", err);
        }
      });

      ws.on("close", (code, reasonBuf) => {
        this.stopHeartbeat();
        const wasAuthed = this.authed;
        this.authed = false;
        if (this.ws === ws) this.ws = null;
        const reason = reasonBuf.toString("utf8");
        if (isInitial && !settled) {
          settled = true;
          reject(new Error(`Signaling connection closed before welcome (${code}: ${reason}).`));
          return;
        }
        this.emit("disconnected", code, reason, wasAuthed);
        if (!this.closed) {
          this.scheduleReconnect();
        } else {
          this.emit("close");
        }
      });
    });
  }

  private startHeartbeat(): void {
    this.stopHeartbeat();
    const intervalMs = this.opts.pingIntervalMs ?? 20_000;
    this.pingTimer = setInterval(() => {
      if (this.isAuthenticated) {
        this.sendRaw({ type: "ping", ts: Date.now() });
      }
    }, intervalMs);
    this.pingTimer.unref?.();
  }

  private stopHeartbeat(): void {
    if (this.pingTimer) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
  }

  private scheduleReconnect(): void {
    const maxAttempts = this.opts.maxReconnectAttempts ?? 8;
    if (this.reconnectAttempt >= maxAttempts) {
      this.closed = true;
      this.emit("error", new Error("Signaling reconnect attempts exhausted."));
      this.emit("close");
      return;
    }
    const base = this.opts.reconnectBaseMs ?? 500;
    const cap = this.opts.reconnectMaxMs ?? 15_000;
    const exp = Math.min(cap, base * 2 ** this.reconnectAttempt);
    const jitter = Math.floor(Math.random() * Math.min(500, exp * 0.3));
    this.reconnectAttempt++;
    this.reconnectTimer = setTimeout(() => {
      if (this.closed) return;
      void this.openOnce(false).catch((err) => {
        log("debug", "signal-client", "Reconnect attempt failed", { err: errorMessage(err) });
      });
    }, exp + jitter);
    this.reconnectTimer.unref?.();
  }

  private sendRaw(frame: ClientSignalFrame): boolean {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return false;
    try {
      this.ws.send(JSON.stringify(frame));
      return true;
    } catch (err) {
      log("debug", "signal-client", "WS send failed", { err: errorMessage(err) });
      return false;
    }
  }

  public sendSignal(to: string, signalType: string, payload: unknown): boolean {
    if (!this.isAuthenticated) return false;
    return this.sendRaw({ type: "signal", to, signalType, payload });
  }

  public sendRelay(data: string): boolean {
    if (!this.isAuthenticated) return false;
    return this.sendRaw({ type: "relay", data });
  }

  public close(): void {
    this.closed = true;
    this.stopHeartbeat();
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.ws) {
      const ws = this.ws;
      this.ws = null;
      const force = setTimeout(() => {
        if (ws.readyState !== WebSocket.CLOSED) {
          ws.terminate();
        }
      }, 500);
      force.unref?.();
      ws.once("close", () => clearTimeout(force));
      try {
        ws.close(1000, "CLIENT_CLOSE");
      } catch {
        clearTimeout(force);
        ws.terminate();
      }
    }
    this.authed = false;
  }
}
