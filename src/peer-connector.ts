import { randomBytes } from "node:crypto";
import { DEFAULT_LIMITS, type IceServerConfig, type LimitsConfig, type TransportMode } from "./config.js";
import type { DataPlaneCallbacks } from "./dataplane/adapter.js";
import { RealSafeDataPlane } from "./dataplane/realsafe-engine.js";
import { BlindRelayDataPlane } from "./dataplane/relay-engine.js";
import { errorMessage, log } from "./logging.js";
import type { PeerRole } from "./protocol/signal-types.js";
import { deriveRoomKeys } from "./security/pairing.js";
import { ReliableSessionChannel } from "./session/reliable-channel.js";
import { AgentLinkSignalClient } from "./signaling/client.js";

export interface PeerConnectorOptions {
  readonly signalUrl: string;
  readonly roomId: string;
  readonly roomSecret: Uint8Array;
  readonly role: PeerRole;
  readonly peerId?: string | undefined;
  readonly mode?: TransportMode | undefined;
  readonly iceServers?: readonly IceServerConfig[] | undefined;
  readonly allowInsecureWs?: boolean | undefined;
  readonly p2pTimeoutMs?: number | undefined;
  readonly limits?: LimitsConfig | undefined;
  readonly onReady: (transportKind: "webrtc" | "relay") => void;
  readonly onMessage: (utf8JsonRpc: string, epoch: string, seq: number) => void;
  readonly onBackpressure?: ((paused: boolean) => void) | undefined;
  readonly onFatalError: (err: Error) => void;
  readonly onClose: (reason: string) => void;
}

export class PeerConnector {
  private readonly opts: PeerConnectorOptions;
  private readonly limits: LimitsConfig;
  private readonly keys: ReturnType<typeof deriveRoomKeys>;
  private readonly signal: AgentLinkSignalClient;
  private readonly session: ReliableSessionChannel;
  private readonly mode: TransportMode;
  private readonly p2pTimeoutMs: number;

  private p2pTimer: NodeJS.Timeout | null = null;
  private graceTimer: NodeJS.Timeout | null = null;
  private activeTargetId: string | null = null;
  private connecting = false;
  private closed = false;

  constructor(opts: PeerConnectorOptions) {
    this.opts = opts;
    this.limits = opts.limits ?? DEFAULT_LIMITS;
    this.mode = opts.mode ?? "auto";
    this.p2pTimeoutMs = opts.p2pTimeoutMs ?? 12_000;
    this.keys = deriveRoomKeys(opts.roomId, opts.roomSecret);

    const peerId = opts.peerId ?? `${opts.role}-${randomBytes(4).toString("hex")}`;
    this.signal = new AgentLinkSignalClient({
      url: opts.signalUrl,
      roomId: opts.roomId,
      role: opts.role,
      peerId,
      authId: this.keys.authId,
      allowInsecureWs: opts.allowInsecureWs,
    });

    this.session = new ReliableSessionChannel({
      roomId: opts.roomId,
      role: opts.role,
      bindMacKey: this.keys.bindMacKey,
      limits: this.limits,
      callbacks: {
        onReady: (kind) => {
          this.clearP2pTimer();
          this.clearGraceTimer();
          log("info", opts.role, "E2EE tunnel ready", { transport: kind });
          opts.onReady(kind);
        },
        onMessage: opts.onMessage,
        onBackpressure: opts.onBackpressure,
        onFatalError: (err) => {
          opts.onFatalError(err);
          this.close("fatal_error");
        },
        onClose: (reason) => {
          this.clearTimers();
          this.signal.close();
          opts.onClose(reason);
        },
      },
    });
  }

  public get sessionEpoch(): string {
    return this.session.sessionEpoch;
  }

  public get isReady(): boolean {
    return this.session.isReady;
  }

  public async start(): Promise<void> {
    this.signal.on("peer-joined", (remoteId: string) => {
      if (this.closed) return;
      log("debug", this.opts.role, "Peer joined room", { peerId: remoteId });
      this.clearGraceTimer();
      void this.attachForPeer(remoteId);
    });

    this.signal.on("peer-left", (remoteId: string) => {
      if (this.closed || this.activeTargetId !== remoteId) return;
      log("warn", this.opts.role, "Peer left room; waiting for reconnect grace window", {
        graceMs: this.limits.reconnectGraceMs,
      });
      this.clearP2pTimer();
      this.session.detachAdapter();
      this.activeTargetId = null;
      this.startGraceTimer();
    });

    this.signal.on("error", (err: Error) => {
      if (this.closed) return;
      log("warn", this.opts.role, "Signaling error", { err: errorMessage(err) });
      if (err.message.includes("AUTH_FAILED") || err.message.includes("ROLE_OCCUPIED")) {
        this.opts.onFatalError(err);
        this.close("signal_fatal");
      }
    });

    this.signal.on("welcome", (info) => {
      if (this.closed) return;
      // Attach synchronously inside the welcome event so an immediate relay `eh` frame
      // from the already-present peer cannot arrive during the await microtask and be dropped.
      if (info.peerPresent && info.peerId && !this.activeTargetId) {
        void this.attachForPeer(info.peerId);
      }
    });

    const welcome = await this.signal.connect();
    const absSkew = Math.abs(welcome.clockSkewMs);
    if (absSkew > this.limits.clockSkewWarnMs) {
      log("warn", this.opts.role, "Clock skew detected vs signaling server", {
        skewMs: welcome.clockSkewMs,
      });
    }

    if (welcome.peerPresent && welcome.peerId && !this.activeTargetId) {
      await this.attachForPeer(welcome.peerId);
    } else if (!this.activeTargetId) {
      log("info", this.opts.role, "Waiting for peer to join room", { roomId: this.opts.roomId });
    }
  }

  private async attachForPeer(targetPeerId: string): Promise<void> {
    if (this.closed || this.connecting) return;
    this.connecting = true;
    this.activeTargetId = targetPeerId;
    try {
      const skewTooHigh = Math.abs(this.signal.estimatedClockSkewMs) > this.limits.clockSkewFallbackMs;
      const shouldUseRelay =
        this.mode === "relay" || (this.mode === "auto" && skewTooHigh && this.signal.isRelayEnabled);

      if (shouldUseRelay) {
        if (!this.signal.isRelayEnabled) {
          throw new Error("Relay mode requested but server has blind relay disabled.");
        }
        if (skewTooHigh && this.mode === "auto") {
          log("warn", this.opts.role, "Clock skew > 45s; bypassing P2P via blind E2EE relay");
        }
        this.attachRelay(targetPeerId);
        return;
      }

      this.attachWebRtc(targetPeerId);
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err));
      this.opts.onFatalError(error);
      this.close("attach_failed");
    } finally {
      this.connecting = false;
    }
  }

  private makeAdapterCallbacks(kind: "webrtc" | "relay", targetPeerId: string): DataPlaneCallbacks {
    return {
      onOpen: () => {
        if (!this.closed) this.session.handleAdapterOpen();
      },
      onFrame: (frame) => {
        if (!this.closed) this.session.handleFrame(frame);
      },
      onClose: (reason) => {
        if (this.closed) return;
        log("debug", this.opts.role, "Data plane closed", { kind, reason });
        if (kind === "webrtc" && this.mode === "auto" && !this.session.isReady && this.signal.isRelayEnabled) {
          log("warn", this.opts.role, "WebRTC failed; falling back to blind E2EE WSS relay");
          this.attachRelay(targetPeerId);
          return;
        }
        this.startGraceTimer();
      },
      onError: (err) => {
        log("warn", this.opts.role, "Data plane error", { kind, err: errorMessage(err) });
      },
    };
  }

  private attachWebRtc(targetPeerId: string): void {
    this.clearP2pTimer();
    const adapter = new RealSafeDataPlane({
      signal: this.signal,
      targetPeerId,
      isInitiator: this.opts.role === "host",
      iceServers: this.opts.iceServers,
      callbacks: this.makeAdapterCallbacks("webrtc", targetPeerId),
    });
    this.session.attachAdapter(adapter);

    if (this.mode === "auto" && this.signal.isRelayEnabled) {
      this.p2pTimer = setTimeout(() => {
        if (!this.closed && !this.session.isReady && this.activeTargetId === targetPeerId) {
          log("warn", this.opts.role, "WebRTC negotiation timed out; falling back to blind E2EE WSS relay");
          this.attachRelay(targetPeerId);
        }
      }, this.p2pTimeoutMs);
      this.p2pTimer.unref?.();
    }

    void adapter.connect().catch((err: unknown) => {
      if (this.closed) return;
      const error = err instanceof Error ? err : new Error(String(err));
      log("warn", this.opts.role, "WebRTC connect failed", { err: errorMessage(error) });
      if (this.mode === "auto" && this.signal.isRelayEnabled) {
        this.attachRelay(targetPeerId);
        return;
      }
      this.opts.onFatalError(error);
      this.close("webrtc_connect_failed");
    });
  }

  private attachRelay(targetPeerId: string): void {
    this.clearP2pTimer();
    const adapter = new BlindRelayDataPlane({
      signal: this.signal,
      roomId: this.opts.roomId,
      role: this.opts.role,
      e2eeKey: this.keys.e2eeKey,
      targetPeerId,
      callbacks: this.makeAdapterCallbacks("relay", targetPeerId),
    });
    this.session.attachAdapter(adapter);
    adapter.start();
  }

  public sendMessage(utf8JsonRpc: string): boolean {
    return this.session.sendMessage(utf8JsonRpc);
  }

  private startGraceTimer(): void {
    if (this.graceTimer || this.closed) return;
    this.graceTimer = setTimeout(() => {
      if (!this.closed && !this.session.isReady) {
        this.opts.onFatalError(new Error("Peer reconnect grace window expired."));
        this.close("grace_expired");
      }
    }, this.limits.reconnectGraceMs);
    this.graceTimer.unref?.();
  }

  private clearP2pTimer(): void {
    if (this.p2pTimer) {
      clearTimeout(this.p2pTimer);
      this.p2pTimer = null;
    }
  }

  private clearGraceTimer(): void {
    if (this.graceTimer) {
      clearTimeout(this.graceTimer);
      this.graceTimer = null;
    }
  }

  private clearTimers(): void {
    this.clearP2pTimer();
    this.clearGraceTimer();
  }

  public close(reason = "local_close"): void {
    if (this.closed) return;
    this.closed = true;
    this.clearTimers();
    this.session.close(true, reason);
    this.signal.close();
  }
}
