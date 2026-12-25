import { randomBytes } from "node:crypto";
import { DEFAULT_LIMITS, type LimitsConfig } from "../config.js";
import type { DataPlaneAdapter } from "../dataplane/adapter.js";
import { errorMessage, log } from "../logging.js";
import type { PeerRole } from "../protocol/signal-types.js";
import {
  chunkJsonRpcMessage,
  WireReassembler,
  type DataWireFrame,
  type WireFrame,
} from "../protocol/wire.js";
import { computeBindMac, verifyBindMac } from "../security/handshake.js";

interface BufferedOutbound {
  readonly seq: number;
  readonly bytes: number;
  readonly frames: readonly DataWireFrame[];
}

export interface ReliableChannelCallbacks {
  readonly onReady: (transportKind: "webrtc" | "relay") => void;
  readonly onMessage: (utf8JsonRpc: string, epoch: string, seq: number) => void;
  readonly onBackpressure?: ((paused: boolean) => void) | undefined;
  readonly onFatalError: (err: Error) => void;
  readonly onClose: (reason: string) => void;
}

export interface ReliableChannelOptions {
  readonly roomId: string;
  readonly role: PeerRole;
  readonly bindMacKey: Uint8Array;
  readonly epoch?: string | undefined;
  readonly limits?: LimitsConfig | undefined;
  readonly callbacks: ReliableChannelCallbacks;
}

/**
 * L1+L2 session layer:
 * - Mutual symmetric HMAC proof binding both peers' DTLS fingerprints + nonces + epochs.
 * - Base64 chunking (16 KiB raw) + CRC32 + bounded reassembly.
 * - Monotonic seq/ACK ring buffer enabling lossless resume across transient drops.
 */
export class ReliableSessionChannel {
  private readonly roomId: string;
  private readonly role: PeerRole;
  private readonly peerRole: PeerRole;
  private readonly bindMacKey: Uint8Array;
  private readonly localEpoch: string;
  private readonly limits: LimitsConfig;
  private readonly callbacks: ReliableChannelCallbacks;
  private readonly reassembler: WireReassembler;

  private adapter: DataPlaneAdapter | null = null;
  private localNonce = "";
  private peerEpoch: string | null = null;
  private peerNonce: string | null = null;
  private sentAckMac = false;
  private verified = false;
  private readyFired = false;
  private closed = false;
  private paused = false;

  private nextOutSeq = 1;
  private highestPeerAck = 0;
  private lastInSeq = 0;
  private replayBuffer: BufferedOutbound[] = [];
  private replayBytes = 0;
  private pingTimer: NodeJS.Timeout | null = null;

  constructor(opts: ReliableChannelOptions) {
    this.roomId = opts.roomId;
    this.role = opts.role;
    this.peerRole = opts.role === "host" ? "client" : "host";
    this.bindMacKey = opts.bindMacKey;
    this.localEpoch = opts.epoch ?? randomBytes(12).toString("base64url");
    this.limits = opts.limits ?? DEFAULT_LIMITS;
    this.callbacks = opts.callbacks;
    this.reassembler = new WireReassembler({
      maxMessageBytes: this.limits.maxMessageBytes,
      maxConcurrentReassemblies: this.limits.maxConcurrentReassemblies,
      reassemblyTimeoutMs: this.limits.reassemblyTimeoutMs,
    });
  }

  public get sessionEpoch(): string {
    return this.localEpoch;
  }

  public get isReady(): boolean {
    return !this.closed && this.verified && this.adapter !== null && this.adapter.isOpen();
  }

  public attachAdapter(adapter: DataPlaneAdapter): void {
    this.detachAdapter();
    this.adapter = adapter;
    this.verified = false;
    this.sentAckMac = false;
    this.peerNonce = null;
    this.localNonce = randomBytes(24).toString("base64url");
  }

  public detachAdapter(): void {
    if (this.pingTimer) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
    if (this.adapter) {
      const old = this.adapter;
      this.adapter = null;
      old.close();
    }
    this.verified = false;
    this.reassembler.clear();
  }

  public handleAdapterOpen(): void {
    if (this.closed || !this.adapter) return;
    // Both peers emit eh immediately so mutual binding completes in 1 RTT.
    this.adapter.sendFrame({
      v: 1,
      k: "eh",
      e: this.localEpoch,
      n: this.localNonce,
      m: "hello",
      r: ["v1", "crc32", "resume"],
    });
  }

  public handleFrame(frame: WireFrame): void {
    if (this.closed || !this.adapter) return;

    switch (frame.k) {
      case "eh": {
        if (this.verified) return;
        if (this.peerEpoch !== null && frame.e !== this.peerEpoch) {
          this.failFatal(new Error("Peer restarted with a new session epoch; aborting stale session."));
          return;
        }
        this.peerEpoch = frame.e;
        this.peerNonce = frame.n;
        this.sendBindAck();
        return;
      }
      case "ea": {
        if (this.verified) return;
        if (!this.peerNonce || !this.peerEpoch) {
          this.failFatal(new Error("Received E2E_ACK before E2E_HELLO."));
          return;
        }
        if (frame.e !== this.peerEpoch || frame.n !== this.peerNonce) {
          this.failFatal(new Error("E2E_ACK epoch/nonce mismatch."));
          return;
        }
        const localFp = this.adapter.getLocalFingerprint();
        const remoteFp = this.adapter.getRemoteFingerprint();
        if (this.adapter.kind === "webrtc" && (!localFp || !remoteFp)) {
          this.failFatal(new Error("Missing DTLS fingerprints on WebRTC channel; failing closed."));
          return;
        }
        const valid = verifyBindMac(
          this.bindMacKey,
          {
            roomId: this.roomId,
            transportKind: this.adapter.kind,
            signerRole: this.peerRole,
            peerRole: this.role,
            signerEpoch: this.peerEpoch,
            peerEpoch: this.localEpoch,
            signerNonce: this.peerNonce,
            peerNonce: this.localNonce,
            signerFingerprint: remoteFp,
            peerFingerprint: localFp,
          },
          frame.m,
        );
        if (!valid) {
          this.failFatal(
            new Error("E2E mutual HMAC verification failed (wrong key or signaling MitM detected)."),
          );
          return;
        }

        this.verified = true;
        this.startKeepalive();
        if (!this.readyFired) {
          this.readyFired = true;
          this.callbacks.onReady(this.adapter.kind);
        } else {
          // Request peer to replay anything missed after lastInSeq on reconnect.
          this.adapter.sendFrame({ v: 1, k: "rs", e: this.localEpoch, a: this.lastInSeq });
        }
        this.flushPendingReplay();
        return;
      }
      case "da": {
        if (!this.verified) {
          this.failFatal(new Error("Rejected data frame received prior to E2E verification."));
          return;
        }
        this.applyAck(frame.a);
        let msg;
        try {
          msg = this.reassembler.push(frame);
        } catch (err) {
          this.failFatal(new Error(`Reassembly rejected: ${errorMessage(err)}`));
          return;
        }
        if (!msg) return;
        if (msg.seq <= this.lastInSeq) {
          // Duplicate frame from reconnect replay; ACK again without re-delivering.
          this.adapter.sendFrame({ v: 1, k: "ak", e: this.localEpoch, a: this.lastInSeq });
          return;
        }
        if (msg.seq > this.lastInSeq + 1) {
          // Sequence gap detected; ask peer to replay strictly after lastInSeq.
          this.adapter.sendFrame({ v: 1, k: "rs", e: this.localEpoch, a: this.lastInSeq });
          return;
        }
        this.lastInSeq = msg.seq;
        this.adapter.sendFrame({ v: 1, k: "ak", e: this.localEpoch, a: this.lastInSeq });
        this.callbacks.onMessage(msg.text, msg.epoch, msg.seq);
        return;
      }
      case "ak": {
        if (!this.verified) return;
        this.applyAck(frame.a);
        return;
      }
      case "rs": {
        if (!this.verified) return;
        this.applyAck(frame.a);
        this.retransmitAfter(frame.a);
        return;
      }
      case "pg": {
        if (!this.verified) return;
        this.adapter.sendFrame({ v: 1, k: "po", ts: frame.ts });
        return;
      }
      case "po":
        return;
      case "cl": {
        log("info", "session", "Peer sent graceful close", { code: frame.code, reason: frame.reason });
        this.close(false, frame.reason || "peer_closed");
        return;
      }
    }
  }

  private sendBindAck(): void {
    if (this.sentAckMac || !this.adapter || !this.peerEpoch || !this.peerNonce) return;
    const localFp = this.adapter.getLocalFingerprint();
    const remoteFp = this.adapter.getRemoteFingerprint();
    if (this.adapter.kind === "webrtc" && (!localFp || !remoteFp)) {
      this.failFatal(new Error("Missing DTLS fingerprints on WebRTC channel; failing closed."));
      return;
    }
    const mac = computeBindMac(this.bindMacKey, {
      roomId: this.roomId,
      transportKind: this.adapter.kind,
      signerRole: this.role,
      peerRole: this.peerRole,
      signerEpoch: this.localEpoch,
      peerEpoch: this.peerEpoch,
      signerNonce: this.localNonce,
      peerNonce: this.peerNonce,
      signerFingerprint: localFp,
      peerFingerprint: remoteFp,
    });
    this.sentAckMac = true;
    this.adapter.sendFrame({
      v: 1,
      k: "ea",
      e: this.localEpoch,
      n: this.localNonce,
      m: mac,
      r: ["v1"],
    });
  }

  /**
   * Queues an MCP JSON-RPC message reliably. Even if the transport is briefly reconnecting,
   * the message stays buffered up to replayBuffer caps and is sent upon resume.
   */
  public sendMessage(utf8JsonRpc: string): boolean {
    if (this.closed) return false;
    const byteLen = Buffer.byteLength(utf8JsonRpc, "utf8");
    if (byteLen > this.limits.maxMessageBytes) {
      throw new Error(`Outbound message (${byteLen}B) exceeds maxMessageBytes.`);
    }
    if (this.replayBytes + byteLen > this.limits.maxQueuedOutboundBytes) {
      this.failFatal(new Error("Outbound replay queue exceeded maxQueuedOutboundBytes."));
      return false;
    }

    const seq = this.nextOutSeq++;
    const frames = chunkJsonRpcMessage(
      utf8JsonRpc,
      this.localEpoch,
      seq,
      this.lastInSeq,
      this.limits.maxChunkBytes,
      this.limits.maxMessageBytes,
    );

    const entry: BufferedOutbound = { seq, bytes: byteLen, frames };
    this.replayBuffer.push(entry);
    this.replayBytes += byteLen;
    this.enforceReplayBufferWarning();

    if (this.isReady && this.adapter) {
      for (const frame of frames) {
        if (!this.adapter.sendFrame(frame)) {
          break;
        }
      }
    }
    this.updateBackpressure();
    return true;
  }

  private applyAck(ackSeq: number): void {
    if (ackSeq <= this.highestPeerAck) return;
    this.highestPeerAck = ackSeq;
    while (this.replayBuffer.length > 0 && this.replayBuffer[0]!.seq <= ackSeq) {
      const removed = this.replayBuffer.shift()!;
      this.replayBytes -= removed.bytes;
    }
    this.updateBackpressure();
  }

  private retransmitAfter(peerLastSeq: number): void {
    if (!this.adapter || !this.adapter.isOpen() || !this.verified) return;
    for (const item of this.replayBuffer) {
      if (item.seq <= peerLastSeq) continue;
      for (const frame of item.frames) {
        if (!this.adapter.sendFrame(frame)) return;
      }
    }
  }

  private flushPendingReplay(): void {
    this.retransmitAfter(this.highestPeerAck);
  }

  private enforceReplayBufferWarning(): void {
    if (
      this.replayBuffer.length > this.limits.maxReplayBufferMessages ||
      this.replayBytes > this.limits.maxReplayBufferBytes
    ) {
      // Only evict already-acked entries; if unacked exceeds maxQueuedOutboundBytes we fail fast.
      while (
        this.replayBuffer.length > this.limits.maxReplayBufferMessages &&
        this.replayBuffer[0]!.seq <= this.highestPeerAck
      ) {
        const removed = this.replayBuffer.shift()!;
        this.replayBytes -= removed.bytes;
      }
    }
  }

  private updateBackpressure(): void {
    const highWater = Math.floor(this.limits.maxQueuedOutboundBytes * 0.75);
    const lowWater = Math.floor(this.limits.maxQueuedOutboundBytes * 0.25);
    if (!this.paused && this.replayBytes >= highWater) {
      this.paused = true;
      this.callbacks.onBackpressure?.(true);
    } else if (this.paused && this.replayBytes <= lowWater) {
      this.paused = false;
      this.callbacks.onBackpressure?.(false);
    }
  }

  private startKeepalive(): void {
    if (this.pingTimer) clearInterval(this.pingTimer);
    this.pingTimer = setInterval(() => {
      if (this.isReady && this.adapter) {
        this.adapter.sendFrame({ v: 1, k: "pg", ts: Date.now() });
      }
    }, 15_000);
    this.pingTimer.unref?.();
  }

  private failFatal(err: Error): void {
    if (this.closed) return;
    if (this.adapter?.isOpen()) {
      this.adapter.sendFrame({ v: 1, k: "cl", code: 4003, reason: "E2E_AUTH_FAILED" });
    }
    this.callbacks.onFatalError(err);
    this.close(false, err.message);
  }

  public close(sendCloseFrame = true, reason = "local_close"): void {
    if (this.closed) return;
    this.closed = true;
    if (sendCloseFrame && this.adapter?.isOpen()) {
      try {
        this.adapter.sendFrame({ v: 1, k: "cl", code: 1000, reason });
      } catch {
        // Ignore send errors during teardown.
      }
    }
    this.detachAdapter();
    this.replayBuffer = [];
    this.replayBytes = 0;
    this.callbacks.onClose(reason);
  }
}
