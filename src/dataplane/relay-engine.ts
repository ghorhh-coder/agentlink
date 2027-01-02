import { randomBytes } from "node:crypto";
import { errorMessage } from "../logging.js";
import type { PeerRole } from "../protocol/signal-types.js";
import { isWireFrame, type WireFrame } from "../protocol/wire.js";
import { decryptRelayFrame, encryptRelayFrame } from "../security/pairing.js";
import type { AgentLinkSignalClient } from "../signaling/client.js";
import type { DataPlaneAdapter, DataPlaneCallbacks } from "./adapter.js";

export interface RelayEngineOptions {
  readonly signal: AgentLinkSignalClient;
  readonly roomId: string;
  readonly role: PeerRole;
  readonly e2eeKey: Uint8Array;
  readonly targetPeerId: string;
  readonly initialMaxInSeq?: bigint | undefined;
  readonly callbacks: DataPlaneCallbacks;
}

/**
 * Seed relay sequence from wall-clock ms shifted left 16 bits + random jitter so a recreated
 * adapter emits strictly higher uint64 sequences without breaking v1 wire format.
 */
function initialRelaySeq(): bigint {
  return BigInt(Date.now()) * 65_536n + BigInt(randomBytes(2).readUInt16BE(0));
}

/**
 * Opt-in blind E2EE WSS-443 fallback for UDP-blocked cloud sandboxes/corporate firewalls.
 * Every frame is AES-256-GCM encrypted with room-derived e2eeKey + directional AAD.
 */
export class BlindRelayDataPlane implements DataPlaneAdapter {
  public readonly kind = "relay" as const;
  private readonly signal: AgentLinkSignalClient;
  private readonly roomId: string;
  private readonly sendDir: "h2c" | "c2h";
  private readonly recvDir: "h2c" | "c2h";
  private readonly e2eeKey: Uint8Array;
  private readonly callbacks: DataPlaneCallbacks;
  private readonly relayHandler: (from: string, data: string) => void;
  private readonly welcomeHandler: () => void;
  private outSeq: bigint = initialRelaySeq();
  private maxInSeq = 0n;
  private openFired = false;
  private closed = false;

  constructor(opts: RelayEngineOptions) {
    this.signal = opts.signal;
    this.roomId = opts.roomId;
    this.e2eeKey = opts.e2eeKey;
    this.sendDir = opts.role === "host" ? "h2c" : "c2h";
    this.recvDir = opts.role === "host" ? "c2h" : "h2c";
    this.callbacks = opts.callbacks;
    this.maxInSeq = opts.initialMaxInSeq ?? 0n;

    this.relayHandler = (from, data) => {
      if (this.closed || from !== opts.targetPeerId) return;
      try {
        const { seq, plaintext } = decryptRelayFrame(this.e2eeKey, this.roomId, this.recvDir, data);
        if (seq <= this.maxInSeq) {
          this.callbacks.onError(new Error("Dropped replayed or out-of-order relay frame."));
          return;
        }
        this.maxInSeq = seq;
        const parsed: unknown = JSON.parse(plaintext);
        if (!isWireFrame(parsed)) {
          this.callbacks.onError(new Error("Rejected malformed WireFrame over blind relay."));
          return;
        }
        this.callbacks.onFrame(parsed);
      } catch (err) {
        this.callbacks.onError(new Error(`Relay decrypt failed: ${errorMessage(err)}`));
      }
    };

    // Fire onOpen once signaling finishes authenticating if start() ran during a WS blip.
    this.welcomeHandler = () => {
      if (!this.closed && !this.openFired && this.isOpen()) {
        this.openFired = true;
        this.callbacks.onOpen();
      }
    };

    this.signal.on("relay", this.relayHandler);
    this.signal.on("welcome", this.welcomeHandler);
  }

  public start(): void {
    if (!this.closed && !this.openFired && this.isOpen()) {
      this.openFired = true;
      this.callbacks.onOpen();
    }
  }

  public isOpen(): boolean {
    return !this.closed && this.signal.isAuthenticated && this.signal.isRelayEnabled;
  }

  public sendFrame(frame: WireFrame): boolean {
    if (!this.isOpen()) return false;
    this.outSeq += 1n;
    const encrypted = encryptRelayFrame(
      this.e2eeKey,
      this.roomId,
      this.sendDir,
      this.outSeq,
      JSON.stringify(frame),
    );
    return this.signal.sendRelay(encrypted);
  }

  public getLocalFingerprint(): string {
    return `relay-e2ee:${this.sendDir}`;
  }

  public getRemoteFingerprint(): string {
    return `relay-e2ee:${this.recvDir}`;
  }

  public close(): void {
    if (this.closed) return;
    this.closed = true;
    this.signal.off("relay", this.relayHandler);
    this.signal.off("welcome", this.welcomeHandler);
  }
}
