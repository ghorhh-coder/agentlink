import { RealSafeMesh, type RealSafeConfig, type RealSafeRtcImplementation } from "@realsafe/sdk";
import * as werift from "werift";
import { DEFAULT_ICE_SERVERS, type IceServerConfig } from "../config.js";
import { errorMessage, log } from "../logging.js";
import { isWireFrame, type WireFrame } from "../protocol/wire.js";
import { extractDtlsFingerprints } from "../security/handshake.js";
import type { AgentLinkSignalClient } from "../signaling/client.js";
import type { DataPlaneAdapter, DataPlaneCallbacks } from "./adapter.js";

export interface RealSafeEngineOptions {
  readonly signal: AgentLinkSignalClient;
  readonly targetPeerId: string;
  readonly isInitiator: boolean;
  readonly iceServers?: readonly IceServerConfig[] | undefined;
  readonly callbacks: DataPlaneCallbacks;
}

/**
 * L0 WebRTC adapter powered by @realsafe/sdk@^0.3.0 with werift injected
 * strictly via config.rtc (zero globalThis mutation).
 */
export class RealSafeDataPlane implements DataPlaneAdapter {
  public readonly kind = "webrtc" as const;
  private readonly mesh: RealSafeMesh;
  private readonly signal: AgentLinkSignalClient;
  private readonly callbacks: DataPlaneCallbacks;
  private readonly signalHandler: (from: string, type: string, payload: unknown) => void;
  private localFingerprint = "";
  private remoteFingerprint = "";
  private open = false;
  private closed = false;

  constructor(opts: RealSafeEngineOptions) {
    this.signal = opts.signal;
    this.callbacks = opts.callbacks;

    const rtcImpl = {
      RTCPeerConnection: werift.RTCPeerConnection,
      RTCSessionDescription: werift.RTCSessionDescription,
      RTCIceCandidate: werift.RTCIceCandidate,
    } as unknown as RealSafeRtcImplementation;

    const iceServers = (opts.iceServers ?? DEFAULT_ICE_SERVERS) as unknown as NonNullable<
      RealSafeConfig["iceServers"]
    >;

    this.mesh = new RealSafeMesh({
      peerId: opts.signal.peerId,
      targetPeerId: opts.targetPeerId,
      isInitiator: opts.isInitiator,
      iceServers: [...iceServers],
      rtc: rtcImpl,
      signalDispatcher: (to, type, payload) => {
        if (this.closed) return;
        if ((type === "offer" || type === "answer") && payload && typeof payload === "object") {
          const sdp = (payload as { sdp?: unknown }).sdp;
          if (typeof sdp === "string") {
            const fp = extractDtlsFingerprints(sdp);
            if (fp) {
              if (this.open && this.localFingerprint && fp !== this.localFingerprint) {
                this.callbacks.onError(new Error("Local DTLS fingerprint changed during active WebRTC session."));
                this.close();
                return;
              }
              this.localFingerprint = fp;
            }
          }
        }
        const ok = this.signal.sendSignal(to, type, payload);
        if (!ok) {
          log("debug", "webrtc", "Dropped outbound signal (WS not open)", { type });
        }
      },
      onConnectionChange: (state, channelType) => {
        if (this.closed) return;
        if (state === "connected") {
          if (!this.open && this.mesh.isDataChannelOpen()) {
            this.open = true;
            log("debug", "webrtc", "DataChannel open", { channelType: channelType ?? "unknown" });
            this.callbacks.onOpen();
          }
        } else if (state === "disconnected" || state === "failed") {
          if (this.open) {
            this.open = false;
            this.callbacks.onClose(`webrtc_${state}`);
          }
        }
      },
      onMessage: (data) => {
        if (this.closed) return;
        if (!isWireFrame(data)) {
          this.callbacks.onError(new Error("Rejected malformed WireFrame over WebRTC."));
          return;
        }
        this.callbacks.onFrame(data);
      },
      onError: (err) => {
        if (!this.closed) {
          this.callbacks.onError(err);
        }
      },
    });

    this.signalHandler = (from, type, payload) => {
      if (this.closed || from !== opts.targetPeerId) return;
      if ((type === "offer" || type === "answer") && payload && typeof payload === "object") {
        const sdp = (payload as { sdp?: unknown }).sdp;
        if (typeof sdp === "string") {
          const fp = extractDtlsFingerprints(sdp);
          if (fp) {
            if (this.open && this.remoteFingerprint && fp !== this.remoteFingerprint) {
              this.callbacks.onError(new Error("Remote DTLS fingerprint changed during active WebRTC session."));
              this.close();
              return;
            }
            this.remoteFingerprint = fp;
          }
        }
      }
      void this.mesh.handleIncomingSignal(type, payload).catch((err: unknown) => {
        if (!this.closed) {
          this.callbacks.onError(new Error(`handleIncomingSignal failed: ${errorMessage(err)}`));
        }
      });
    };

    this.signal.on("signal", this.signalHandler);
  }

  public async connect(): Promise<void> {
    if (this.closed) return;
    await this.mesh.connect();
  }

  public isOpen(): boolean {
    return !this.closed && this.open && this.mesh.isDataChannelOpen();
  }

  public sendFrame(frame: WireFrame): boolean {
    if (!this.isOpen()) return false;
    return this.mesh.send(frame);
  }

  public getLocalFingerprint(): string {
    return this.localFingerprint;
  }

  public getRemoteFingerprint(): string {
    return this.remoteFingerprint;
  }

  public close(): void {
    if (this.closed) return;
    this.closed = true;
    this.open = false;
    this.signal.off("signal", this.signalHandler);
    try {
      this.mesh.disconnect();
    } catch (err) {
      log("debug", "webrtc", "Error during mesh disconnect", { err: errorMessage(err) });
    }
  }
}
