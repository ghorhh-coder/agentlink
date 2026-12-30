import type { Transport, TransportSendOptions } from "@modelcontextprotocol/sdk/shared/transport.js";
import type { JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import type { IceServerConfig, LimitsConfig, TransportMode } from "../config.js";
import { PeerConnector } from "../peer-connector.js";
import type { PeerRole } from "../protocol/signal-types.js";

export interface AgentLinkTransportOptions {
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
}

/**
 * Drop-in implementation of the official @modelcontextprotocol/sdk Transport interface.
 * Works directly with MCP Client or Server instances over P2P WebRTC or E2EE relay fallback.
 */
export class AgentLinkTransport implements Transport {
  private readonly opts: AgentLinkTransportOptions;
  private connector: PeerConnector | null = null;
  private rejectPendingStart: ((err: Error) => void) | null = null;
  private started = false;
  private closed = false;

  public sessionId?: string | undefined;
  public onclose?: (() => void) | undefined;
  public onerror?: ((error: Error) => void) | undefined;
  public onmessage?: ((message: JSONRPCMessage) => void) | undefined;

  constructor(opts: AgentLinkTransportOptions) {
    this.opts = opts;
  }

  public async start(): Promise<void> {
    if (this.started) {
      throw new Error("AgentLinkTransport already started.");
    }
    this.started = true;
    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const settleResolve = (): void => {
        if (settled) return;
        settled = true;
        this.rejectPendingStart = null;
        resolve();
      };
      const settleReject = (err: Error): void => {
        if (settled) return;
        settled = true;
        this.rejectPendingStart = null;
        reject(err);
      };
      this.rejectPendingStart = settleReject;
      const connector = new PeerConnector({
        signalUrl: this.opts.signalUrl,
        roomId: this.opts.roomId,
        roomSecret: this.opts.roomSecret,
        role: this.opts.role,
        peerId: this.opts.peerId,
        mode: this.opts.mode,
        iceServers: this.opts.iceServers,
        allowInsecureWs: this.opts.allowInsecureWs,
        p2pTimeoutMs: this.opts.p2pTimeoutMs,
        limits: this.opts.limits,
        onReady: () => {
          this.sessionId = connector.sessionEpoch;
          settleResolve();
        },
        onMessage: (utf8JsonRpc) => {
          try {
            const parsed: unknown = JSON.parse(utf8JsonRpc);
            if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
              throw new Error("Received non-object JSON-RPC payload.");
            }
            this.onmessage?.(parsed as JSONRPCMessage);
          } catch (err) {
            this.onerror?.(err instanceof Error ? err : new Error(String(err)));
          }
        },
        onFatalError: (err) => {
          if (!settled) {
            settleReject(err);
          } else {
            this.onerror?.(err);
          }
        },
        onClose: () => {
          if (!settled) {
            settleReject(new Error("AgentLinkTransport closed before becoming ready."));
          }
          if (!this.closed) {
            this.closed = true;
            this.onclose?.();
          }
        },
      });
      this.connector = connector;
      void connector.start().catch((err: unknown) => {
        const error = err instanceof Error ? err : new Error(String(err));
        if (!settled) {
          settleReject(error);
        } else {
          this.onerror?.(error);
        }
      });
    });
  }

  public async send(message: JSONRPCMessage, _options?: TransportSendOptions): Promise<void> {
    if (!this.connector || this.closed) {
      throw new Error("AgentLinkTransport is not connected.");
    }
    const ok = this.connector.sendMessage(JSON.stringify(message));
    if (!ok) {
      throw new Error("Failed to queue message on AgentLinkTransport.");
    }
  }

  public async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    const rejectStart = this.rejectPendingStart;
    this.rejectPendingStart = null;
    this.connector?.close("transport_close");
    this.connector = null;
    rejectStart?.(new Error("AgentLinkTransport closed before becoming ready."));
    this.onclose?.();
  }
}
