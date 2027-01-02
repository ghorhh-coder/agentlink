import { DEFAULT_LIMITS, type IceServerConfig, type LimitsConfig, type TransportMode } from "./config.js";
import { errorMessage, log } from "./logging.js";
import { RequestDeduplicator } from "./mcp/dedup.js";
import { ManagedStdioProcess } from "./mcp/stdio-process.js";
import { PeerConnector } from "./peer-connector.js";
import { ToolPolicy, type AuditSink, type ToolPolicyOptions } from "./security/policy.js";

export interface HostOptions {
  readonly signalUrl: string;
  readonly roomId: string;
  readonly roomSecret: Uint8Array;
  readonly command: string;
  readonly args: readonly string[];
  readonly cwd?: string | undefined;
  readonly passEnv?: readonly string[] | undefined;
  readonly mode?: TransportMode | undefined;
  readonly iceServers?: readonly IceServerConfig[] | undefined;
  readonly allowInsecureWs?: boolean | undefined;
  readonly p2pTimeoutMs?: number | undefined;
  readonly policy?: ToolPolicyOptions | undefined;
  readonly auditSink?: AuditSink | undefined;
  readonly limits?: LimitsConfig | undefined;
}

export interface RunningHost {
  readonly sessionEpoch: string;
  getFatalError(): Error | null;
  waitUntilReady(): Promise<"webrtc" | "relay">;
  waitForClose(): Promise<void>;
  close(): Promise<void>;
}

interface EnvelopeMeta {
  readonly id?: string | number | null;
  readonly method?: string;
  readonly toolName?: string;
  readonly isRequest: boolean;
  readonly isResponse: boolean;
  readonly isBatch: boolean;
  readonly parsed?: Record<string, unknown>;
}

function inspectJsonRpc(raw: string): EnvelopeMeta {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return { isRequest: false, isResponse: false, isBatch: true };
    }
    if (!parsed || typeof parsed !== "object") {
      return { isRequest: false, isResponse: false, isBatch: false };
    }
    const obj = parsed as Record<string, unknown>;
    const idRaw = obj["id"];
    const hasId = typeof idRaw === "string" || typeof idRaw === "number" || idRaw === null;
    const id = hasId ? (idRaw as string | number | null) : undefined;
    const method = typeof obj["method"] === "string" ? obj["method"] : undefined;
    const params = obj["params"];
    const toolName =
      method === "tools/call" &&
      params &&
      typeof params === "object" &&
      !Array.isArray(params) &&
      typeof (params as Record<string, unknown>)["name"] === "string"
        ? ((params as Record<string, unknown>)["name"] as string)
        : undefined;
    const hasResultOrError = "result" in obj || "error" in obj;
    return {
      ...(id !== undefined ? { id } : {}),
      ...(method !== undefined ? { method } : {}),
      ...(toolName !== undefined ? { toolName } : {}),
      isRequest: method !== undefined && (typeof id === "string" || typeof id === "number"),
      isResponse: hasResultOrError && (typeof id === "string" || typeof id === "number"),
      isBatch: false,
      parsed: obj,
    };
  } catch {
    return { isRequest: false, isResponse: false, isBatch: false };
  }
}

function makeErrorResponse(id: string | number | null, code: number, message: string): string {
  return JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } });
}

export async function runHost(opts: HostOptions): Promise<RunningHost> {
  const limits = opts.limits ?? DEFAULT_LIMITS;
  const policy = new ToolPolicy(opts.policy);
  const dedup = new RequestDeduplicator();
  const inFlightRequests = new Map<string, { epoch: string; isToolsList: boolean }>();
  // Counts unreturned responses per request key from rotated old epochs (FIFO drop avoids cross-epoch collision).
  const staleInFlight = new Map<string, number>();
  const requestKey = (id: string | number): string => `${typeof id}:${String(id)}`;
  let child: ManagedStdioProcess | null = null;
  let closed = false;
  let fatalError: Error | null = null;

  let resolveReady!: (kind: "webrtc" | "relay") => void;
  let rejectReady!: (err: Error) => void;
  let readySettled = false;
  const readyPromise = new Promise<"webrtc" | "relay">((resolve, reject) => {
    resolveReady = resolve;
    rejectReady = reject;
  });

  let resolveClosed!: () => void;
  const closedPromise = new Promise<void>((resolve) => {
    resolveClosed = resolve;
  });

  const emitAudit = (
    direction: "inbound" | "outbound" | "policy",
    kind: "request" | "response" | "notification" | "denied",
    meta: EnvelopeMeta,
    bytes: number,
    decision: "allow" | "deny",
    reason?: string,
  ): void => {
    if (!opts.auditSink) return;
    opts.auditSink({
      ts: new Date().toISOString(),
      direction,
      kind,
      method: meta.method,
      tool: meta.toolName,
      id: meta.id,
      bytes,
      decision,
      reason,
    });
  };

  let shutdownPromise: Promise<void> | null = null;
  const shutdown = (): Promise<void> => {
    if (shutdownPromise) return shutdownPromise;
    closed = true;
    shutdownPromise = (async () => {
      connector.close("host_shutdown");
      dedup.clear();
      inFlightRequests.clear();
      staleInFlight.clear();
      if (child) {
        await child.killTree(limits.shutdownTimeoutMs);
        child = null;
      }
      resolveClosed();
    })();
    return shutdownPromise;
  };

  const connector = new PeerConnector({
    signalUrl: opts.signalUrl,
    roomId: opts.roomId,
    roomSecret: opts.roomSecret,
    role: "host",
    mode: opts.mode,
    iceServers: opts.iceServers,
    allowInsecureWs: opts.allowInsecureWs,
    p2pTimeoutMs: opts.p2pTimeoutMs,
    limits,
    onReady: (kind) => {
      if (!readySettled) {
        readySettled = true;
        resolveReady(kind);
      }
    },
    onMessage: (utf8JsonRpc, epoch) => {
      if (closed || !child) return;
      const meta = inspectJsonRpc(utf8JsonRpc);
      const bytes = Buffer.byteLength(utf8JsonRpc, "utf8");

      // Reject JSON-RPC batch arrays fail-closed so they cannot bypass policy, dedup, or audit.
      if (meta.isBatch) {
        const reason = "JSON-RPC batch requests are not supported by AgentLink host.";
        emitAudit("policy", "denied", meta, bytes, "deny", reason);
        connector.sendMessage(makeErrorResponse(null, -32600, reason));
        return;
      }

      // Enforce policy on ANY message carrying a method (including id:null or omitted id),
      // so peers cannot bypass policy checks by disguising requests as notifications.
      if (meta.method !== undefined) {
        const methodCheck = policy.evaluateMethod(meta.method);
        if (!methodCheck.allowed) {
          emitAudit("policy", "denied", meta, bytes, "deny", methodCheck.reason);
          if (typeof meta.id === "string" || typeof meta.id === "number") {
            connector.sendMessage(makeErrorResponse(meta.id, -32001, methodCheck.reason ?? "Method denied."));
          }
          return;
        }

        if (meta.method === "tools/call") {
          if (meta.toolName === undefined) {
            if (policy.isActive()) {
              const reason = "Tool call missing valid string params.name.";
              emitAudit("policy", "denied", meta, bytes, "deny", reason);
              if (typeof meta.id === "string" || typeof meta.id === "number") {
                connector.sendMessage(makeErrorResponse(meta.id, -32001, reason));
              }
              return;
            }
          } else {
            const check = policy.evaluate(meta.toolName);
            if (!check.allowed) {
              emitAudit("policy", "denied", meta, bytes, "deny", check.reason);
              if (typeof meta.id === "string" || typeof meta.id === "number") {
                connector.sendMessage(makeErrorResponse(meta.id, -32001, check.reason ?? "Tool call denied."));
              }
              return;
            }
          }
        }
      }

      if (meta.isRequest && (typeof meta.id === "string" || typeof meta.id === "number")) {
        const dedupState = dedup.checkOrMarkInFlight(epoch, meta.id);
        if (dedupState.status === "completed") {
          log("debug", "host", "Replaying cached response for duplicate request", { id: meta.id });
          connector.sendMessage(dedupState.response);
          return;
        }
        if (dedupState.status === "in-flight") {
          log("debug", "host", "Suppressed duplicate in-flight request", { id: meta.id });
          return;
        }
        inFlightRequests.set(requestKey(meta.id), {
          epoch,
          isToolsList: meta.method === "tools/list",
        });
        emitAudit("inbound", "request", meta, bytes, "allow");
      } else {
        emitAudit("inbound", "notification", meta, bytes, "allow");
      }

      const ok = child.writeLine(utf8JsonRpc);
      if (!ok && meta.isRequest && (typeof meta.id === "string" || typeof meta.id === "number")) {
        inFlightRequests.delete(requestKey(meta.id));
        dedup.clearInFlight(epoch, meta.id);
        connector.sendMessage(makeErrorResponse(meta.id, -32000, "Host MCP process is unavailable."));
      }
    },
    onBackpressure: (paused) => {
      if (!closed && child) {
        child.setStdoutPaused(paused);
      }
    },
    onPeerEpochRotated: (previousEpoch, nextEpoch) => {
      log("info", "host", "Peer rotated to new verified session epoch", {
        previousEpoch,
        nextEpoch,
      });
      for (const [key, entry] of inFlightRequests.entries()) {
        if (entry.epoch === previousEpoch) {
          inFlightRequests.delete(key);
          staleInFlight.set(key, (staleInFlight.get(key) ?? 0) + 1);
        }
      }
      dedup.clear();
    },
    onFatalError: (err) => {
      if (!fatalError) fatalError = err;
      log("error", "host", "Fatal session error", { err: errorMessage(err) });
      if (!readySettled) {
        readySettled = true;
        rejectReady(err);
      }
      void shutdown();
    },
    onClose: () => {
      void shutdown();
    },
  });

  child = new ManagedStdioProcess({
    command: opts.command,
    args: opts.args,
    cwd: opts.cwd,
    passEnv: opts.passEnv,
    maxMessageBytes: limits.maxMessageBytes,
    onLine: (line) => {
      if (closed) return;
      const meta = inspectJsonRpc(line);
      let outbound = line;
      if (meta.isResponse && (typeof meta.id === "string" || typeof meta.id === "number")) {
        const key = requestKey(meta.id);
        const staleCount = staleInFlight.get(key) ?? 0;
        if (staleCount > 0) {
          if (staleCount === 1) staleInFlight.delete(key);
          else staleInFlight.set(key, staleCount - 1);
          log("debug", "host", "Dropped stale response from rotated peer epoch", { id: meta.id });
          return;
        }
        const tracked = inFlightRequests.get(key);
        inFlightRequests.delete(key);
        if (tracked?.isToolsList && meta.parsed) {
          const filtered = policy.filterToolsListObject(meta.parsed);
          if (filtered !== null) outbound = filtered;
        }
        // Complete under the originating peer epoch so dedup matches checkOrMarkInFlight.
        if (tracked) {
          dedup.recordCompleted(tracked.epoch, meta.id, outbound);
        }
      }
      emitAudit("outbound", meta.isResponse ? "response" : "notification", meta, Buffer.byteLength(outbound, "utf8"), "allow");
      connector.sendMessage(outbound);
    },
    onExit: (code, signal) => {
      if (closed) return;
      log("warn", "host", "Child MCP server exited", { code, signal });
      // Fail fast for all pending requests so remote bridge never waits for a 60s timeout.
      const pending = dedup.getPendingIds();
      for (const pendingId of pending) {
        connector.sendMessage(
          makeErrorResponse(pendingId, -32000, `MCP server exited (code=${String(code)}, signal=${String(signal)}).`),
        );
      }
      if (pending.length > 0) {
        // Yield briefly so werift SCTP / WS flushes error frames before closing the socket.
        setTimeout(() => {
          void shutdown();
        }, 150).unref?.();
      } else {
        void shutdown();
      }
    },
    onError: (err) => {
      if (!fatalError) fatalError = err;
      log("error", "host", "Child MCP process error", { err: errorMessage(err) });
      if (!readySettled) {
        readySettled = true;
        rejectReady(err);
      }
      void shutdown();
    },
  });

  try {
    await connector.start();
  } catch (err) {
    // Ensure spawned child MCP server is never leaked as an orphan when signaling startup fails.
    await shutdown();
    throw err;
  }

  return {
    sessionEpoch: connector.sessionEpoch,
    getFatalError: () => fatalError,
    waitUntilReady: () => readyPromise,
    waitForClose: () => closedPromise,
    close: shutdown,
  };
}
