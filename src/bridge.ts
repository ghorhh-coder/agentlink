import { DEFAULT_LIMITS, type IceServerConfig, type LimitsConfig, type TransportMode } from "./config.js";
import { errorMessage, lockStdoutForMcp, log, writeStdoutLine } from "./logging.js";
import { PeerConnector } from "./peer-connector.js";
import { NdjsonDecoder } from "./protocol/ndjson.js";

export interface BridgeOptions {
  readonly signalUrl: string;
  readonly roomId: string;
  readonly roomSecret: Uint8Array;
  readonly mode?: TransportMode | undefined;
  readonly iceServers?: readonly IceServerConfig[] | undefined;
  readonly allowInsecureWs?: boolean | undefined;
  readonly p2pTimeoutMs?: number | undefined;
  readonly limits?: LimitsConfig | undefined;
  readonly input?: NodeJS.ReadableStream | undefined;
  readonly outputLine?: ((line: string) => void) | undefined;
}

export interface RunningBridge {
  waitUntilReady(): Promise<"webrtc" | "relay">;
  waitForClose(): Promise<void>;
  close(): Promise<void>;
}

function trackRequestId(raw: string): string | number | null {
  try {
    const obj = JSON.parse(raw) as Record<string, unknown>;
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
    if (typeof obj["method"] !== "string") return null;
    const id = obj["id"];
    return typeof id === "string" || typeof id === "number" ? id : null;
  } catch {
    return null;
  }
}

function trackResponseId(raw: string): string | number | null {
  try {
    const obj = JSON.parse(raw) as Record<string, unknown>;
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
    if (!("result" in obj) && !("error" in obj)) return null;
    const id = obj["id"];
    return typeof id === "string" || typeof id === "number" ? id : null;
  } catch {
    return null;
  }
}

export async function runBridge(opts: BridgeOptions): Promise<RunningBridge> {
  const isDefaultStdio = !opts.input && !opts.outputLine;
  if (isDefaultStdio) {
    lockStdoutForMcp();
  }

  const limits = opts.limits ?? DEFAULT_LIMITS;
  const input = (opts.input ?? process.stdin) as NodeJS.ReadableStream;
  const emitOut =
    opts.outputLine ??
    ((line: string) => {
      writeStdoutLine(line);
    });
  const decoder = new NdjsonDecoder(limits.maxMessageBytes);
  const pendingIds = new Set<string | number>();
  let closed = false;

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

  const failPendingRequests = (reason: string): void => {
    for (const id of pendingIds) {
      try {
        emitOut(
          JSON.stringify({
            jsonrpc: "2.0",
            id,
            error: { code: -32000, message: `AgentLink bridge disconnected: ${reason}` },
          }),
        );
      } catch {
        // Ignore write failure on already-closed stdout.
      }
    }
    pendingIds.clear();
  };

  let closePromise: Promise<void> | null = null;
  const shutdown = (reason = "bridge_close", emitErrors = false): Promise<void> => {
    if (closePromise) return closePromise;
    closed = true;
    closePromise = (async () => {
      input.off("data", onData);
      input.off("end", onEnd);
      if (typeof input.pause === "function") {
        input.pause();
      }
      if (emitErrors) {
        failPendingRequests(reason);
      } else {
        pendingIds.clear();
      }
      connector.close(reason);
      decoder.reset();
      resolveClosed();
    })();
    return closePromise;
  };

  const connector = new PeerConnector({
    signalUrl: opts.signalUrl,
    roomId: opts.roomId,
    roomSecret: opts.roomSecret,
    role: "client",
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
    onMessage: (utf8JsonRpc) => {
      if (closed) return;
      const respId = trackResponseId(utf8JsonRpc);
      if (respId !== null) pendingIds.delete(respId);
      emitOut(utf8JsonRpc);
    },
    onBackpressure: (paused) => {
      if (closed) return;
      if (paused) input.pause();
      else input.resume();
    },
    onFatalError: (err) => {
      log("error", "bridge", "Fatal session error", { err: errorMessage(err) });
      if (!readySettled) {
        readySettled = true;
        rejectReady(err);
      }
      void shutdown(err.message, true);
    },
    onClose: (reason) => {
      void shutdown(reason, true);
    },
  });

  const onData = (chunk: Buffer | string): void => {
    if (closed) return;
    const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
    try {
      for (const line of decoder.push(buf)) {
        const reqId = trackRequestId(line);
        if (reqId !== null) pendingIds.add(reqId);
        connector.sendMessage(line);
      }
    } catch (err) {
      log("error", "bridge", "NDJSON decode error", { err: errorMessage(err) });
      void shutdown("ndjson_error", true);
    }
  };

  const onEnd = (): void => {
    log("debug", "bridge", "stdin EOF received; closing tunnel");
    void shutdown("stdin_eof", false);
  };

  input.on("data", onData);
  input.on("end", onEnd);

  try {
    await connector.start();
  } catch (err) {
    await shutdown("start_failed", false);
    throw err;
  }

  return {
    waitUntilReady: () => readyPromise,
    waitForClose: () => closedPromise,
    close: () => shutdown("local_close", false),
  };
}
