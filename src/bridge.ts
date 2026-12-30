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
  getFatalError(): Error | null;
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
      input.off("error", onInputError);
      if (isDefaultStdio) {
        process.stdout.off("error", onStdoutError);
      }
      if (typeof input.pause === "function") {
        input.pause();
      }
      // On Windows/POSIX pipes, a paused stdin handle keeps the event loop alive until unref'd.
      if (isDefaultStdio && typeof (input as NodeJS.ReadStream).unref === "function") {
        (input as NodeJS.ReadStream).unref();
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
      if (!fatalError) fatalError = err;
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
        if (closed) break;
        const reqId = trackRequestId(line);
        if (reqId !== null) pendingIds.add(reqId);
        if (!connector.sendMessage(line)) {
          if (reqId !== null) pendingIds.delete(reqId);
          break;
        }
      }
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err));
      if (!fatalError) fatalError = error;
      log("error", "bridge", "NDJSON decode error", { err: errorMessage(error) });
      void shutdown("ndjson_error", true);
    }
  };

  const onEnd = (): void => {
    log("debug", "bridge", "stdin EOF received; closing tunnel");
    void shutdown("stdin_eof", false);
  };

  const onInputError = (err: Error): void => {
    log("warn", "bridge", "stdin stream error; closing tunnel", { err: errorMessage(err) });
    void shutdown("stdin_error", false);
  };

  const onStdoutError = (err: NodeJS.ErrnoException): void => {
    log("warn", "bridge", "stdout stream error; closing tunnel", { err: errorMessage(err) });
    void shutdown(err.code === "EPIPE" ? "stdout_epipe" : "stdout_error", false);
  };

  input.on("data", onData);
  input.on("end", onEnd);
  input.on("error", onInputError);
  if (isDefaultStdio) {
    process.stdout.on("error", onStdoutError);
  }

  try {
    await connector.start();
  } catch (err) {
    await shutdown("start_failed", false);
    throw err;
  }

  return {
    getFatalError: () => fatalError,
    waitUntilReady: () => readyPromise,
    waitForClose: () => closedPromise,
    close: () => shutdown("local_close", false),
  };
}
