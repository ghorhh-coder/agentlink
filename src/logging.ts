import { redactSecrets } from "./security/redact.js";
export { errorMessage } from "./security/redact.js";

export type LogLevel = "debug" | "info" | "warn" | "error" | "silent";

const LEVEL_RANK: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
  silent: 99,
};

let rawStdoutWrite: typeof process.stdout.write | null = null;
let stdoutLocked = false;
let configuredLevel: LogLevel = parseLogLevel(process.env["AGENTLINK_LOG_LEVEL"]);
let configuredFormat: "json" | "text" =
  process.env["AGENTLINK_LOG_FORMAT"]?.toLowerCase() === "json" ? "json" : "text";

function parseLogLevel(raw: string | undefined): LogLevel {
  const v = raw?.toLowerCase();
  if (v === "debug" || v === "info" || v === "warn" || v === "error" || v === "silent") {
    return v;
  }
  return "info";
}

export function setLogLevel(level: LogLevel): void {
  configuredLevel = level;
}

export function setLogFormat(format: "json" | "text"): void {
  configuredFormat = format;
}

/**
 * Reserves stdout strictly for LF-delimited MCP JSON-RPC frames.
 * Must run before dynamically importing werift or @realsafe/sdk so stray
 * console output cannot corrupt the client's stdio stream.
 */
export function lockStdoutForMcp(): void {
  if (stdoutLocked) return;
  stdoutLocked = true;
  rawStdoutWrite = process.stdout.write.bind(process.stdout);

  const writeConsoleToStderr = (...args: unknown[]): void => {
    const formatted = args
      .map((a) => {
        if (a instanceof Error) return a.stack ?? a.message;
        if (typeof a === "string") return a;
        try {
          return JSON.stringify(a);
        } catch {
          return String(a);
        }
      })
      .join(" ");
    process.stderr.write(`${redactSecrets(formatted)}\n`);
  };

  console.log = writeConsoleToStderr;
  console.info = writeConsoleToStderr;
  console.debug = writeConsoleToStderr;
  console.warn = writeConsoleToStderr;
}

export function writeStdoutLine(line: string): boolean {
  if (line.includes("\n") || line.includes("\r")) {
    throw new Error("Refusing to write multi-line frame to MCP stdout");
  }
  const writer = rawStdoutWrite ?? process.stdout.write.bind(process.stdout);
  return writer(`${line}\n`, "utf8");
}

export function log(
  level: Exclude<LogLevel, "silent">,
  scope: string,
  message: string,
  fields?: Record<string, unknown>,
): void {
  if (LEVEL_RANK[level] < LEVEL_RANK[configuredLevel]) return;
  const safeMsg = redactSecrets(message);
  if (configuredFormat === "json") {
    const entry: Record<string, unknown> = {
      ts: new Date().toISOString(),
      level,
      scope,
      msg: safeMsg,
    };
    if (fields) {
      for (const [k, v] of Object.entries(fields)) {
        entry[k] = typeof v === "string" ? redactSecrets(v) : v;
      }
    }
    process.stderr.write(`${JSON.stringify(entry)}\n`);
    return;
  }
  const suffix = fields
    ? ` ${Object.entries(fields)
        .map(([k, v]) => `${k}=${typeof v === "string" ? redactSecrets(v) : String(v)}`)
        .join(" ")}`
    : "";
  process.stderr.write(`[agentlink:${scope}] ${level.toUpperCase()} ${safeMsg}${suffix}\n`);
}
