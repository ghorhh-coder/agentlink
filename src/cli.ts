import {
  DEFAULT_SIGNAL_PATH,
  DEFAULT_SIGNAL_PORT,
  isValidRoomId,
  parseIceServersEnv,
  validateSignalUrl,
  validateTransportMode,
  type TransportMode,
} from "./config.js";
import { runDoctor } from "./doctor.js";
import { generateIdeConfig, SUPPORTED_IDE_TARGETS, type IdeTarget } from "./ide-configs.js";
import { errorMessage, lockStdoutForMcp, log, setLogLevel } from "./logging.js";
import {
  formatPairingUri,
  generatePairing,
  parsePairingUri,
  resolveRoomSecret,
} from "./security/pairing.js";

function splitCommandSeparator(argv: string[]): { flags: string[]; command: string[] } {
  const sep = argv.indexOf("--");
  if (sep === -1) return { flags: argv, command: [] };
  return { flags: argv.slice(0, sep), command: argv.slice(sep + 1) };
}

const BOOLEAN_FLAGS = new Set([
  "allow-insecure-ws",
  "enable-relay",
  "key-stdin",
  "read-only",
  "windows",
  "help",
]);

function parseFlags(args: string[]): { map: Map<string, string[]>; bools: Set<string>; positionals: string[] } {
  const map = new Map<string, string[]>();
  const bools = new Set<string>();
  const positionals: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const token = args[i]!;
    if (!token.startsWith("--")) {
      positionals.push(token);
      continue;
    }
    const eq = token.indexOf("=");
    if (eq !== -1) {
      const key = token.slice(2, eq);
      const val = token.slice(eq + 1);
      const list = map.get(key) ?? [];
      list.push(val);
      map.set(key, list);
      continue;
    }
    const key = token.slice(2);
    if (BOOLEAN_FLAGS.has(key)) {
      bools.add(key);
      continue;
    }
    const next = args[i + 1];
    if (next !== undefined && !next.startsWith("--")) {
      const list = map.get(key) ?? [];
      list.push(next);
      map.set(key, list);
      i++;
    } else {
      bools.add(key);
    }
  }
  return { map, bools, positionals };
}

function getOne(map: Map<string, string[]>, key: string): string | undefined {
  const list = map.get(key);
  return list && list.length > 0 ? list[list.length - 1] : undefined;
}

function getList(map: Map<string, string[]>, key: string): string[] {
  const list = map.get(key) ?? [];
  return list
    .flatMap((v) => v.split(","))
    .map((v) => v.trim())
    .filter((v) => v.length > 0);
}

function printHelp(): void {
  process.stderr.write(`AgentLink (@agentlinks/mcp) — Zero-trust E2EE WebRTC transport for MCP

Usage:
  agentlink signal [--host 127.0.0.1] [--port ${DEFAULT_SIGNAL_PORT}] [--path ${DEFAULT_SIGNAL_PATH}] [--enable-relay] [--allow-origin <origin>]
  agentlink pair   --signal <wss://...> [--mode auto|p2p|relay]
  agentlink host   (--uri <agentlink://...> | --signal <url> --room <id>) [options] -- <cmd> [args...]
  agentlink bridge (--uri <agentlink://...> | --signal <url> --room <id>) [options]
  agentlink init   <ide> --signal <url> --room <id> [--name agentlink] [--mode auto|p2p|relay] [--windows]
  agentlink doctor [--signal <url>] [--allow-insecure-ws]

Secret inputs (priority order):
  --key-file <path> | --key-stdin | AGENTLINK_KEY env | URI #fragment | --key <secret> (warns)

Host security flags:
  --read-only             Block destructive-named tools (use --allow-tools for strict enforcement)
  --allow-tools a,b,c     Allowlist enforced on tools/list and tools/call
  --deny-tools x,y        Denylist enforced on tools/list and tools/call
  --pass-env VAR1,VAR2    Allowlist sensitive env vars passed to child MCP server

Supported IDEs for init:
  ${SUPPORTED_IDE_TARGETS.join(", ")}
`);
}

function installSignalShutdown(onClose: () => Promise<void>): void {
  let shuttingDown = false;
  const handler = (): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    const hard = setTimeout(() => process.exit(1), 4000);
    hard.unref?.();
    void onClose().finally(() => {
      clearTimeout(hard);
      process.exit(0);
    });
  };
  process.once("SIGINT", handler);
  process.once("SIGTERM", handler);
}

export async function runCli(argv: string[]): Promise<number> {
  const sub = argv[0];
  if (!sub || sub === "--help" || sub === "-h" || sub === "help") {
    printHelp();
    return sub ? 0 : 1;
  }

  const { flags, command } = splitCommandSeparator(argv.slice(1));
  const { map, bools, positionals } = parseFlags(flags);
  const logLevel = getOne(map, "log-level");
  if (
    logLevel === "debug" ||
    logLevel === "info" ||
    logLevel === "warn" ||
    logLevel === "error" ||
    logLevel === "silent"
  ) {
    setLogLevel(logLevel);
  }
  const allowInsecureWs = bools.has("allow-insecure-ws");

  try {
    if (sub === "pair") {
      const signalUrl = getOne(map, "signal") ?? `ws://127.0.0.1:${DEFAULT_SIGNAL_PORT}${DEFAULT_SIGNAL_PATH}`;
      validateSignalUrl(signalUrl, allowInsecureWs);
      const mode: TransportMode = validateTransportMode(getOne(map, "mode") ?? "auto");
      const bundle = generatePairing(signalUrl, mode, allowInsecureWs);
      process.stdout.write(`${formatPairingUri(bundle)}\n`);
      process.stderr.write(`Room ID: ${bundle.roomId}\nMode: ${bundle.mode}\nKeep the #secret fragment private.\n`);
      return 0;
    }

    if (sub === "signal") {
      const { createSignalServer } = await import("./signaling/server.js");
      const host = getOne(map, "host") ?? "127.0.0.1";
      const portRaw = getOne(map, "port");
      const port = portRaw !== undefined ? (/^\d+$/.test(portRaw) ? Number(portRaw) : NaN) : DEFAULT_SIGNAL_PORT;
      if (!Number.isInteger(port) || port < 0 || port > 65535) {
        throw new Error(`Invalid port: ${String(portRaw)}`);
      }
      const path = getOne(map, "path") ?? DEFAULT_SIGNAL_PATH;
      const enableRelay = bools.has("enable-relay");
      const allowedOrigins = getList(map, "allow-origin");
      const server = await createSignalServer({ host, port, path, enableRelay, allowedOrigins });
      log("info", "signal", "Signaling server listening", {
        url: server.url,
        relayEnabled: enableRelay,
        originPolicy: allowedOrigins.length > 0 ? allowedOrigins.join(",") : "non-browser-only",
      });
      installSignalShutdown(() => server.close());
      await new Promise<void>(() => {
        // Stay alive until SIGINT/SIGTERM.
      });
      return 0;
    }

    if (sub === "init") {
      const targetRaw = positionals[0] as IdeTarget | undefined;
      if (!targetRaw || !SUPPORTED_IDE_TARGETS.includes(targetRaw)) {
        throw new Error(`Specify IDE target: ${SUPPORTED_IDE_TARGETS.join(", ")}`);
      }
      const signalUrl = getOne(map, "signal") ?? `ws://127.0.0.1:${DEFAULT_SIGNAL_PORT}${DEFAULT_SIGNAL_PATH}`;
      const roomId = getOne(map, "room") ?? "<room-id>";
      const name = getOne(map, "name") ?? "agentlink";
      const mode = validateTransportMode(getOne(map, "mode") ?? "auto");
      const spec = generateIdeConfig({
        target: targetRaw,
        name,
        signalUrl,
        roomId,
        mode,
        windows: bools.has("windows") || process.platform === "win32",
      });
      process.stdout.write(`# File: ${spec.configPath}\n# Note: ${spec.notes}\n\n${spec.snippet}\n`);
      return 0;
    }

    if (sub === "doctor") {
      const signalUrl = getOne(map, "signal");
      const iceServers = parseIceServersEnv(process.env["AGENTLINK_ICE_SERVERS"]);
      const report = await runDoctor({ signalUrl, allowInsecureWs, iceServers });
      for (const c of report.checks) {
        const tag = c.status === "pass" ? "PASS" : c.status === "warn" ? "WARN" : "FAIL";
        process.stdout.write(`[${tag}] ${c.name}: ${c.detail}\n`);
      }
      return report.ok ? 0 : 1;
    }

    if (sub === "host" || sub === "bridge") {
      // Lock stdout BEFORE dynamic imports of werift or @realsafe/sdk in bridge mode.
      if (sub === "bridge") lockStdoutForMcp();

      const uriRaw = getOne(map, "uri") ?? process.env["AGENTLINK_URI"];
      const parsedUri = uriRaw ? parsePairingUri(uriRaw, allowInsecureWs) : undefined;
      const signalUrl = getOne(map, "signal") ?? parsedUri?.signalUrl;
      const roomId = getOne(map, "room") ?? parsedUri?.roomId;
      if (!signalUrl) throw new Error("Missing --signal <url> (or --uri).");
      validateSignalUrl(signalUrl, allowInsecureWs);
      if (!roomId || !isValidRoomId(roomId)) {
        throw new Error("Missing or invalid --room <id> (expected 8-128 base64url chars).");
      }
      const mode = validateTransportMode(getOne(map, "mode") ?? parsedUri?.mode ?? "auto");
      const roomSecret = await resolveRoomSecret({
        keyFile: getOne(map, "key-file"),
        keyStdin: bools.has("key-stdin"),
        envKey: process.env["AGENTLINK_KEY"],
        uriSecret: parsedUri?.roomSecret,
        cliKey: getOne(map, "key"),
        warn: (msg) => log("warn", sub, msg),
      });
      const iceServers = parseIceServersEnv(process.env["AGENTLINK_ICE_SERVERS"]);
      const p2pTimeoutRaw = getOne(map, "p2p-timeout-ms");
      let p2pTimeoutMs: number | undefined;
      if (p2pTimeoutRaw !== undefined) {
        if (!/^\d+$/.test(p2pTimeoutRaw)) {
          throw new Error(`Invalid --p2p-timeout-ms "${p2pTimeoutRaw}". Expected positive integer.`);
        }
        p2pTimeoutMs = Number(p2pTimeoutRaw);
        if (!Number.isSafeInteger(p2pTimeoutMs) || p2pTimeoutMs < 1 || p2pTimeoutMs > 300_000) {
          throw new Error(`Invalid --p2p-timeout-ms "${p2pTimeoutRaw}". Expected 1..300000 ms.`);
        }
      }

      if (sub === "bridge") {
        const { runBridge } = await import("./bridge.js");
        const bridge = await runBridge({
          signalUrl,
          roomId,
          roomSecret,
          mode,
          iceServers,
          allowInsecureWs,
          p2pTimeoutMs,
        });
        let readyError: unknown = null;
        const readyWatch = bridge.waitUntilReady().catch((err: unknown) => {
          readyError = err;
        });
        installSignalShutdown(() => bridge.close());
        await bridge.waitForClose();
        await Promise.race([readyWatch, Promise.resolve()]);
        const fatal = bridge.getFatalError() ?? readyError;
        if (fatal) throw fatal;
        return 0;
      }

      if (bools.has("allow-tools")) {
        throw new Error("Missing value for --allow-tools (provide comma-separated tool names).");
      }
      if (bools.has("deny-tools")) {
        throw new Error("Missing value for --deny-tools (provide comma-separated tool names).");
      }
      if (command.length === 0) {
        throw new Error("Host requires a target MCP server command after '--'.");
      }
      const { runHost } = await import("./host.js");
      const host = await runHost({
        signalUrl,
        roomId,
        roomSecret,
        command: command[0]!,
        args: command.slice(1),
        cwd: getOne(map, "cwd"),
        passEnv: getList(map, "pass-env"),
        mode,
        iceServers,
        allowInsecureWs,
        p2pTimeoutMs,
        policy: {
          readOnly: bools.has("read-only"),
          // Preserve distinction between omitted (undefined) and explicitly empty ([] -> fail closed).
          allowTools: map.has("allow-tools") ? getList(map, "allow-tools") : undefined,
          denyTools: map.has("deny-tools") ? getList(map, "deny-tools") : undefined,
        },
      });
      let readyError: unknown = null;
      const readyWatch = host.waitUntilReady().catch((err: unknown) => {
        readyError = err;
      });
      installSignalShutdown(() => host.close());
      await host.waitForClose();
      await Promise.race([readyWatch, Promise.resolve()]);
      const fatal = host.getFatalError() ?? readyError;
      if (fatal) throw fatal;
      return 0;
    }

    throw new Error(`Unknown subcommand "${sub}". Run "agentlink --help".`);
  } catch (err) {
    process.stderr.write(`[agentlink] ERROR ${errorMessage(err)}\n`);
    return 1;
  }
}
