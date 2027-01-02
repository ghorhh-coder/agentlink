import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { PassThrough } from "node:stream";
import { after, before, describe, it } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import {
  AgentLinkTransport,
  createSignalServer,
  runBridge,
  runHost,
} from "../../dist/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DEMO_SERVER = join(__dirname, "demo-mcp-server.mjs");
const CLI_BIN = join(__dirname, "..", "..", "bin", "agentlink.mjs");

function createRpcDriver(input, outputLines) {
  const waiters = new Map();
  let nextId = 1;
  return {
    handleLine(raw) {
      const msg = JSON.parse(raw);
      const w = waiters.get(msg.id);
      if (w) {
        waiters.delete(msg.id);
        w.resolve({ msg, raw });
      }
      outputLines.push(raw);
    },
    call(method, params) {
      const id = nextId++;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          waiters.delete(id);
          reject(new Error(`RPC timeout for ${method} (id=${id})`));
        }, 15_000);
        waiters.set(id, {
          resolve: (v) => {
            clearTimeout(timer);
            resolve(v);
          },
        });
        input.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
      });
    },
    notify(method, params) {
      input.write(`${JSON.stringify({ jsonrpc: "2.0", method, params })}\n`);
    },
  };
}

describe("AgentLink End-to-End (Real werift P2P + Blind E2EE Relay + CLI)", () => {
  let server;

  before(async () => {
    server = await createSignalServer({
      host: "127.0.0.1",
      port: 0,
      enableRelay: true,
    });
  });

  after(async () => {
    await server.close();
  });

  it("completes full MCP round-trip over real werift P2P with zero globalThis pollution", async () => {
    assert.equal("RTCPeerConnection" in globalThis, false);
    const roomId = `room_p2p_${randomBytes(6).toString("hex")}`;
    const roomSecret = randomBytes(32);
    const prevKey = process.env.AGENTLINK_KEY;
    const prevGh = process.env.GITHUB_TOKEN;
    process.env.AGENTLINK_KEY = "SHOULD_NOT_LEAK_TO_CHILD";
    process.env.GITHUB_TOKEN = "ghp_SHOULD_NOT_LEAK";

    const stdin = new PassThrough();
    const outLines = [];
    const rpc = createRpcDriver(stdin, outLines);

    let host;
    let bridge;
    try {
      host = await runHost({
        signalUrl: server.url,
        roomId,
        roomSecret,
        command: process.execPath,
        args: [DEMO_SERVER],
        mode: "p2p",
        iceServers: [], // Local loopback ICE candidates only (deterministic offline CI).
        policy: { readOnly: true },
      });
      bridge = await runBridge({
        signalUrl: server.url,
        roomId,
        roomSecret,
        mode: "p2p",
        iceServers: [],
        input: stdin,
        outputLine: (line) => rpc.handleLine(line),
      });

      const [hostKind, bridgeKind] = await Promise.all([
        host.waitUntilReady(),
        bridge.waitUntilReady(),
      ]);
      assert.equal(hostKind, "webrtc");
      assert.equal(bridgeKind, "webrtc");
      assert.equal("RTCPeerConnection" in globalThis, false);

      const init = await rpc.call("initialize", {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "test-client", version: "1.0.0" },
      });
      assert.equal(init.msg.result.serverInfo.name, "agentlink-demo-mcp");
      rpc.notify("notifications/initialized", {});

      // Policy filter on tools/list
      const list = await rpc.call("tools/list", {});
      const names = list.msg.result.tools.map((t) => t.name);
      assert.ok(names.includes("echo_raw"));
      assert.equal(names.includes("delete_everything"), false);

      // Policy enforcement on tools/call
      const denied = await rpc.call("tools/call", { name: "delete_everything", arguments: {} });
      assert.equal(denied.msg.error.code, -32001);

      // Secret stripping verification
      const envRes = await rpc.call("tools/call", { name: "env_check", arguments: {} });
      assert.deepEqual(JSON.parse(envRes.msg.result.content[0].text), {
        hasAgentLinkKey: false,
        hasGithubToken: false,
      });

      // Large payload (> 250 KiB) + constructor/prototype keys + BigInt-sized integer preserved verbatim
      const bigText = "PAYLOAD-" + "🚀x".repeat(65_000);
      const echo = await rpc.call("tools/call", { name: "echo_raw", arguments: { text: bigText } });
      assert.equal(echo.msg.result.content[0].text, bigText);
      assert.equal(echo.msg.result.meta.constructor, "ok");
      assert.equal(echo.msg.result.meta.prototype, "ok");
      assert.ok(echo.raw.includes("9007199254740993123456"), "raw > MAX_SAFE_INTEGER preserved verbatim");

      // Fail-fast on child crash — and completed requests must NOT emit spurious -32000 errors.
      const crashed = await rpc.call("tools/call", { name: "crash_now", arguments: {} });
      assert.equal(crashed.msg.error.code, -32000);
      await new Promise((r) => setTimeout(r, 120));
      const crashErrors = outLines
        .map((l) => JSON.parse(l))
        .filter((m) => m.error?.code === -32000);
      assert.equal(crashErrors.length, 1, "only the in-flight crash_now call should emit -32000");
    } finally {
      if (prevKey === undefined) delete process.env.AGENTLINK_KEY;
      else process.env.AGENTLINK_KEY = prevKey;
      if (prevGh === undefined) delete process.env.GITHUB_TOKEN;
      else process.env.GITHUB_TOKEN = prevGh;
      await bridge?.close();
      await host?.close();
      stdin.end();
    }
  });

  it("transfers ciphertext only in blind WSS-443 relay fallback mode", async () => {
    const observedRelayFrames = [];
    const origEmit = server.wss.emit;
    const roomId = `room_rel_${randomBytes(6).toString("hex")}`;
    const roomSecret = randomBytes(32);

    // Tap raw WS messages server-side to confirm zero plaintext leakage.
    const spyListener = (ws) => {
      ws.on("message", (raw) => observedRelayFrames.push(raw.toString("utf8")));
    };
    server.wss.on("connection", spyListener);

    const stdin = new PassThrough();
    const outLines = [];
    const rpc = createRpcDriver(stdin, outLines);

    const host = await runHost({
      signalUrl: server.url,
      roomId,
      roomSecret,
      command: process.execPath,
      args: [DEMO_SERVER],
      mode: "relay",
    });
    const bridge = await runBridge({
      signalUrl: server.url,
      roomId,
      roomSecret,
      mode: "relay",
      input: stdin,
      outputLine: (line) => rpc.handleLine(line),
    });

    try {
      const [hk, bk] = await Promise.all([host.waitUntilReady(), bridge.waitUntilReady()]);
      assert.equal(hk, "relay");
      assert.equal(bk, "relay");

      const marker = "TOP_SECRET_CANARY_9f8e7d6c5b4a";
      const echo = await rpc.call("tools/call", { name: "echo_raw", arguments: { text: marker } });
      assert.equal(echo.msg.result.content[0].text, marker);
      assert.ok(observedRelayFrames.some((f) => f.includes('"type":"relay"')));
      assert.equal(
        observedRelayFrames.some((f) => f.includes(marker) || f.includes("echo_raw")),
        false,
        "relay server must never observe plaintext MCP payloads",
      );
    } finally {
      server.wss.off("connection", spyListener);
      assert.equal(server.wss.emit, origEmit);
      await bridge.close();
      await host.close();
      stdin.end();
    }
  });

  it("fails closed when bridge uses wrong room secret", async () => {
    const roomId = `room_badkey_${randomBytes(6).toString("hex")}`;
    const goodSecret = randomBytes(32);
    const badSecret = randomBytes(32);

    let host;
    let bridge;
    try {
      host = await runHost({
        signalUrl: server.url,
        roomId,
        roomSecret: goodSecret,
        command: process.execPath,
        args: [DEMO_SERVER],
        mode: "relay",
      });
      await assert.rejects(
        async () => {
          bridge = await runBridge({
            signalUrl: server.url,
            roomId,
            roomSecret: badSecret,
            mode: "relay",
            input: new PassThrough(),
            outputLine: () => {},
          });
          await bridge.waitUntilReady();
        },
        /AUTH_FAILED|E2E/,
      );
    } finally {
      await bridge?.close();
      await host?.close();
    }
  });

  it("works as a drop-in @modelcontextprotocol/sdk AgentLinkTransport with Client", async () => {
    const roomId = `room_sdk_${randomBytes(6).toString("hex")}`;
    const roomSecret = randomBytes(32);

    const host = await runHost({
      signalUrl: server.url,
      roomId,
      roomSecret,
      command: process.execPath,
      args: [DEMO_SERVER],
      mode: "relay",
    });

    const transport = new AgentLinkTransport({
      signalUrl: server.url,
      roomId,
      roomSecret,
      role: "client",
      mode: "relay",
    });
    const client = new Client({ name: "sdk-dropin-test", version: "1.0.0" });

    try {
      await client.connect(transport);
      const list = await client.listTools();
      assert.ok(list.tools.some((t) => t.name === "echo_raw"));
    } finally {
      await client.close();
      await host.close();
    }
  });

  it("keeps CLI bridge stdout 100% pure LF-delimited JSON-RPC even at debug log level", async () => {
    const roomId = `room_cli_${randomBytes(6).toString("hex")}`;
    const roomSecret = randomBytes(32);

    const host = await runHost({
      signalUrl: server.url,
      roomId,
      roomSecret,
      command: process.execPath,
      args: [DEMO_SERVER],
      mode: "relay",
    });

    const cli = spawn(
      process.execPath,
      [
        CLI_BIN,
        "bridge",
        "--signal",
        server.url,
        "--room",
        roomId,
        "--mode",
        "relay",
        "--log-level",
        "debug",
      ],
      {
        env: { ...process.env, AGENTLINK_KEY: roomSecret.toString("base64url") },
        stdio: ["pipe", "pipe", "pipe"],
      },
    );

    let stdoutRaw = "";
    cli.stdout.on("data", (d) => {
      stdoutRaw += d.toString("utf8");
    });

    try {
      const response = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("CLI bridge timeout")), 15_000);
        let buf = "";
        cli.stdout.on("data", (chunk) => {
          buf += chunk.toString("utf8");
          const nl = buf.indexOf("\n");
          if (nl !== -1) {
            clearTimeout(timer);
            resolve(buf.slice(0, nl));
          }
        });
        cli.stdin.write(
          `${JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "initialize",
            params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "cli", version: "1" } },
          })}\n`,
        );
      });

      const parsed = JSON.parse(response);
      assert.equal(parsed.result.serverInfo.name, "agentlink-demo-mcp");
      assert.equal(stdoutRaw.includes("\r\n"), false, "stdout must use LF only");
      for (const line of stdoutRaw.split("\n").filter(Boolean)) {
        assert.doesNotThrow(() => JSON.parse(line), `non-JSON leaked to stdout: ${line}`);
      }
    } finally {
      cli.stdin.end();
      await new Promise((r) => cli.once("exit", r));
      await host.close();
    }
  });

  it("exits non-zero from CLI bridge on fatal E2E auth failure", async () => {
    const roomId = `room_cli_bad_${randomBytes(6).toString("hex")}`;
    const goodSecret = randomBytes(32);
    const badSecret = randomBytes(32);

    const host = await runHost({
      signalUrl: server.url,
      roomId,
      roomSecret: goodSecret,
      command: process.execPath,
      args: [DEMO_SERVER],
      mode: "relay",
    });

    const cli = spawn(
      process.execPath,
      [CLI_BIN, "bridge", "--signal", server.url, "--room", roomId, "--mode", "relay"],
      {
        env: { ...process.env, AGENTLINK_KEY: badSecret.toString("base64url") },
        stdio: ["pipe", "pipe", "pipe"],
      },
    );

    try {
      const code = await new Promise((resolve) => cli.once("exit", resolve));
      assert.equal(code, 1);
    } finally {
      await host.close();
    }
  });

  it("blocks JSON-RPC batch arrays, missing toolName, id:null calls, and non-tool methods under --allow-tools", async () => {
    const roomId = `room_policy_${randomBytes(6).toString("hex")}`;
    const roomSecret = randomBytes(32);
    const stdin = new PassThrough();
    const outLines = [];
    const rpc = createRpcDriver(stdin, outLines);

    const host = await runHost({
      signalUrl: server.url,
      roomId,
      roomSecret,
      command: process.execPath,
      args: [DEMO_SERVER],
      mode: "relay",
      policy: { allowTools: ["echo_raw"] },
    });
    const bridge = await runBridge({
      signalUrl: server.url,
      roomId,
      roomSecret,
      mode: "relay",
      input: stdin,
      outputLine: (line) => rpc.handleLine(line),
    });

    try {
      await Promise.all([host.waitUntilReady(), bridge.waitUntilReady()]);

      // Batch array bypass attempt
      const batchResp = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("batch response timeout")), 5000);
        const orig = rpc.handleLine.bind(rpc);
        rpc.handleLine = (raw) => {
          const parsed = JSON.parse(raw);
          if (parsed.id === null && parsed.error?.code === -32600) {
            clearTimeout(timer);
            rpc.handleLine = orig;
            resolve(parsed);
            return;
          }
          orig(raw);
        };
        stdin.write(
          JSON.stringify([
            { jsonrpc: "2.0", id: 99, method: "tools/call", params: { name: "delete_everything", arguments: {} } },
          ]) + "\n",
        );
      });
      assert.equal(batchResp.error.code, -32600);

      // Non-tool method denied under strict allowTools
      const resRead = await rpc.call("resources/read", { uri: "file:///etc/passwd" });
      assert.equal(resRead.msg.error.code, -32001);

      // tools/call with missing/non-string params.name denied
      const missingName = await rpc.call("tools/call", { name: 123, arguments: {} });
      assert.equal(missingName.msg.error.code, -32001);

      // Allowed tool still succeeds (proves host remained healthy and id:null call was not executed)
      stdin.write(
        JSON.stringify({ jsonrpc: "2.0", id: null, method: "tools/call", params: { name: "crash_now", arguments: {} } }) +
          "\n",
      );
      const ok = await rpc.call("tools/call", { name: "echo_raw", arguments: { text: "still-alive" } });
      assert.equal(ok.msg.result.content[0].text, "still-alive");
    } finally {
      await bridge.close();
      await host.close();
      stdin.end();
    }
  });

  it("cleans up spawned child MCP process when runHost connector.start() fails", async () => {
    const pidFile = join(tmpdir(), `agentlink-orphan-${randomBytes(6).toString("hex")}.pid`);
    const script = `require("node:fs").writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setInterval(() => {}, 10000);`;
    await assert.rejects(() =>
      runHost({
        signalUrl: "ws://127.0.0.1:1/ws",
        roomId: `room_orphan_${randomBytes(6).toString("hex")}`,
        roomSecret: randomBytes(32),
        command: process.execPath,
        args: ["-e", script],
        mode: "relay",
      }),
    );
    // Give Node a moment if the child was still starting when killed.
    await new Promise((r) => setTimeout(r, 150));
    if (existsSync(pidFile)) {
      const pid = Number(readFileSync(pidFile, "utf8").trim());
      try {
        unlinkSync(pidFile);
      } catch {
        // Ignore cleanup failure.
      }
      assert.throws(() => process.kill(pid, 0), /ESRCH/, `orphan child PID ${pid} should have been killed`);
    }
  });

  it("parses boolean flags before positionals and rejects invalid --p2p-timeout-ms in CLI", async () => {
    const initCode = await new Promise((resolve) => {
      const proc = spawn(
        process.execPath,
        [CLI_BIN, "init", "--windows", "antigravity", "--signal", "wss://sig.example.com/ws", "--room", "room12345678"],
        { stdio: ["ignore", "pipe", "pipe"] },
      );
      proc.once("exit", resolve);
    });
    assert.equal(initCode, 0);

    const badTimeoutCode = await new Promise((resolve) => {
      const proc = spawn(
        process.execPath,
        [
          CLI_BIN,
          "bridge",
          "--signal",
          server.url,
          "--room",
          "room_timeout_1234",
          "--p2p-timeout-ms",
          "abc",
        ],
        {
          env: { ...process.env, AGENTLINK_KEY: randomBytes(32).toString("base64url") },
          stdio: ["ignore", "pipe", "pipe"],
        },
      );
      proc.once("exit", resolve);
    });
    assert.equal(badTimeoutCode, 1);

    const emptyAllowCode = await new Promise((resolve) => {
      const proc = spawn(
        process.execPath,
        [
          CLI_BIN,
          "host",
          "--signal",
          server.url,
          "--room",
          "room_allow_empty_1",
          "--allow-tools",
          "--read-only",
          "--",
          process.execPath,
          DEMO_SERVER,
        ],
        {
          env: { ...process.env, AGENTLINK_KEY: randomBytes(32).toString("base64url") },
          stdio: ["ignore", "pipe", "pipe"],
        },
      );
      proc.once("exit", resolve);
    });
    assert.equal(emptyAllowCode, 1);
  });

  it("exits non-zero from CLI bridge on post-ready fatal session error", async () => {
    const roomId = `room_post_fatal_${randomBytes(6).toString("hex")}`;
    const roomSecret = randomBytes(32);

    const host = await runHost({
      signalUrl: server.url,
      roomId,
      roomSecret,
      command: process.execPath,
      args: [DEMO_SERVER],
      mode: "relay",
      limits: {
        maxChunkBytes: 16 * 1024,
        maxMessageBytes: 16 * 1024 * 1024,
        maxConcurrentReassemblies: 16,
        reassemblyTimeoutMs: 30_000,
        maxReplayBufferMessages: 256,
        maxReplayBufferBytes: 4 * 1024 * 1024,
        maxQueuedOutboundBytes: 16 * 1024 * 1024,
        signalMaxPayloadBytes: 64 * 1024,
        relayMaxPayloadBytes: 128 * 1024,
        signalAuthTimeoutMs: 5_000,
        reconnectGraceMs: 200,
        clockSkewWarnMs: 10_000,
        clockSkewFallbackMs: 45_000,
        shutdownTimeoutMs: 3_000,
      },
    });

    const cli = spawn(
      process.execPath,
      [CLI_BIN, "bridge", "--signal", server.url, "--room", roomId, "--mode", "relay"],
      {
        env: { ...process.env, AGENTLINK_KEY: roomSecret.toString("base64url") },
        stdio: ["pipe", "pipe", "pipe"],
      },
    );

    try {
      // Wait for CLI to complete MCP initialize (post-ready), then send malformed/oversized NDJSON or wait for host drop.
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("init timeout")), 10_000);
        cli.stdout.once("data", () => {
          clearTimeout(timer);
          resolve();
        });
        cli.stdin.write(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "initialize",
            params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "pf", version: "1" } },
          }) + "\n",
        );
      });

      // Trigger post-ready fatal error on CLI bridge by exceeding default 16 MiB outbound queue cap with two 9 MiB requests.
      // Ignore EOF/EPIPE if the child exits fatally mid-write before the second payload finishes flushing.
      cli.stdin.on("error", () => {});
      const nineMb = "x".repeat(9 * 1024 * 1024);
      cli.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "echo_raw", arguments: { text: nineMb } } }) + "\n");
      cli.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "echo_raw", arguments: { text: nineMb } } }) + "\n");

      const code = await new Promise((resolve) => cli.once("exit", resolve));
      assert.equal(code, 1);
    } finally {
      await host.close();
    }
  });

  it("keeps live direct P2P WebRTC running even after the signaling server is killed", async () => {
    const dedicated = await createSignalServer({
      host: "127.0.0.1",
      port: 0,
      enableRelay: true,
    });
    const roomId = `room_sigkill_${randomBytes(6).toString("hex")}`;
    const roomSecret = randomBytes(32);
    const stdin = new PassThrough();
    const outLines = [];
    const rpc = createRpcDriver(stdin, outLines);

    let host;
    let bridge;
    try {
      host = await runHost({
        signalUrl: dedicated.url,
        roomId,
        roomSecret,
        command: process.execPath,
        args: [DEMO_SERVER],
        mode: "p2p",
        iceServers: [],
      });
      bridge = await runBridge({
        signalUrl: dedicated.url,
        roomId,
        roomSecret,
        mode: "p2p",
        iceServers: [],
        input: stdin,
        outputLine: (line) => rpc.handleLine(line),
      });
      const [hk, bk] = await Promise.all([host.waitUntilReady(), bridge.waitUntilReady()]);
      assert.equal(hk, "webrtc");
      assert.equal(bk, "webrtc");

      const first = await rpc.call("tools/call", { name: "echo_raw", arguments: { text: "before-kill" } });
      assert.equal(first.msg.result.content[0].text, "before-kill");

      // Kill the signaling server completely mid-session.
      await dedicated.close();
      await new Promise((r) => setTimeout(r, 150));

      const second = await rpc.call("tools/call", { name: "echo_raw", arguments: { text: "after-kill" } });
      assert.equal(second.msg.result.content[0].text, "after-kill");
    } finally {
      await bridge?.close();
      await host?.close();
      stdin.end();
      await dedicated.close().catch(() => {});
    }
  });

  it("keeps host alive across IDE bridge close and rotates cleanly to a new peer sessionEpoch", async () => {
    const roomId = `room_reconn_${randomBytes(6).toString("hex")}`;
    const roomSecret = randomBytes(32);
    const host = await runHost({
      signalUrl: server.url,
      roomId,
      roomSecret,
      command: process.execPath,
      args: [DEMO_SERVER],
      mode: "relay",
    });

    const stdin1 = new PassThrough();
    const out1 = [];
    const rpc1 = createRpcDriver(stdin1, out1);
    const bridge1 = await runBridge({
      signalUrl: server.url,
      roomId,
      roomSecret,
      mode: "relay",
      input: stdin1,
      outputLine: (line) => rpc1.handleLine(line),
    });

    try {
      await Promise.all([host.waitUntilReady(), bridge1.waitUntilReady()]);
      const r1 = await rpc1.call("tools/call", { name: "echo_raw", arguments: { text: "from-bridge-1" } });
      assert.equal(r1.msg.result.content[0].text, "from-bridge-1");
      await bridge1.close();
      stdin1.end();
      await new Promise((r) => setTimeout(r, 120));

      // Second bridge process connects with a brand-new peerId + sessionEpoch against the SAME host.
      const stdin2 = new PassThrough();
      const out2 = [];
      const rpc2 = createRpcDriver(stdin2, out2);
      const bridge2 = await runBridge({
        signalUrl: server.url,
        roomId,
        roomSecret,
        mode: "relay",
        input: stdin2,
        outputLine: (line) => rpc2.handleLine(line),
      });
      try {
        await bridge2.waitUntilReady();
        const r2 = await rpc2.call("tools/call", { name: "echo_raw", arguments: { text: "from-bridge-2" } });
        assert.equal(r2.msg.result.content[0].text, "from-bridge-2");
      } finally {
        await bridge2.close();
        stdin2.end();
      }
    } finally {
      await host.close();
    }
  });
});
