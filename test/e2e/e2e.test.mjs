import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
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
});
