import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { describe, it } from "node:test";
import {
  AgentLinkTransport,
  chunkJsonRpcMessage,
  computeBindMac,
  crc32Hex,
  decryptRelayFrame,
  deriveRoomKeys,
  encodeNdjsonLine,
  encryptRelayFrame,
  extractDtlsFingerprints,
  formatPairingUri,
  generatePairing,
  NdjsonDecoder,
  parsePairingUri,
  RequestDeduplicator,
  sanitizeChildEnv,
  ToolPolicy,
  verifyBindMac,
  WireReassembler,
} from "../../dist/index.js";
import { DEFAULT_LIMITS, validateSignalUrl } from "../../dist/config.js";
import { BlindRelayDataPlane } from "../../dist/dataplane/relay-engine.js";
import { EventEmitter } from "node:events";
import { generateIdeConfig } from "../../dist/ide-configs.js";
import { isWireFrame } from "../../dist/protocol/wire.js";
import { decodeRoomSecret } from "../../dist/security/pairing.js";
import { redactSecrets } from "../../dist/security/redact.js";
import { ReliableSessionChannel } from "../../dist/session/reliable-channel.js";

describe("NDJSON O(n) Decoder", () => {
  it("handles split multibyte UTF-8, CRLF, and empty lines", () => {
    const dec = new NdjsonDecoder(1024);
    const full = Buffer.from('{"a":"hello 🚀"}\r\n\n{"b":2}\n', "utf8");
    const out = [];
    for (let i = 0; i < full.byteLength; i += 3) {
      out.push(...dec.push(full.subarray(i, Math.min(i + 3, full.byteLength))));
    }
    assert.deepEqual(out, ['{"a":"hello 🚀"}', '{"b":2}']);
    assert.equal(dec.hasPending(), false);
  });

  it("handles 4 MiB single line without quadratic stall", () => {
    const dec = new NdjsonDecoder(8 * 1024 * 1024);
    const payload = `{"big":"${"x".repeat(4 * 1024 * 1024)}"}\n`;
    const buf = Buffer.from(payload, "utf8");
    const out = [];
    for (let i = 0; i < buf.byteLength; i += 16384) {
      out.push(...dec.push(buf.subarray(i, Math.min(i + 16384, buf.byteLength))));
    }
    assert.equal(out.length, 1);
    assert.equal(out[0].length, payload.length - 1);
  });

  it("rejects oversized lines and resets state", () => {
    const dec = new NdjsonDecoder(16);
    assert.throws(() => dec.push(Buffer.from("x".repeat(20))), /maxMessageBytes/);
    assert.equal(dec.hasPending(), false);
    assert.deepEqual(dec.push(Buffer.from('{"ok":true}\n')), ['{"ok":true}']);
  });

  it("blocks CR/LF injection in encodeNdjsonLine", () => {
    assert.throws(() => encodeNdjsonLine('{"a":1}\n{"b":2}'), /CR or LF/);
    assert.equal(encodeNdjsonLine('{"a":1}'), '{"a":1}\n');
  });
});

describe("Wire Framing & Anti-DoS Reassembler", () => {
  it("round-trips opaque JSON containing constructor/prototype/__proto__ and BigInt-sized ints", () => {
    const raw =
      '{"jsonrpc":"2.0","id":9007199254740993123456,"result":{"constructor":"c","prototype":"p","__proto__":{"x":1},"blob":"' +
      "A".repeat(260_000) +
      '"}}';
    const frames = chunkJsonRpcMessage(raw, "ep1", 7, 3, 16_384);
    assert.ok(frames.length > 10);
    for (const f of frames) {
      assert.ok(JSON.stringify(f).length < 24_000, "each envelope must stay well below werift 65536 SCTP limit");
    }

    const re = new WireReassembler();
    // Reverse order + duplicate chunk
    const reversed = [...frames].reverse();
    reversed.splice(2, 0, frames[0]);
    let assembled = null;
    for (const f of reversed) {
      const res = re.push(f);
      if (res) assembled = res;
    }
    assert.ok(assembled);
    assert.equal(assembled.text, raw);
    assert.equal(assembled.seq, 7);
    assert.equal(assembled.ack, 3);
    re.clear();
  });

  it("detects CRC32 corruption and enforces maxMessageBytes & concurrency caps", () => {
    const frames = chunkJsonRpcMessage('{"x":"' + "z".repeat(40_000) + '"}', "ep1", 1, 0, 16_384);
    const last = { ...frames[frames.length - 1], c: crc32Hex(Buffer.from("tampered")) };
    const re = new WireReassembler({ maxMessageBytes: 100_000, maxConcurrentReassemblies: 2, reassemblyTimeoutMs: 5000 });
    for (let i = 0; i < frames.length - 1; i++) re.push(frames[i]);
    assert.throws(() => re.push(last), /CRC32/);

    assert.throws(
      () => re.push({ ...frames[0], l: 500_000 }),
      /maxMessageBytes/,
    );

    const a = chunkJsonRpcMessage('{"a":"' + "1".repeat(20_000) + '"}', "ep1", 2, 0, 16_384);
    const b = chunkJsonRpcMessage('{"b":"' + "2".repeat(20_000) + '"}', "ep1", 3, 0, 16_384);
    const c = chunkJsonRpcMessage('{"c":"' + "3".repeat(20_000) + '"}', "ep1", 4, 0, 16_384);
    re.push(a[0]);
    re.push(b[0]);
    assert.throws(() => re.push(c[0]), /concurrent/);
    re.clear();
  });

  it("rejects missing CRC32 checksum on single and final chunks", () => {
    const single = { ...chunkJsonRpcMessage('{"ok":true}', "ep1", 1, 0, 16_384)[0], c: "" };
    assert.equal(isWireFrame(single), false);
    const re = new WireReassembler();
    assert.throws(() => re.push(single), /CRC32/);

    const multi = chunkJsonRpcMessage('{"x":"' + "y".repeat(40_000) + '"}', "ep1", 2, 0, 16_384);
    const lastNoCrc = { ...multi[multi.length - 1], c: "" };
    assert.equal(isWireFrame(lastNoCrc), false);
    for (let i = 0; i < multi.length - 1; i++) re.push(multi[i]);
    assert.throws(() => re.push(lastNoCrc), /CRC32/);
    re.clear();
  });

  it("ensures default maxQueuedOutboundBytes covers maxMessageBytes", () => {
    assert.ok(DEFAULT_LIMITS.maxQueuedOutboundBytes >= DEFAULT_LIMITS.maxMessageBytes);
  });
});

describe("HKDF Pairing, DTLS Bind MAC, and Relay AES-256-GCM", () => {
  it("derives domain-separated keys and parses pairing URIs", () => {
    const bundle = generatePairing("wss://signal.example.com/ws", "auto");
    const uri = formatPairingUri(bundle);
    const parsed = parsePairingUri(uri);
    assert.equal(parsed.roomId, bundle.roomId);
    assert.equal(parsed.signalUrl, bundle.signalUrl);
    assert.equal(parsed.mode, "auto");
    assert.ok(parsed.roomSecret.equals(bundle.roomSecret));

    const keys = deriveRoomKeys(bundle.roomId, bundle.roomSecret);
    assert.equal(keys.signalAuthKey.equals(keys.e2eeKey), false);
    assert.equal(keys.e2eeKey.equals(keys.bindMacKey), false);
    assert.equal(keys.signalAuthKey.equals(keys.bindMacKey), false);
  });

  it("rejects DTLS fingerprint swap (MitM) in verifyBindMac", () => {
    const keys = deriveRoomKeys("room_12345678", randomBytes(32));
    const fpH = extractDtlsFingerprints("v=0\r\na=fingerprint:sha-256 AA:BB:CC\r\n");
    const fpB = extractDtlsFingerprints("v=0\r\na=fingerprint:sha-256 11:22:33\r\n");
    const transcript = {
      roomId: "room_12345678",
      transportKind: "webrtc",
      signerRole: "host",
      peerRole: "client",
      signerEpoch: "epH",
      peerEpoch: "epB",
      signerNonce: "nH",
      peerNonce: "nB",
      signerFingerprint: fpH,
      peerFingerprint: fpB,
    };
    const mac = computeBindMac(keys.bindMacKey, transcript);
    assert.equal(verifyBindMac(keys.bindMacKey, transcript, mac), true);
    assert.equal(
      verifyBindMac(keys.bindMacKey, { ...transcript, peerFingerprint: "sha-256 ff:ee:dd" }, mac),
      false,
    );
    const otherKeys = deriveRoomKeys("room_12345678", randomBytes(32));
    assert.equal(verifyBindMac(otherKeys.bindMacKey, transcript, mac), false);
  });

  it("encrypts/decrypts relay frames and rejects tamper/wrong direction", () => {
    const keys = deriveRoomKeys("room_12345678", randomBytes(32));
    const enc = encryptRelayFrame(keys.e2eeKey, "room_12345678", "h2c", 42n, '{"secret":"ok"}');
    assert.equal(enc.includes("secret"), false);
    const dec = decryptRelayFrame(keys.e2eeKey, "room_12345678", "h2c", enc);
    assert.equal(dec.seq, 42n);
    assert.equal(dec.plaintext, '{"secret":"ok"}');
    assert.throws(() => decryptRelayFrame(keys.e2eeKey, "room_12345678", "c2h", enc));
    const tampered = Buffer.from(enc, "base64url");
    tampered[tampered.byteLength - 1] ^= 0xff;
    assert.throws(() =>
      decryptRelayFrame(keys.e2eeKey, "room_12345678", "h2c", tampered.toString("base64url")),
    );
  });
});

describe("Policy, Dedup, URL Guards, Redaction, IDE Emitters", () => {
  it("enforces read-only, allowlist, and denylist on tools/list and tools/call", () => {
    const p = new ToolPolicy({ readOnly: true, denyTools: ["secret_read"] });
    assert.equal(p.evaluate("list_files").allowed, true);
    assert.equal(p.evaluate("delete_file").allowed, false);
    assert.equal(p.evaluate("secret_read").allowed, false);

    const listResp = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      result: { tools: [{ name: "list_files" }, { name: "delete_file" }, { name: "secret_read" }] },
    });
    const filtered = JSON.parse(p.filterToolsListResponse(listResp));
    assert.deepEqual(filtered.result.tools.map((t) => t.name), ["list_files"]);

    const allowOnly = new ToolPolicy({ allowTools: ["safe_query"] });
    assert.equal(allowOnly.evaluate("safe_query").allowed, true);
    assert.equal(allowOnly.evaluate("read_anything_else").allowed, false);
    assert.equal(allowOnly.evaluateMethod("initialize").allowed, true);
    assert.equal(allowOnly.evaluateMethod("tools/list").allowed, true);
    assert.equal(allowOnly.evaluateMethod("tools/call").allowed, true);
    assert.equal(allowOnly.evaluateMethod("notifications/initialized").allowed, true);
    assert.equal(allowOnly.evaluateMethod("resources/read").allowed, false);
    assert.equal(allowOnly.evaluateMethod("prompts/get").allowed, false);
    assert.equal(allowOnly.evaluateMethod("sampling/createMessage").allowed, false);

    // Explicit empty allowlist must fail closed (deny all tools), not disable policy.
    const emptyAllow = new ToolPolicy({ allowTools: [] });
    assert.equal(emptyAllow.isActive(), true);
    assert.equal(emptyAllow.evaluate("safe_query").allowed, false);
    assert.equal(emptyAllow.evaluateMethod("resources/read").allowed, false);

    // camelCase & acronym destructive names must be caught by --read-only.
    for (const bad of ["deleteUser", "writeFile", "dropTable", "dropDBTable", "runSql", "executeQuery", "gitPush", "resetDatabase"]) {
      assert.equal(p.evaluate(bad).allowed, false, `expected read-only to block ${bad}`);
    }
    for (const good of ["readFile", "getUser", "query_readonly", "echo_raw"]) {
      assert.equal(p.evaluate(good).allowed, true, `expected read-only to allow ${good}`);
    }
  });

  it("strips AgentLink and sensitive env vars unless allowlisted", () => {
    const clean = sanitizeChildEnv(
      {
        PATH: "/usr/bin",
        AGENTLINK_KEY: "supersecret",
        GITHUB_TOKEN: "ghp_secret",
        DATABASE_URL: "postgres://...",
        SUPABASE_SERVICE_ROLE_KEY: "sbp_secret",
        JWT_SECRET: "jwt_val",
        GROQ_API_KEY: "gsk_val",
        VERCEL_TOKEN: "vcp_val",
        AZURE_CLIENT_ID: "az_val",
        CUSTOM_API_KEY: "custom_val",
        NPM_CONFIG__AUTHTOKEN: "npm_val",
        KEEP_ME: "yes",
      },
      ["DATABASE_URL", "AGENTLINK_KEY"],
    );
    assert.equal(clean.PATH, "/usr/bin");
    assert.equal(clean.AGENTLINK_KEY, undefined);
    assert.equal(clean.GITHUB_TOKEN, undefined);
    assert.equal(clean.SUPABASE_SERVICE_ROLE_KEY, undefined);
    assert.equal(clean.JWT_SECRET, undefined);
    assert.equal(clean.GROQ_API_KEY, undefined);
    assert.equal(clean.VERCEL_TOKEN, undefined);
    assert.equal(clean.AZURE_CLIENT_ID, undefined);
    assert.equal(clean.CUSTOM_API_KEY, undefined);
    assert.equal(clean.NPM_CONFIG__AUTHTOKEN, undefined);
    assert.equal(clean.DATABASE_URL, "postgres://...");
    assert.equal(clean.KEEP_ME, "yes");
  });

  it("deduplicates in-flight and completed requests per epoch", () => {
    const dedup = new RequestDeduplicator();
    assert.deepEqual(dedup.checkOrMarkInFlight("e1", 1), { status: "new" });
    assert.deepEqual(dedup.checkOrMarkInFlight("e1", 1), { status: "in-flight" });
    dedup.recordCompleted("e1", 1, '{"ok":true}');
    assert.deepEqual(dedup.checkOrMarkInFlight("e1", 1), { status: "completed", response: '{"ok":true}' });
    assert.deepEqual(dedup.checkOrMarkInFlight("e2", 1), { status: "new" });

    // Custom epoch containing ':' must preserve exact pending IDs.
    assert.deepEqual(dedup.checkOrMarkInFlight("ns:ep1", 42), { status: "new" });
    assert.deepEqual(dedup.checkOrMarkInFlight("ns:ep1", "req:9"), { status: "new" });
    assert.deepEqual(dedup.getPendingIds(), [1, 42, "req:9"]);

    // Repeated recordCompleted for the same key must not double-count cachedBytes.
    const smallDedup = new RequestDeduplicator({ maxBytes: 120 });
    smallDedup.recordCompleted("e", 1, "a".repeat(60));
    smallDedup.recordCompleted("e", 1, "b".repeat(60));
    smallDedup.recordCompleted("e", 2, "c".repeat(60));
    assert.equal(smallDedup.checkOrMarkInFlight("e", 1).status, "completed");
    assert.equal(smallDedup.checkOrMarkInFlight("e", 2).status, "completed");
  });

  it("blocks plaintext non-loopback ws:// and redacts secrets", () => {
    assert.doesNotThrow(() => validateSignalUrl("wss://sig.example.com/ws"));
    assert.doesNotThrow(() => validateSignalUrl("ws://127.0.0.1:8787/ws"));
    assert.throws(() => validateSignalUrl("ws://evil.example.com:8787/ws"), /plaintext/);
    assert.throws(() => validateSignalUrl("http://127.0.0.1:8787/ws"), /Unsupported/);
    assert.throws(() => generatePairing("ws://evil.example.com:8787/ws"), /plaintext/);
    assert.doesNotThrow(() => generatePairing("ws://127.0.0.1:8787/ws"));
    assert.throws(() => decodeRoomSecret("!".repeat(50)), /base64url/);
    assert.throws(() => decodeRoomSecret(`${"A".repeat(20)} ${"A".repeat(25)}`), /base64url/);

    assert.equal(
      redactSecrets("agentlink://v1/room123456?s=wss://x/ws#SECRETVALUE Bearer abcdef123456"),
      "agentlink://v1/room123456?s=wss://x/ws#[REDACTED] Bearer [REDACTED]",
    );
    assert.equal(
      redactSecrets('--key "topsecret" --key=othersecret AGENTLINK_KEY: "envsecret" turns://u:p@host ?apiKey=k123'),
      '--key "[REDACTED]" --key=[REDACTED] AGENTLINK_KEY: "[REDACTED]" turns://u:[REDACTED]@host ?apiKey=[REDACTED]',
    );
  });

  it("rejects pending AgentLinkTransport.start() when close() is called early", async () => {
    const transport = new AgentLinkTransport({
      signalUrl: "ws://127.0.0.1:1/ws",
      roomId: "room_abort_test",
      roomSecret: randomBytes(32),
      role: "client",
      mode: "relay",
    });
    const startPromise = transport.start();
    await transport.close();
    await assert.rejects(() => startPromise, /closed before becoming ready|ECONNREFUSED|closed/i);
  });

  it("emits accurate IDE-specific config formats", () => {
    const ag = JSON.parse(
      generateIdeConfig({
        target: "antigravity",
        name: "my-db",
        signalUrl: "wss://sig.example.com/ws",
        roomId: "room12345678",
      }).snippet,
    );
    assert.equal("type" in ag.mcpServers["my-db"], false);

    const vs = JSON.parse(
      generateIdeConfig({
        target: "vscode",
        name: "my-db",
        signalUrl: "wss://sig.example.com/ws",
        roomId: "room12345678",
      }).snippet,
    );
    assert.equal(vs.servers["my-db"].type, "stdio");

    const zed = JSON.parse(
      generateIdeConfig({
        target: "zed",
        name: "my-db",
        signalUrl: "wss://sig.example.com/ws",
        roomId: "room12345678",
      }).snippet,
    );
    assert.ok(zed.context_servers["my-db"].command.path);

    const codex = generateIdeConfig({
      target: "codex",
      name: "my-db",
      signalUrl: "wss://sig.example.com/ws",
      roomId: "room12345678",
      windows: true,
    });
    assert.equal(codex.format, "toml");
    assert.ok(codex.snippet.includes("[mcp_servers.my-db]"));
    assert.ok(codex.snippet.includes('command = "cmd.exe"'));
  });
});

describe("ReliableSessionChannel & BlindRelayDataPlane Resilience", () => {
  function makeMockAdapter(localFp, remoteFp, sendFn = () => true) {
    const sent = [];
    const adapter = {
      kind: "relay",
      sent,
      open: true,
      isOpen() {
        return this.open;
      },
      sendFrame(frame) {
        if (!sendFn(frame, sent.length)) return false;
        sent.push(frame);
        return true;
      },
      getLocalFingerprint: () => localFp,
      getRemoteFingerprint: () => remoteFp,
      close() {
        this.open = false;
      },
    };
    return adapter;
  }

  function handshake(host, hostAdapter, client, clientAdapter) {
    host.attachAdapter(hostAdapter);
    client.attachAdapter(clientAdapter);
    host.handleAdapterOpen();
    client.handleAdapterOpen();
    const hHello = hostAdapter.sent.shift();
    const cHello = clientAdapter.sent.shift();
    host.handleFrame(cHello);
    client.handleFrame(hHello);
    const hAck = hostAdapter.sent.shift();
    const cAck = clientAdapter.sent.shift();
    host.handleFrame(cAck);
    client.handleFrame(hAck);
  }

  it("retries partial multi-chunk sends without stalling or duplicating chunks", async () => {
    const keys = deriveRoomKeys("room_retry_12345", randomBytes(32));
    let failOnce = true;
    const hostAdapter = makeMockAdapter("relay-e2ee:h2c", "relay-e2ee:c2h", (frame) => {
      if (frame.k === "da" && frame.n === 1 && failOnce) {
        failOnce = false;
        return false;
      }
      return true;
    });
    const clientAdapter = makeMockAdapter("relay-e2ee:c2h", "relay-e2ee:h2c");
    const received = [];
    const host = new ReliableSessionChannel({
      roomId: "room_retry_12345",
      role: "host",
      bindMacKey: keys.bindMacKey,
      callbacks: { onReady() {}, onMessage() {}, onFatalError(e) { throw e; }, onClose() {} },
    });
    const client = new ReliableSessionChannel({
      roomId: "room_retry_12345",
      role: "client",
      bindMacKey: keys.bindMacKey,
      callbacks: {
        onReady() {},
        onMessage(text) { received.push(text); },
        onFatalError(e) { throw e; },
        onClose() {},
      },
    });

    handshake(host, hostAdapter, client, clientAdapter);
    const big = JSON.stringify({ big: "z".repeat(40_000) });
    assert.equal(host.sendMessage(big), true);
    assert.equal(hostAdapter.sent.length, 1, "chunk 0 sent, chunk 1 deferred on backpressure");

    await new Promise((r) => setTimeout(r, 150));
    assert.ok(hostAdapter.sent.length >= 3, "deferred chunks retried automatically");
    const chunkIndices = hostAdapter.sent.filter((f) => f.k === "da").map((f) => f.n);
    assert.deepEqual(chunkIndices, [0, 1, 2], "chunks sent once in exact order");
    for (const f of hostAdapter.sent) client.handleFrame(f);
    assert.deepEqual(received, [big]);
    host.close(false);
    client.close(false);
  });

  it("debounces resync (rs) frames on bursts of out-of-order messages", () => {
    const keys = deriveRoomKeys("room_debounce_123", randomBytes(32));
    const hostAdapter = makeMockAdapter("relay-e2ee:h2c", "relay-e2ee:c2h");
    const clientAdapter = makeMockAdapter("relay-e2ee:c2h", "relay-e2ee:h2c");
    const host = new ReliableSessionChannel({
      roomId: "room_debounce_123",
      role: "host",
      bindMacKey: keys.bindMacKey,
      callbacks: { onReady() {}, onMessage() {}, onFatalError(e) { throw e; }, onClose() {} },
    });
    const client = new ReliableSessionChannel({
      roomId: "room_debounce_123",
      role: "client",
      bindMacKey: keys.bindMacKey,
      callbacks: { onReady() {}, onMessage() {}, onFatalError(e) { throw e; }, onClose() {} },
    });

    handshake(host, hostAdapter, client, clientAdapter);
    for (let seq = 2; seq <= 6; seq++) {
      const [frame] = chunkJsonRpcMessage(`{"seq":${seq}}`, client.sessionEpoch, seq, 0);
      host.handleFrame(frame);
    }
    const rsFrames = hostAdapter.sent.filter((f) => f.k === "rs");
    assert.equal(rsFrames.length, 1, "burst of 5 out-of-order frames emits only 1 rs");
    assert.equal(rsFrames[0].a, 0);
    host.close(false);
    client.close(false);
  });

  it("emits accurate close codes (4008 limit, 4002 protocol) instead of E2E_AUTH_FAILED", () => {
    const keys = deriveRoomKeys("room_codes_12345", randomBytes(32));
    const hostAdapter = makeMockAdapter("relay-e2ee:h2c", "relay-e2ee:c2h");
    const clientAdapter = makeMockAdapter("relay-e2ee:c2h", "relay-e2ee:h2c");
    const host = new ReliableSessionChannel({
      roomId: "room_codes_12345",
      role: "host",
      bindMacKey: keys.bindMacKey,
      limits: { ...DEFAULT_LIMITS, maxQueuedOutboundBytes: 64 },
      callbacks: { onReady() {}, onMessage() {}, onFatalError() {}, onClose() {} },
    });
    const client = new ReliableSessionChannel({
      roomId: "room_codes_12345",
      role: "client",
      bindMacKey: keys.bindMacKey,
      callbacks: { onReady() {}, onMessage() {}, onFatalError() {}, onClose() {} },
    });
    handshake(host, hostAdapter, client, clientAdapter);
    assert.equal(host.sendMessage(JSON.stringify({ x: "a".repeat(80) })), false);
    const limitClose = hostAdapter.sent.find((f) => f.k === "cl");
    assert.equal(limitClose.code, 4008);
    assert.equal(limitClose.reason, "RESOURCE_LIMIT");

    const host2 = new ReliableSessionChannel({
      roomId: "room_codes_12345",
      role: "host",
      bindMacKey: keys.bindMacKey,
      callbacks: { onReady() {}, onMessage() {}, onFatalError() {}, onClose() {} },
    });
    const client2 = new ReliableSessionChannel({
      roomId: "room_codes_12345",
      role: "client",
      bindMacKey: keys.bindMacKey,
      callbacks: { onReady() {}, onMessage() {}, onFatalError() {}, onClose() {} },
    });
    const ha2 = makeMockAdapter("relay-e2ee:h2c", "relay-e2ee:c2h");
    const ca2 = makeMockAdapter("relay-e2ee:c2h", "relay-e2ee:h2c");
    handshake(host2, ha2, client2, ca2);
    const [badCrc] = chunkJsonRpcMessage('{"ok":true}', client2.sessionEpoch, 1, 0);
    host2.handleFrame({ ...badCrc, c: "deadbeef" });
    const protoClose = ha2.sent.find((f) => f.k === "cl");
    assert.equal(protoClose.code, 4002);
    assert.equal(protoClose.reason, "PROTOCOL_ERROR");
  });

  it("rotates peer sessionEpoch cleanly after graceful close and verified ea HMAC", () => {
    const keys = deriveRoomKeys("room_rotate_1234", randomBytes(32));
    const rotated = [];
    const disconnected = [];
    const received = [];
    const host = new ReliableSessionChannel({
      roomId: "room_rotate_1234",
      role: "host",
      bindMacKey: keys.bindMacKey,
      callbacks: {
        onReady() {},
        onMessage(text, epoch) { received.push({ text, epoch }); },
        onPeerEpochRotated(prev, next) { rotated.push({ prev, next }); },
        onPeerDisconnected(reason) { disconnected.push(reason); },
        onFatalError(e) { throw e; },
        onClose() {},
      },
    });
    const client1 = new ReliableSessionChannel({
      roomId: "room_rotate_1234",
      role: "client",
      bindMacKey: keys.bindMacKey,
      epoch: "epoch_one",
      callbacks: { onReady() {}, onMessage() {}, onFatalError(e) { throw e; }, onClose() {} },
    });
    const ha1 = makeMockAdapter("relay-e2ee:h2c", "relay-e2ee:c2h");
    const ca1 = makeMockAdapter("relay-e2ee:c2h", "relay-e2ee:h2c");
    handshake(host, ha1, client1, ca1);
    client1.sendMessage('{"from":"c1"}');
    host.handleFrame(ca1.sent.shift());
    assert.deepEqual(received, [{ text: '{"from":"c1"}', epoch: "epoch_one" }]);

    // Graceful client close keeps host alive waiting for next session.
    host.handleFrame({ v: 1, k: "cl", code: 1000, reason: "stdin_eof" });
    assert.deepEqual(disconnected, ["stdin_eof"]);

    // Second client connects with a new epoch.
    const client2 = new ReliableSessionChannel({
      roomId: "room_rotate_1234",
      role: "client",
      bindMacKey: keys.bindMacKey,
      epoch: "epoch_two",
      callbacks: { onReady() {}, onMessage() {}, onFatalError(e) { throw e; }, onClose() {} },
    });
    const ha2 = makeMockAdapter("relay-e2ee:h2c", "relay-e2ee:c2h");
    const ca2 = makeMockAdapter("relay-e2ee:c2h", "relay-e2ee:h2c");
    handshake(host, ha2, client2, ca2);
    assert.deepEqual(rotated, [{ prev: "epoch_one", next: "epoch_two" }]);
    client2.sendMessage('{"from":"c2"}');
    host.handleFrame(ca2.sent.shift());
    assert.deepEqual(received, [
      { text: '{"from":"c1"}', epoch: "epoch_one" },
      { text: '{"from":"c2"}', epoch: "epoch_two" },
    ]);
    host.close(false);
    client2.close(false);
  });

  it("defers relay onOpen until welcome and uses strictly monotonic sequences across restarts", () => {
    const keys = deriveRoomKeys("room_relay_seq_1", randomBytes(32));
    const sig = new EventEmitter();
    sig.isAuthenticated = false;
    sig.isRelayEnabled = false;
    const sent = [];
    sig.sendRelay = (data) => {
      sent.push(data);
      return true;
    };
    let opens = 0;
    const r1 = new BlindRelayDataPlane({
      signal: sig,
      roomId: "room_relay_seq_1",
      role: "host",
      e2eeKey: keys.e2eeKey,
      targetPeerId: "c1",
      callbacks: { onOpen: () => { opens++; }, onFrame() {}, onClose() {}, onError(e) { throw e; } },
    });
    r1.start();
    assert.equal(opens, 0, "must not fire onOpen before signaling auth completes");
    sig.isAuthenticated = true;
    sig.isRelayEnabled = true;
    sig.emit("welcome");
    assert.equal(opens, 1, "fires onOpen once welcome arrives");
    r1.sendFrame({ v: 1, k: "pg", ts: 1 });
    const seq1 = decryptRelayFrame(keys.e2eeKey, "room_relay_seq_1", "h2c", sent[0]).seq;
    r1.close();

    const r2 = new BlindRelayDataPlane({
      signal: sig,
      roomId: "room_relay_seq_1",
      role: "host",
      e2eeKey: keys.e2eeKey,
      targetPeerId: "c1",
      callbacks: { onOpen() {}, onFrame() {}, onClose() {}, onError(e) { throw e; } },
    });
    r2.sendFrame({ v: 1, k: "pg", ts: 2 });
    const seq2 = decryptRelayFrame(keys.e2eeKey, "room_relay_seq_1", "h2c", sent[1]).seq;
    assert.ok(seq2 > seq1, `expected recreated adapter seq ${seq2} > ${seq1}`);
    r2.close();
  });
});
