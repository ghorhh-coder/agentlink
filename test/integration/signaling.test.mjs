import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createConnection } from "node:net";
import { after, before, describe, it } from "node:test";
import WebSocket from "ws";
import { computeSignalAuthMac } from "../../dist/security/pairing.js";
import { createSignalServer, deriveRoomKeys } from "../../dist/index.js";

function openWsClient(url, headers) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, { headers });
    const queue = [];
    const waiters = [];
    // Attach message listener synchronously so immediate server challenge frames are never missed.
    ws.on("message", (data) => {
      const parsed = JSON.parse(data.toString("utf8"));
      const w = waiters.shift();
      if (w) w.resolve(parsed);
      else queue.push(parsed);
    });
    ws.once("open", () => {
      resolve({
        ws,
        nextMessage() {
          if (queue.length > 0) return Promise.resolve(queue.shift());
          return new Promise((res, rej) => {
            waiters.push({ resolve: res, reject: rej });
            ws.once("error", rej);
          });
        },
        send(obj) {
          ws.send(JSON.stringify(obj));
        },
        waitClose() {
          return new Promise((res) => {
            if (ws.readyState === WebSocket.CLOSED) return res({ code: 1006, reason: "" });
            ws.once("close", (code, reason) => res({ code, reason: reason.toString("utf8") }));
          });
        },
      });
    });
    ws.once("error", reject);
  });
}

describe("Signaling Server Security & Protocol", () => {
  let server;
  let relayOffServer;

  before(async () => {
    server = await createSignalServer({
      host: "127.0.0.1",
      port: 0,
      enableRelay: true,
      authTimeoutMs: 400,
    });
    relayOffServer = await createSignalServer({
      host: "127.0.0.1",
      port: 0,
      enableRelay: false,
    });
  });

  after(async () => {
    await server.close();
    await relayOffServer.close();
  });

  it("serves /healthz with metadata only", async () => {
    const resp = await fetch(`http://127.0.0.1:${server.port}/healthz`);
    assert.equal(resp.status, 200);
    const body = await resp.json();
    assert.equal(body.ok, true);
    assert.equal(body.relayEnabled, true);
    assert.equal(typeof body.serverTime, "number");
  });

  it("blocks CSWSH upgrades from disallowed browser Origin headers", async () => {
    await assert.rejects(
      () => openWsClient(server.url, { Origin: "https://evil.example" }),
      /403/,
    );
  });

  it("evicts silent unauthenticated sockets on auth timeout", async () => {
    const c = await openWsClient(server.url);
    const challenge = await c.nextMessage();
    assert.equal(challenge.type, "challenge");
    const err = await c.nextMessage();
    assert.equal(err.type, "error");
    assert.equal(err.code, "AUTH_TIMEOUT");
    const closed = await c.waitClose();
    assert.equal(closed.code, 4001);
  });

  it("rejects wrong room authId and active role hijacking", async () => {
    const roomId = "room_sec_test_1";
    const k1 = deriveRoomKeys(roomId, randomBytes(32));
    const k2 = deriveRoomKeys(roomId, randomBytes(32));

    const host = await openWsClient(server.url);
    const chH = await host.nextMessage();
    host.send({
      type: "auth",
      roomId,
      role: "host",
      peerId: "host-1",
      authId: k1.authId,
      mac: computeSignalAuthMac(k1.authId, "host", roomId, "host-1", chH.nonce),
    });
    const welcome = await host.nextMessage();
    assert.equal(welcome.type, "welcome");

    // Wrong authId
    const attacker = await openWsClient(server.url);
    const chA = await attacker.nextMessage();
    attacker.send({
      type: "auth",
      roomId,
      role: "client",
      peerId: "evil-1",
      authId: k2.authId,
      mac: computeSignalAuthMac(k2.authId, "client", roomId, "evil-1", chA.nonce),
    });
    const errA = await attacker.nextMessage();
    assert.equal(errA.code, "AUTH_FAILED");
    await attacker.waitClose();

    // Duplicate host hijack
    const dupHost = await openWsClient(server.url);
    const chD = await dupHost.nextMessage();
    dupHost.send({
      type: "auth",
      roomId,
      role: "host",
      peerId: "host-2",
      authId: k1.authId,
      mac: computeSignalAuthMac(k1.authId, "host", roomId, "host-2", chD.nonce),
    });
    const errD = await dupHost.nextMessage();
    assert.equal(errD.code, "ROLE_OCCUPIED");
    await dupHost.waitClose();

    host.ws.close();
    await host.waitClose();
  });

  it("rejects binary frames and disabled relay attempts", async () => {
    const c = await openWsClient(relayOffServer.url);
    const ch = await c.nextMessage();
    const roomId = "room_relay_off_1";
    const keys = deriveRoomKeys(roomId, randomBytes(32));
    c.send({
      type: "auth",
      roomId,
      role: "host",
      peerId: "h1",
      authId: keys.authId,
      mac: computeSignalAuthMac(keys.authId, "host", roomId, "h1", ch.nonce),
    });
    await c.nextMessage();
    c.send({ type: "relay", data: "YWJj" });
    const err = await c.nextMessage();
    assert.equal(err.code, "RELAY_DISABLED");
    await c.waitClose();

    const bin = await openWsClient(relayOffServer.url);
    await bin.nextMessage();
    bin.ws.send(Buffer.from([1, 2, 3]));
    const binErr = await bin.nextMessage();
    assert.equal(binErr.code, "INVALID_FRAME");
    await bin.waitClose();
  });

  it("returns 400 on malformed Host header for HTTP and WS upgrade", async () => {
    const rawHttp = (req) =>
      new Promise((resolve, reject) => {
        const sock = createConnection({ host: "127.0.0.1", port: server.port }, () => {
          sock.write(req);
        });
        let data = "";
        sock.on("data", (chunk) => {
          data += chunk.toString("utf8");
        });
        sock.once("end", () => resolve(data));
        sock.once("close", () => resolve(data));
        sock.once("error", reject);
      });

    const httpResp = await rawHttp("GET /healthz HTTP/1.1\r\nHost: bad:host:999\r\nConnection: close\r\n\r\n");
    assert.match(httpResp, /^HTTP\/1\.1 400 /);

    const wsResp = await rawHttp(
      "GET /ws HTTP/1.1\r\nHost: bad:host:999\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    );
    assert.match(wsResp, /^HTTP\/1\.1 400 /);

    // Server stays healthy after malformed Host requests.
    const health = await fetch(`http://127.0.0.1:${server.port}/healthz`);
    assert.equal(health.status, 200);
  });
});
