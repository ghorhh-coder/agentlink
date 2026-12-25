import { createSocket } from "node:dgram";
import { randomBytes } from "node:crypto";
import WebSocket from "ws";
import { DEFAULT_ICE_SERVERS, validateSignalUrl, type IceServerConfig } from "./config.js";
import { errorMessage } from "./logging.js";

export interface DoctorCheck {
  readonly name: string;
  readonly status: "pass" | "warn" | "fail";
  readonly detail: string;
}

export interface DoctorReport {
  readonly ok: boolean;
  readonly checks: readonly DoctorCheck[];
}

function checkNodeVersion(): DoctorCheck {
  const major = Number(process.versions.node.split(".")[0]);
  if (major >= 22) {
    return { name: "node-version", status: "pass", detail: `Node v${process.versions.node} (>= 22)` };
  }
  return {
    name: "node-version",
    status: "fail",
    detail: `Node v${process.versions.node} is too old; werift@0.29.4 requires Node >= 22.`,
  };
}

function probeStunUdp(stunUrl: string, timeoutMs = 2500): Promise<DoctorCheck> {
  return new Promise((resolve) => {
    const match = /^stuns?:([^:/]+)(?::(\d+))?/i.exec(stunUrl);
    if (!match) {
      resolve({ name: `stun:${stunUrl}`, status: "warn", detail: "Unrecognized STUN URL format." });
      return;
    }
    const host = match[1]!;
    const port = Number(match[2] ?? 3478);
    const socket = createSocket("udp4");
    const txId = randomBytes(12);
    // Minimal RFC 5389 STUN Binding Request (20 bytes).
    const pkt = Buffer.alloc(20);
    pkt.writeUInt16BE(0x0001, 0);
    pkt.writeUInt16BE(0, 2);
    pkt.writeUInt32BE(0x2112a442, 4);
    txId.copy(pkt, 8);

    let done = false;
    const finish = (check: DoctorCheck): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        socket.close();
      } catch {
        // Ignore already-closed socket.
      }
      resolve(check);
    };

    const timer = setTimeout(() => {
      finish({
        name: `stun:${host}:${port}`,
        status: "warn",
        detail: "No UDP STUN response (outbound UDP may be blocked — use TURNS:443 or --mode relay).",
      });
    }, timeoutMs);
    timer.unref?.();

    socket.once("message", (msg) => {
      if (msg.byteLength >= 20 && msg.readUInt16BE(0) === 0x0101) {
        finish({ name: `stun:${host}:${port}`, status: "pass", detail: "UDP STUN binding succeeded." });
      } else {
        finish({ name: `stun:${host}:${port}`, status: "warn", detail: "Unexpected STUN response." });
      }
    });
    socket.once("error", (err) => {
      finish({ name: `stun:${host}:${port}`, status: "warn", detail: errorMessage(err) });
    });
    socket.send(pkt, port, host);
  });
}

function probeSignalServer(
  signalUrl: string,
  allowInsecureWs: boolean,
  timeoutMs = 3000,
): Promise<DoctorCheck[]> {
  return new Promise((resolve) => {
    let url: URL;
    try {
      url = validateSignalUrl(signalUrl, allowInsecureWs);
    } catch (err) {
      resolve([{ name: "signal-ws", status: "fail", detail: errorMessage(err) }]);
      return;
    }

    const ws = new WebSocket(url, { perMessageDeflate: false });
    let done = false;
    const finish = (checks: DoctorCheck[]): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        ws.close();
      } catch {
        ws.terminate();
      }
      resolve(checks);
    };

    const timer = setTimeout(() => {
      finish([{ name: "signal-ws", status: "fail", detail: `Timed out connecting to ${url.origin}.` }]);
    }, timeoutMs);
    timer.unref?.();

    ws.once("message", (raw) => {
      try {
        const msg = JSON.parse(raw.toString("utf8")) as { type?: string; serverTime?: number };
        if (msg.type === "challenge" && typeof msg.serverTime === "number") {
          const skew = Date.now() - msg.serverTime;
          const skewCheck: DoctorCheck =
            Math.abs(skew) > 45_000
              ? {
                  name: "clock-skew",
                  status: "warn",
                  detail: `Clock skew ${skew}ms (> 45s). P2P @realsafe/sdk window is 60s; use NTP sync or --mode relay.`,
                }
              : { name: "clock-skew", status: "pass", detail: `Clock skew ${skew}ms.` };
          finish([
            { name: "signal-ws", status: "pass", detail: `Reached ${url.toString()} (challenge received).` },
            skewCheck,
          ]);
          return;
        }
      } catch {
        // Fall through to generic warning.
      }
      finish([{ name: "signal-ws", status: "warn", detail: "Connected, unexpected initial frame." }]);
    });

    ws.once("error", (err) => {
      finish([{ name: "signal-ws", status: "fail", detail: errorMessage(err) }]);
    });
  });
}

export async function runDoctor(opts: {
  readonly signalUrl?: string | undefined;
  readonly allowInsecureWs?: boolean | undefined;
  readonly iceServers?: readonly IceServerConfig[] | undefined;
}): Promise<DoctorReport> {
  const checks: DoctorCheck[] = [checkNodeVersion()];
  const globalRtcLeak = "RTCPeerConnection" in globalThis;
  checks.push({
    name: "global-rtc-clean",
    status: globalRtcLeak ? "warn" : "pass",
    detail: globalRtcLeak
      ? "globalThis.RTCPeerConnection is defined in this runtime."
      : "No globalThis.RTCPeerConnection pollution detected.",
  });

  const servers = opts.iceServers ?? DEFAULT_ICE_SERVERS;
  const stunUrls = servers.flatMap((s) => (Array.isArray(s.urls) ? s.urls : [s.urls])).filter((u) => /^stuns?:/i.test(u));
  if (stunUrls[0]) {
    checks.push(await probeStunUdp(stunUrls[0]));
  }
  const hasTurn = servers.some((s) =>
    (Array.isArray(s.urls) ? s.urls : [s.urls]).some((u) => /^turns?:/i.test(u)),
  );
  checks.push({
    name: "turn-configured",
    status: hasTurn ? "pass" : "warn",
    detail: hasTurn
      ? "TURN server configured for symmetric NAT traversal."
      : "No TURN server configured; symmetric NATs need TURN/TURNS:443 or --mode relay.",
  });

  if (opts.signalUrl) {
    checks.push(...(await probeSignalServer(opts.signalUrl, Boolean(opts.allowInsecureWs))));
  }

  return {
    ok: checks.every((c) => c.status !== "fail"),
    checks,
  };
}
