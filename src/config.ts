import { timingSafeEqual } from "node:crypto";

export const DEFAULT_SIGNAL_PORT = 8787;
export const DEFAULT_SIGNAL_PATH = "/ws";

export interface LimitsConfig {
  readonly maxChunkBytes: number;
  readonly maxMessageBytes: number;
  readonly maxConcurrentReassemblies: number;
  readonly reassemblyTimeoutMs: number;
  readonly maxReplayBufferMessages: number;
  readonly maxReplayBufferBytes: number;
  readonly maxQueuedOutboundBytes: number;
  readonly signalMaxPayloadBytes: number;
  readonly relayMaxPayloadBytes: number;
  readonly signalAuthTimeoutMs: number;
  readonly reconnectGraceMs: number;
  readonly clockSkewWarnMs: number;
  readonly clockSkewFallbackMs: number;
  readonly shutdownTimeoutMs: number;
}

export const DEFAULT_LIMITS: LimitsConfig = Object.freeze({
  maxChunkBytes: 16 * 1024, // <= 22 KiB base64; safely below werift's 65536 SCTP limit
  maxMessageBytes: 16 * 1024 * 1024, // 16 MiB
  maxConcurrentReassemblies: 16,
  reassemblyTimeoutMs: 30_000,
  maxReplayBufferMessages: 256,
  maxReplayBufferBytes: 4 * 1024 * 1024,
  maxQueuedOutboundBytes: 16 * 1024 * 1024, // >= maxMessageBytes so valid large frames do not failFatal
  signalMaxPayloadBytes: 64 * 1024,
  relayMaxPayloadBytes: 128 * 1024,
  signalAuthTimeoutMs: 5_000,
  reconnectGraceMs: 30_000,
  clockSkewWarnMs: 10_000,
  clockSkewFallbackMs: 45_000,
  shutdownTimeoutMs: 3_000,
});

export interface IceServerConfig {
  readonly urls: string | readonly string[];
  readonly username?: string;
  readonly credential?: string;
}

/**
 * Clean STUN-only defaults; avoids hardcoded third-party shared TURN creds.
 */
export const DEFAULT_ICE_SERVERS: readonly IceServerConfig[] = Object.freeze([
  { urls: "stun:stun.cloudflare.com:3478" },
  { urls: "stun:stun.l.google.com:19302" },
]);

export type TransportMode = "auto" | "p2p" | "relay";

const ROOM_ID_RE = /^[A-Za-z0-9_-]{8,128}$/;

export function isValidRoomId(roomId: unknown): roomId is string {
  return typeof roomId === "string" && ROOM_ID_RE.test(roomId);
}

export function isLoopbackHostname(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "[::1]";
}

export function validateSignalUrl(raw: string, allowInsecureWs = false): URL {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    throw new Error("Signaling URL must be a non-empty string.");
  }
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new Error(`Invalid signaling URL: ${raw}`);
  }
  if (url.protocol === "wss:") return url;
  if (url.protocol === "ws:") {
    if (allowInsecureWs || isLoopbackHostname(url.hostname)) return url;
    throw new Error(
      `Refusing plaintext ws:// signaling to non-loopback host "${url.hostname}". Use wss:// or pass --allow-insecure-ws.`,
    );
  }
  throw new Error(`Unsupported signaling URL scheme "${url.protocol}". Expected wss: (or loopback ws:).`);
}

export function validateTransportMode(raw: unknown): TransportMode {
  if (raw === "auto" || raw === "p2p" || raw === "relay") return raw;
  throw new Error(`Invalid mode "${String(raw)}". Expected auto, p2p, or relay.`);
}

export function parseIceServersEnv(raw: string | undefined): IceServerConfig[] | undefined {
  if (!raw || raw.trim().length === 0) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("AGENTLINK_ICE_SERVERS must be valid JSON array of RTCIceServer objects.");
  }
  if (!Array.isArray(parsed)) {
    throw new Error("AGENTLINK_ICE_SERVERS must be a JSON array.");
  }
  for (const item of parsed) {
    if (!item || typeof item !== "object" || !("urls" in item)) {
      throw new Error("Each RTCIceServer entry must be an object with a 'urls' field.");
    }
  }
  return parsed as IceServerConfig[];
}

export function safeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  return timingSafeEqual(a, b);
}

export function safeEqualUtf8(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.byteLength !== bufB.byteLength) return false;
  return timingSafeEqual(bufA, bufB);
}
