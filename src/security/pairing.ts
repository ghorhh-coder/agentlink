import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  hkdfSync,
  randomBytes,
} from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { isValidRoomId, validateSignalUrl, validateTransportMode, type TransportMode } from "../config.js";
import type { PeerRole } from "../protocol/signal-types.js";

export const MIN_SECRET_BYTES = 32;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const MAX_KEY_INPUT_BYTES = 4096;

export interface DerivedRoomKeys {
  readonly signalAuthKey: Buffer;
  readonly authId: string;
  readonly e2eeKey: Buffer;
  readonly bindMacKey: Buffer;
}

export interface PairingBundle {
  readonly roomId: string;
  readonly roomSecret: Buffer;
  readonly signalUrl: string;
  readonly mode: TransportMode;
}

export function generatePairing(
  signalUrl: string,
  mode: TransportMode = "auto",
  allowInsecureWs = false,
): PairingBundle {
  validateSignalUrl(signalUrl, allowInsecureWs);
  const roomId = randomBytes(16).toString("base64url");
  const roomSecret = randomBytes(MIN_SECRET_BYTES);
  return { roomId, roomSecret, signalUrl, mode };
}

export function decodeRoomSecret(raw: string): Buffer {
  if (typeof raw !== "string") {
    throw new Error("Room secret must be a string.");
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    throw new Error("Room secret must not be empty.");
  }
  // Node's Buffer.from(..., "base64url") silently drops invalid characters; reject corrupted keys explicitly.
  if (!BASE64URL_RE.test(trimmed)) {
    throw new Error("Room secret must be valid unpadded base64url characters only.");
  }
  const decoded = Buffer.from(trimmed, "base64url");
  if (decoded.byteLength < MIN_SECRET_BYTES) {
    throw new Error(
      `Room secret must decode to at least ${MIN_SECRET_BYTES} bytes (256 bits) of base64url entropy.`,
    );
  }
  return decoded;
}

export function encodeRoomSecret(secret: Uint8Array): string {
  return Buffer.from(secret).toString("base64url");
}

/**
 * Domain-separated HKDF-SHA256 subkeys derived from the 256-bit room secret.
 * authId is safe to send to an untrusted signaling server; e2eeKey and bindMacKey never leave peers.
 */
export function deriveRoomKeys(roomId: string, roomSecret: Uint8Array): DerivedRoomKeys {
  if (!isValidRoomId(roomId)) {
    throw new Error("Invalid roomId format.");
  }
  if (roomSecret.byteLength < MIN_SECRET_BYTES) {
    throw new Error(`Room secret must be at least ${MIN_SECRET_BYTES} bytes.`);
  }
  const salt = Buffer.from(`agentlink-v1:${roomId}`, "utf8");
  const signalAuthKey = Buffer.from(
    hkdfSync("sha256", roomSecret, salt, Buffer.from("agentlink/signal-auth/v1", "utf8"), 32),
  );
  const e2eeKey = Buffer.from(
    hkdfSync("sha256", roomSecret, salt, Buffer.from("agentlink/e2ee-data/v1", "utf8"), 32),
  );
  const bindMacKey = Buffer.from(
    hkdfSync("sha256", roomSecret, salt, Buffer.from("agentlink/dtls-bind/v1", "utf8"), 32),
  );
  const authId = createHmac("sha256", signalAuthKey)
    .update("agentlink-room-auth-id/v1", "utf8")
    .digest("base64url");

  return { signalAuthKey, authId, e2eeKey, bindMacKey };
}

export function computeSignalAuthMac(
  authId: string,
  role: PeerRole,
  roomId: string,
  peerId: string,
  serverNonce: string,
): string {
  return createHmac("sha256", Buffer.from(authId, "utf8"))
    .update(`${role}|${roomId}|${peerId}|${serverNonce}`, "utf8")
    .digest("base64url");
}

export function formatPairingUri(bundle: PairingBundle): string {
  const params = new URLSearchParams({
    s: bundle.signalUrl,
    m: bundle.mode,
  });
  return `agentlink://v1/${bundle.roomId}?${params.toString()}#${encodeRoomSecret(bundle.roomSecret)}`;
}

export function parsePairingUri(uri: string, allowInsecureWs = false): PairingBundle {
  if (typeof uri !== "string" || uri.trim().length === 0) {
    throw new Error("Pairing URI must be a non-empty string.");
  }
  let parsed: URL;
  try {
    parsed = new URL(uri.trim());
  } catch {
    throw new Error("Invalid pairing URI.");
  }
  if (parsed.protocol !== "agentlink:" || parsed.hostname !== "v1") {
    throw new Error("Pairing URI must use scheme agentlink://v1/<roomId>.");
  }
  const roomId = parsed.pathname.replace(/^\/+/, "");
  if (!isValidRoomId(roomId)) {
    throw new Error("Invalid roomId in pairing URI.");
  }
  const signalRaw = parsed.searchParams.get("s");
  if (!signalRaw) {
    throw new Error("Pairing URI is missing required signaling URL parameter 's'.");
  }
  const signalUrl = validateSignalUrl(signalRaw, allowInsecureWs).toString();
  const mode = validateTransportMode(parsed.searchParams.get("m") ?? "auto");
  const frag = parsed.hash.startsWith("#") ? parsed.hash.slice(1) : parsed.hash;
  if (!frag) {
    throw new Error("Pairing URI is missing secret fragment (#...).");
  }
  return {
    roomId,
    roomSecret: decodeRoomSecret(frag),
    signalUrl,
    mode,
  };
}

export interface SecretInputOptions {
  readonly keyFile?: string | undefined;
  readonly keyStdin?: boolean | undefined;
  readonly envKey?: string | undefined;
  readonly uriSecret?: Buffer | undefined;
  readonly cliKey?: string | undefined;
  readonly warn?: (msg: string) => void;
}

export async function resolveRoomSecret(opts: SecretInputOptions): Promise<Buffer> {
  if (opts.keyFile) {
    const st = statSync(opts.keyFile);
    if (!st.isFile()) {
      throw new Error("--key-file must point to a regular file.");
    }
    if (st.size > MAX_KEY_INPUT_BYTES) {
      throw new Error(`--key-file exceeded ${MAX_KEY_INPUT_BYTES} byte limit.`);
    }
    if (process.platform !== "win32" && (st.mode & 0o077) !== 0) {
      opts.warn?.("Key file has group/other permissions; run chmod 600 on it.");
    }
    const content = readFileSync(opts.keyFile, "utf8");
    return decodeRoomSecret(content);
  }
  if (opts.keyStdin) {
    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of process.stdin) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.byteLength;
      if (total > MAX_KEY_INPUT_BYTES) throw new Error(`--key-stdin input exceeded ${MAX_KEY_INPUT_BYTES} bytes.`);
      chunks.push(buf);
    }
    return decodeRoomSecret(Buffer.concat(chunks).toString("utf8"));
  }
  if (opts.envKey && opts.envKey.trim().length > 0) {
    return decodeRoomSecret(opts.envKey);
  }
  if (opts.uriSecret) {
    return opts.uriSecret;
  }
  if (opts.cliKey && opts.cliKey.trim().length > 0) {
    opts.warn?.(
      "Passing room secret via --key exposes it in process listings; prefer AGENTLINK_KEY or --key-file.",
    );
    return decodeRoomSecret(opts.cliKey);
  }
  throw new Error(
    "Missing room secret. Provide AGENTLINK_KEY, --key-file, --key-stdin, or a pairing URI with #secret.",
  );
}

/**
 * AES-256-GCM envelope for the untrusted blind WSS-443 relay fallback.
 * Format (base64url): [version=1 (1B)][iv (12B)][seq (8B BE)][tag (16B)][ciphertext]
 */
export function encryptRelayFrame(
  e2eeKey: Uint8Array,
  roomId: string,
  direction: "h2c" | "c2h",
  seq: bigint,
  plaintextUtf8: string,
): string {
  const iv = randomBytes(12);
  const seqBuf = Buffer.allocUnsafe(8);
  seqBuf.writeBigUInt64BE(seq, 0);
  const aad = Buffer.from(`${roomId}|${direction}|${seq.toString(10)}`, "utf8");

  const cipher = createCipheriv("aes-256-gcm", e2eeKey, iv, { authTagLength: 16 });
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintextUtf8, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  return Buffer.concat([Buffer.from([1]), iv, seqBuf, tag, ciphertext]).toString("base64url");
}

export function decryptRelayFrame(
  e2eeKey: Uint8Array,
  roomId: string,
  expectedDirection: "h2c" | "c2h",
  encoded: string,
): { seq: bigint; plaintext: string } {
  const raw = Buffer.from(encoded, "base64url");
  if (raw.byteLength < 1 + 12 + 8 + 16) {
    throw new Error("Relay ciphertext frame is truncated.");
  }
  if (raw[0] !== 1) {
    throw new Error(`Unsupported relay cipher frame version: ${String(raw[0])}`);
  }
  const iv = raw.subarray(1, 13);
  const seq = raw.readBigUInt64BE(13);
  const tag = raw.subarray(21, 37);
  const ciphertext = raw.subarray(37);
  const aad = Buffer.from(`${roomId}|${expectedDirection}|${seq.toString(10)}`, "utf8");

  const decipher = createDecipheriv("aes-256-gcm", e2eeKey, iv, { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
  return { seq, plaintext };
}
