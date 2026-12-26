import { randomBytes } from "node:crypto";
import { DEFAULT_LIMITS } from "../config.js";

/**
 * Compact, safe-ASCII envelope keys chosen specifically to avoid false positives
 * in @realsafe/sdk's safeJsonParse (which rejects __proto__/constructor/prototype).
 */
export type WireFrame =
  | { readonly v: 1; readonly k: "eh"; readonly e: string; readonly n: string; readonly m: string; readonly r: readonly string[] }
  | { readonly v: 1; readonly k: "ea"; readonly e: string; readonly n: string; readonly m: string; readonly r: readonly string[] }
  | {
      readonly v: 1;
      readonly k: "da";
      readonly e: string;
      readonly q: number;
      readonly a: number;
      readonly i: string;
      readonly n: number;
      readonly t: number;
      readonly l: number;
      readonly c: string;
      readonly d: string;
    }
  | { readonly v: 1; readonly k: "ak"; readonly e: string; readonly a: number }
  | { readonly v: 1; readonly k: "rs"; readonly e: string; readonly a: number }
  | { readonly v: 1; readonly k: "pg"; readonly ts: number }
  | { readonly v: 1; readonly k: "po"; readonly ts: number }
  | { readonly v: 1; readonly k: "cl"; readonly code: number; readonly reason: string };

export type DataWireFrame = Extract<WireFrame, { readonly k: "da" }>;

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32Hex(bytes: Uint8Array): string {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.byteLength; i++) {
    const b = bytes[i]!;
    crc = CRC32_TABLE[(crc ^ b) & 0xff]! ^ (crc >>> 8);
  }
  return ((crc ^ 0xffffffff) >>> 0).toString(16).padStart(8, "0");
}

function isNonEmptyString(v: unknown, maxLen: number): v is string {
  return typeof v === "string" && v.length > 0 && v.length <= maxLen;
}

function isNonNegInt(v: unknown, max: number): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v <= max;
}

export function isWireFrame(input: unknown): input is WireFrame {
  if (!input || typeof input !== "object" || Array.isArray(input)) return false;
  const o = input as Record<string, unknown>;
  if (o["v"] !== 1) return false;
  const k = o["k"];
  switch (k) {
    case "eh":
    case "ea":
      return (
        isNonEmptyString(o["e"], 64) &&
        isNonEmptyString(o["n"], 128) &&
        isNonEmptyString(o["m"], 128) &&
        Array.isArray(o["r"]) &&
        o["r"].length <= 32 &&
        o["r"].every((cap) => typeof cap === "string" && cap.length <= 32)
      );
    case "da":
      return (
        isNonEmptyString(o["e"], 64) &&
        isNonNegInt(o["q"], Number.MAX_SAFE_INTEGER) &&
        isNonNegInt(o["a"], Number.MAX_SAFE_INTEGER) &&
        isNonEmptyString(o["i"], 32) &&
        isNonNegInt(o["n"], 100_000) &&
        typeof o["t"] === "number" &&
        Number.isSafeInteger(o["t"]) &&
        o["t"] >= 1 &&
        o["t"] <= 100_000 &&
        o["n"] < o["t"] &&
        isNonNegInt(o["l"], Number.MAX_SAFE_INTEGER) &&
        typeof o["c"] === "string" &&
        o["c"].length <= 16 &&
        (o["n"] !== (o["t"] as number) - 1 || o["c"].length > 0) &&
        typeof o["d"] === "string" &&
        o["d"].length <= 32_768
      );
    case "ak":
    case "rs":
      return isNonEmptyString(o["e"], 64) && isNonNegInt(o["a"], Number.MAX_SAFE_INTEGER);
    case "pg":
    case "po":
      return typeof o["ts"] === "number" && Number.isFinite(o["ts"]);
    case "cl":
      return (
        typeof o["code"] === "number" &&
        Number.isSafeInteger(o["code"]) &&
        typeof o["reason"] === "string" &&
        o["reason"].length <= 256
      );
    default:
      return false;
  }
}

export function chunkJsonRpcMessage(
  utf8Text: string,
  epoch: string,
  seq: number,
  ack: number,
  maxChunkBytes: number = DEFAULT_LIMITS.maxChunkBytes,
  maxMessageBytes: number = DEFAULT_LIMITS.maxMessageBytes,
): DataWireFrame[] {
  const raw = Buffer.from(utf8Text, "utf8");
  if (raw.byteLength > maxMessageBytes) {
    throw new Error(`Outbound MCP message (${raw.byteLength}B) exceeds maxMessageBytes (${maxMessageBytes}B).`);
  }
  const msgId = randomBytes(8).toString("hex");
  const checksum = crc32Hex(raw);
  const totalChunks = Math.max(1, Math.ceil(raw.byteLength / maxChunkBytes));
  const frames: DataWireFrame[] = [];

  for (let idx = 0; idx < totalChunks; idx++) {
    const start = idx * maxChunkBytes;
    const end = Math.min(start + maxChunkBytes, raw.byteLength);
    const slice = raw.subarray(start, end);
    frames.push({
      v: 1,
      k: "da",
      e: epoch,
      q: seq,
      a: ack,
      i: msgId,
      n: idx,
      t: totalChunks,
      l: raw.byteLength,
      c: idx === totalChunks - 1 ? checksum : "",
      d: slice.toString("base64"),
    });
  }
  return frames;
}

interface PendingAssembly {
  readonly seq: number;
  readonly totalChunks: number;
  readonly totalBytes: number;
  readonly chunks: Array<Buffer | null>;
  receivedCount: number;
  receivedBytes: number;
  expectedCrc: string;
  timer: NodeJS.Timeout;
}

export interface ReassembledMessage {
  readonly epoch: string;
  readonly seq: number;
  readonly ack: number;
  readonly msgId: string;
  readonly text: string;
}

export interface ReassemblerLimits {
  readonly maxMessageBytes: number;
  readonly maxConcurrentReassemblies: number;
  readonly reassemblyTimeoutMs: number;
}

export class WireReassembler {
  private readonly limits: ReassemblerLimits;
  private readonly pending = new Map<string, PendingAssembly>();

  constructor(limits: ReassemblerLimits = DEFAULT_LIMITS) {
    this.limits = limits;
  }

  public push(frame: DataWireFrame): ReassembledMessage | null {
    if (frame.l > this.limits.maxMessageBytes) {
      throw new Error(`Incoming message (${frame.l}B) exceeds maxMessageBytes (${this.limits.maxMessageBytes}B).`);
    }

    const chunkBytes = Buffer.from(frame.d, "base64");
    if (chunkBytes.byteLength > frame.l) {
      throw new Error("Chunk size exceeds declared total message byte length.");
    }

    // Fast path for single-chunk messages avoids Map and timer allocation.
    if (frame.t === 1) {
      if (chunkBytes.byteLength !== frame.l) {
        throw new Error("Single-chunk message byte length mismatch.");
      }
      if (!frame.c || crc32Hex(chunkBytes) !== frame.c) {
        throw new Error("Missing or invalid CRC32 integrity check on single-chunk message.");
      }
      return {
        epoch: frame.e,
        seq: frame.q,
        ack: frame.a,
        msgId: frame.i,
        text: chunkBytes.toString("utf8"),
      };
    }

    const key = `${frame.e}:${frame.i}`;
    let entry = this.pending.get(key);
    if (!entry) {
      if (this.pending.size >= this.limits.maxConcurrentReassemblies) {
        throw new Error("Too many concurrent incomplete message reassemblies.");
      }
      const timer = setTimeout(() => {
        this.pending.delete(key);
      }, this.limits.reassemblyTimeoutMs);
      timer.unref?.();
      entry = {
        seq: frame.q,
        totalChunks: frame.t,
        totalBytes: frame.l,
        chunks: new Array<Buffer | null>(frame.t).fill(null),
        receivedCount: 0,
        receivedBytes: 0,
        expectedCrc: "",
        timer,
      };
      this.pending.set(key, entry);
    } else if (entry.totalChunks !== frame.t || entry.totalBytes !== frame.l || entry.seq !== frame.q) {
      this.dropEntry(key, entry);
      throw new Error("Inconsistent chunk metadata for reassembly.");
    }

    if (entry.chunks[frame.n] === null) {
      if (entry.receivedBytes + chunkBytes.byteLength > entry.totalBytes) {
        this.dropEntry(key, entry);
        throw new Error("Accumulated chunk bytes exceed declared message length.");
      }
      entry.chunks[frame.n] = chunkBytes;
      entry.receivedCount++;
      entry.receivedBytes += chunkBytes.byteLength;
      if (frame.n === frame.t - 1 && frame.c) {
        entry.expectedCrc = frame.c;
      }
    }

    if (entry.receivedCount < entry.totalChunks) {
      return null;
    }

    this.dropEntry(key, entry);
    if (entry.receivedBytes !== entry.totalBytes) {
      throw new Error("Reassembled message byte length mismatch.");
    }
    const merged = Buffer.concat(entry.chunks as Buffer[], entry.totalBytes);
    if (!entry.expectedCrc || crc32Hex(merged) !== entry.expectedCrc) {
      throw new Error("Missing or invalid CRC32 integrity check on multi-chunk message.");
    }
    return {
      epoch: frame.e,
      seq: frame.q,
      ack: frame.a,
      msgId: frame.i,
      text: merged.toString("utf8"),
    };
  }

  private dropEntry(key: string, entry: PendingAssembly): void {
    clearTimeout(entry.timer);
    this.pending.delete(key);
  }

  public clear(): void {
    for (const entry of this.pending.values()) {
      clearTimeout(entry.timer);
    }
    this.pending.clear();
  }
}
