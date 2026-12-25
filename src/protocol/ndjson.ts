/**
 * O(n) LF-delimited byte stream decoder.
 * Avoids quadratic re-scanning of large messages by searching only newly appended chunks.
 */
export class NdjsonDecoder {
  private readonly maxLineBytes: number;
  private parts: Buffer[] = [];
  private bufferedBytes = 0;

  constructor(maxLineBytes: number) {
    if (!Number.isInteger(maxLineBytes) || maxLineBytes < 1) {
      throw new Error("maxLineBytes must be a positive integer.");
    }
    this.maxLineBytes = maxLineBytes;
  }

  public push(chunk: Uint8Array): string[] {
    if (chunk.byteLength === 0) return [];
    const buf = Buffer.isBuffer(chunk)
      ? chunk
      : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);

    const lines: string[] = [];
    let start = 0;
    while (start < buf.byteLength) {
      const nl = buf.indexOf(0x0a, start);
      if (nl === -1) {
        const tail = buf.subarray(start);
        if (this.bufferedBytes + tail.byteLength > this.maxLineBytes) {
          this.reset();
          throw new Error(`NDJSON line exceeded maxMessageBytes (${this.maxLineBytes}).`);
        }
        // Copy tail so caller-reused slab buffers cannot mutate retained bytes.
        const copy = Buffer.from(tail);
        this.parts.push(copy);
        this.bufferedBytes += copy.byteLength;
        break;
      }

      const slice = buf.subarray(start, nl);
      if (this.bufferedBytes + slice.byteLength > this.maxLineBytes) {
        this.reset();
        throw new Error(`NDJSON line exceeded maxMessageBytes (${this.maxLineBytes}).`);
      }

      let lineBuf: Buffer;
      if (this.parts.length === 0) {
        lineBuf = slice;
      } else {
        this.parts.push(slice);
        lineBuf = Buffer.concat(this.parts, this.bufferedBytes + slice.byteLength);
        this.parts = [];
        this.bufferedBytes = 0;
      }

      if (lineBuf.byteLength > 0 && lineBuf[lineBuf.byteLength - 1] === 0x0d) {
        lineBuf = lineBuf.subarray(0, lineBuf.byteLength - 1);
      }

      if (lineBuf.byteLength > 0) {
        lines.push(lineBuf.toString("utf8"));
      }
      start = nl + 1;
    }

    return lines;
  }

  public hasPending(): boolean {
    return this.bufferedBytes > 0;
  }

  public reset(): void {
    this.parts = [];
    this.bufferedBytes = 0;
  }
}

export function encodeNdjsonLine(payload: string): string {
  if (payload.includes("\n") || payload.includes("\r")) {
    throw new Error("JSON-RPC NDJSON payload must not contain raw CR or LF characters.");
  }
  return `${payload}\n`;
}
