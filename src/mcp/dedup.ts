export type DedupState =
  | { readonly status: "new" }
  | { readonly status: "in-flight" }
  | { readonly status: "completed"; readonly response: string };

interface CompletedEntry {
  readonly response: string;
  readonly bytes: number;
  readonly expiresAt: number;
}

/**
 * Prevents duplicate execution of mutating MCP tools/call requests across reconnects.
 * Keyed by (sessionEpoch, requestId).
 */
export class RequestDeduplicator {
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly maxBytes: number;
  private readonly inFlight = new Set<string>();
  private readonly completed = new Map<string, CompletedEntry>();
  private cachedBytes = 0;

  constructor(opts?: { ttlMs?: number; maxEntries?: number; maxBytes?: number }) {
    this.ttlMs = opts?.ttlMs ?? 5 * 60_000;
    this.maxEntries = opts?.maxEntries ?? 1024;
    this.maxBytes = opts?.maxBytes ?? 4 * 1024 * 1024;
  }

  private makeKey(epoch: string, id: string | number): string {
    return `${epoch}:${typeof id}:${String(id)}`;
  }

  public checkOrMarkInFlight(epoch: string, id: string | number): DedupState {
    this.evictExpired();
    const key = this.makeKey(epoch, id);
    const done = this.completed.get(key);
    if (done) {
      return { status: "completed", response: done.response };
    }
    if (this.inFlight.has(key)) {
      return { status: "in-flight" };
    }
    this.inFlight.add(key);
    return { status: "new" };
  }

  public recordCompleted(epoch: string, id: string | number, response: string): void {
    const key = this.makeKey(epoch, id);
    this.inFlight.delete(key);
    const bytes = Buffer.byteLength(response, "utf8");
    if (bytes > this.maxBytes) return;
    while (
      this.completed.size >= this.maxEntries ||
      this.cachedBytes + bytes > this.maxBytes
    ) {
      const oldestKey = this.completed.keys().next().value;
      if (oldestKey === undefined) break;
      const oldest = this.completed.get(oldestKey)!;
      this.completed.delete(oldestKey);
      this.cachedBytes -= oldest.bytes;
    }
    this.completed.set(key, {
      response,
      bytes,
      expiresAt: Date.now() + this.ttlMs,
    });
    this.cachedBytes += bytes;
  }

  public clearInFlight(epoch: string, id: string | number): void {
    this.inFlight.delete(this.makeKey(epoch, id));
  }

  public getPendingIds(): Array<string | number> {
    const out: Array<string | number> = [];
    for (const key of this.inFlight) {
      const parts = key.split(":");
      if (parts.length < 3) continue;
      const type = parts[1];
      const rawId = parts.slice(2).join(":");
      out.push(type === "number" ? Number(rawId) : rawId);
    }
    return out;
  }

  private evictExpired(): void {
    const now = Date.now();
    for (const [key, entry] of this.completed.entries()) {
      if (entry.expiresAt <= now) {
        this.completed.delete(key);
        this.cachedBytes -= entry.bytes;
      }
    }
  }

  public clear(): void {
    this.inFlight.clear();
    this.completed.clear();
    this.cachedBytes = 0;
  }
}
