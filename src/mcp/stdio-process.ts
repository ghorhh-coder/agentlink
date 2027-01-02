import { spawn, spawnSync, type ChildProcessWithoutNullStreams } from "node:child_process";
import { accessSync, constants } from "node:fs";
import { delimiter, extname, join } from "node:path";
import { errorMessage, log } from "../logging.js";
import { encodeNdjsonLine, NdjsonDecoder } from "../protocol/ndjson.js";
import { sanitizeChildEnv } from "../security/policy.js";

export interface StdioProcessOptions {
  readonly command: string;
  readonly args: readonly string[];
  readonly cwd?: string | undefined;
  readonly passEnv?: readonly string[] | undefined;
  readonly maxMessageBytes: number;
  readonly onLine: (utf8JsonRpc: string) => void;
  readonly onExit: (code: number | null, signal: NodeJS.Signals | null) => void;
  readonly onError: (err: Error) => void;
}

/**
 * Quotes an argument safely for cmd.exe /d /s /c when running Windows .cmd/.bat shims.
 * Escapes metacharacters outside and inside quotes to avoid CVE-2024-27980-style injection.
 */
function quoteWindowsCmdArg(arg: string): string {
  const escaped = arg.replace(/"/g, '""').replace(/%/g, "%%");
  if (/[\s"&<>|^()!]/g.test(arg) || arg.length === 0) {
    return `"${escaped}"`;
  }
  return escaped;
}

function resolveWindowsExecutable(command: string, pathEnv: string | undefined): string {
  if (command.includes("\\") || command.includes("/") || extname(command)) {
    return command;
  }
  const exts = (process.env["PATHEXT"] ?? ".COM;.EXE;.BAT;.CMD")
    .split(";")
    .filter((e) => e.length > 0);
  const dirs = (pathEnv ?? "").split(delimiter).filter((d) => d.length > 0);
  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = join(dir, `${command}${ext}`);
      try {
        accessSync(candidate, constants.F_OK);
        return candidate;
      } catch {
        // Continue probing PATH.
      }
    }
  }
  return command;
}

export class ManagedStdioProcess {
  private readonly child: ChildProcessWithoutNullStreams;
  private readonly decoder: NdjsonDecoder;
  private exited = false;
  private killing = false;

  constructor(opts: StdioProcessOptions) {
    this.decoder = new NdjsonDecoder(opts.maxMessageBytes);
    const env = sanitizeChildEnv(process.env, opts.passEnv);
    if (/^python(\d+(\.\d+)*)?(\.exe)?$/i.test(opts.command)) {
      env["PYTHONUNBUFFERED"] = "1";
    }

    const isWin = process.platform === "win32";
    const resolvedCmd = isWin ? resolveWindowsExecutable(opts.command, env["PATH"]) : opts.command;
    const ext = isWin ? extname(resolvedCmd).toLowerCase() : "";

    if (isWin && (ext === ".cmd" || ext === ".bat")) {
      const cmdLine = [quoteWindowsCmdArg(resolvedCmd), ...opts.args.map(quoteWindowsCmdArg)].join(" ");
      this.child = spawn(process.env["ComSpec"] ?? "cmd.exe", ["/d", "/s", "/c", `"${cmdLine}"`], {
        cwd: opts.cwd,
        env,
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
        windowsVerbatimArguments: true,
      });
    } else {
      this.child = spawn(resolvedCmd, [...opts.args], {
        cwd: opts.cwd,
        env,
        stdio: ["pipe", "pipe", "pipe"],
        detached: !isWin, // Own POSIX process group for reliable tree termination.
        windowsHide: true,
      });
    }

    this.child.stdout.on("data", (chunk: Buffer) => {
      try {
        for (const line of this.decoder.push(chunk)) {
          opts.onLine(line);
        }
      } catch (err) {
        opts.onError(err instanceof Error ? err : new Error(String(err)));
      }
    });

    this.child.stderr.on("data", (chunk: Buffer) => {
      process.stderr.write(chunk);
    });

    this.child.stdin.on("error", (err: Error) => {
      if (!this.exited && !this.killing) {
        log("debug", "stdio-proc", "Child stdin error", { err: errorMessage(err) });
      }
    });

    this.child.on("error", (err: Error) => {
      opts.onError(err);
    });

    this.child.on("exit", (code, signal) => {
      this.exited = true;
      opts.onExit(code, signal);
    });
  }

  public get pid(): number | undefined {
    return this.child.pid;
  }

  public get isAlive(): boolean {
    return !this.exited;
  }

  public writeLine(utf8JsonRpc: string): boolean {
    if (this.exited || this.killing || this.child.stdin.destroyed) return false;
    // Node's stream.write() returns false for backpressure (still buffered), not write failure.
    this.child.stdin.write(encodeNdjsonLine(utf8JsonRpc), "utf8");
    return true;
  }

  public setStdoutPaused(paused: boolean): void {
    if (this.exited || this.killing || this.child.stdout.destroyed) return;
    if (paused) this.child.stdout.pause();
    else this.child.stdout.resume();
  }

  public async killTree(graceMs = 1500): Promise<void> {
    if (this.exited || this.killing) return;
    this.killing = true;
    const pid = this.child.pid;
    if (!pid) return;

    try {
      this.child.stdin.end();
    } catch {
      // Ignore already-closed stdin.
    }

    if (process.platform === "win32") {
      try {
        spawnSync("taskkill", ["/PID", String(pid), "/T", "/F"], {
          stdio: "ignore",
          windowsHide: true,
        });
      } catch {
        this.child.kill("SIGKILL");
      }
      await this.waitForExit(graceMs);
      return;
    }

    try {
      process.kill(-pid, "SIGTERM");
    } catch {
      try {
        this.child.kill("SIGTERM");
      } catch {
        return;
      }
    }
    const clean = await this.waitForExit(graceMs);
    if (!clean) {
      try {
        process.kill(-pid, "SIGKILL");
      } catch {
        try {
          this.child.kill("SIGKILL");
        } catch {
          // Process already exited.
        }
      }
    }
  }

  private waitForExit(timeoutMs: number): Promise<boolean> {
    if (this.exited) return Promise.resolve(true);
    return new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => {
        this.child.off("exit", onExit);
        resolve(false);
      }, timeoutMs);
      timer.unref?.();
      const onExit = (): void => {
        clearTimeout(timer);
        resolve(true);
      };
      this.child.once("exit", onExit);
    });
  }
}
