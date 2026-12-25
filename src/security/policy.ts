export interface ToolPolicyOptions {
  readonly readOnly?: boolean | undefined;
  readonly allowTools?: readonly string[] | undefined;
  readonly denyTools?: readonly string[] | undefined;
}

const DESTRUCTIVE_TOOL_NAME_RE =
  /(^|[_.-])(write|edit|update|delete|remove|rm|drop|truncate|alter|insert|create|exec|execute|run|shell|bash|cmd|spawn|kill|push|commit|merge|deploy|publish|send|post|put|patch|chmod|chown|mkdir|rmdir|mv|move|rename|upload)([_.-]|$)/i;

const SENSITIVE_ENV_EXACT = new Set([
  "GITHUB_TOKEN",
  "GH_TOKEN",
  "NPM_TOKEN",
  "NODE_AUTH_TOKEN",
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
  "GEMINI_API_KEY",
  "GOOGLE_API_KEY",
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "AWS_SESSION_TOKEN",
  "AZURE_CLIENT_SECRET",
  "GOOGLE_APPLICATION_CREDENTIALS",
  "DATABASE_URL",
  "PGPASSWORD",
  "MYSQL_PWD",
  "REDIS_URL",
  "SLACK_TOKEN",
  "STRIPE_SECRET_KEY",
  "SSH_AUTH_SOCK",
]);

const SENSITIVE_ENV_PREFIXES = ["AGENTLINK_", "AWS_SECRET", "AWS_ACCESS", "CLOUDFLARE_API_"];

export interface AuditEvent {
  readonly ts: string;
  readonly direction: "inbound" | "outbound" | "policy";
  readonly kind: "request" | "response" | "notification" | "denied";
  readonly method?: string | undefined;
  readonly tool?: string | undefined;
  readonly id?: string | number | null | undefined;
  readonly bytes: number;
  readonly decision: "allow" | "deny";
  readonly reason?: string | undefined;
}

export type AuditSink = (event: AuditEvent) => void;

export class ToolPolicy {
  private readonly readOnly: boolean;
  private readonly allowSet: ReadonlySet<string> | null;
  private readonly denySet: ReadonlySet<string>;

  constructor(opts: ToolPolicyOptions = {}) {
    this.readOnly = Boolean(opts.readOnly);
    this.allowSet =
      opts.allowTools && opts.allowTools.length > 0 ? new Set(opts.allowTools) : null;
    this.denySet = new Set(opts.denyTools ?? []);
  }

  public isActive(): boolean {
    return this.readOnly || this.allowSet !== null || this.denySet.size > 0;
  }

  public evaluate(toolName: string): { allowed: boolean; reason?: string } {
    if (this.denySet.has(toolName)) {
      return { allowed: false, reason: `Tool "${toolName}" is denied by --deny-tools policy.` };
    }
    if (this.allowSet !== null && !this.allowSet.has(toolName)) {
      return { allowed: false, reason: `Tool "${toolName}" is not in --allow-tools allowlist.` };
    }
    if (this.readOnly && DESTRUCTIVE_TOOL_NAME_RE.test(toolName)) {
      return {
        allowed: false,
        reason: `Tool "${toolName}" blocked by --read-only heuristic (use --allow-tools for strict enforcement).`,
      };
    }
    return { allowed: true };
  }

  /**
   * Filters tools/list results in place when policy is active.
   * Returns null if message is untouched so callers preserve exact raw wire bytes.
   */
  public filterToolsListResponse(rawJson: string): string | null {
    if (!this.isActive()) return null;
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawJson);
    } catch {
      return null;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const msg = parsed as Record<string, unknown>;
    const result = msg["result"];
    if (!result || typeof result !== "object" || Array.isArray(result)) return null;
    const tools = (result as Record<string, unknown>)["tools"];
    if (!Array.isArray(tools)) return null;

    const filtered = tools.filter((entry) => {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) return false;
      const name = (entry as Record<string, unknown>)["name"];
      return typeof name === "string" && this.evaluate(name).allowed;
    });
    if (filtered.length === tools.length) return null;
    (result as Record<string, unknown>)["tools"] = filtered;
    return JSON.stringify(msg);
  }
}

/**
 * Strips AgentLink secrets and common credential vars from spawned child MCP servers
 * unless explicitly allowlisted via --pass-env.
 */
export function sanitizeChildEnv(
  sourceEnv: NodeJS.ProcessEnv,
  passEnv: readonly string[] = [],
): Record<string, string> {
  const allow = new Set(passEnv);
  const clean: Record<string, string> = {};
  for (const [key, value] of Object.entries(sourceEnv)) {
    if (value === undefined) continue;
    const upper = key.toUpperCase();
    // Never leak AgentLink's own pairing secrets into a child MCP server.
    if (upper.startsWith("AGENTLINK_")) continue;
    if (allow.has(key)) {
      clean[key] = value;
      continue;
    }
    if (SENSITIVE_ENV_EXACT.has(upper)) continue;
    if (SENSITIVE_ENV_PREFIXES.some((prefix) => upper.startsWith(prefix))) continue;
    clean[key] = value;
  }
  return clean;
}
