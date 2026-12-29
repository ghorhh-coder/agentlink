export interface ToolPolicyOptions {
  readonly readOnly?: boolean | undefined;
  readonly allowTools?: readonly string[] | undefined;
  readonly denyTools?: readonly string[] | undefined;
}

const DESTRUCTIVE_TOOL_NAME_RE =
  /(^|[_.-])(write|edit|update|delete|remove|rm|drop|truncate|alter|insert|create|exec|execute|run|shell|bash|cmd|spawn|kill|push|commit|merge|deploy|publish|send|post|put|patch|chmod|chown|mkdir|rmdir|mv|move|rename|upload|wipe|reset|grant|revoke|import|mutate|eval)([_.-]|$)/i;

const ALWAYS_ALLOWED_METHODS = new Set(["initialize", "ping", "tools/list", "tools/call"]);
const READ_ONLY_DENIED_METHODS = new Set(["sampling/createMessage", "elicitation/create", "logging/setLevel"]);

function normalizeToolNameForMatch(toolName: string): string {
  // Split camelCase and acronym boundaries (e.g. deleteUser -> delete_User, dropDBTable -> drop_DB_Table).
  return toolName
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2");
}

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
  "JWT_SECRET",
  "SESSION_SECRET",
  "NEXTAUTH_SECRET",
  "CLERK_SECRET_KEY",
  "SUPABASE_KEY",
  "SUPABASE_SERVICE_ROLE_KEY",
  "VERCEL_TOKEN",
  "RESEND_API_KEY",
  "SENDGRID_API_KEY",
  "TWILIO_AUTH_TOKEN",
  "HF_TOKEN",
  "HUGGINGFACE_API_KEY",
  "GROQ_API_KEY",
  "OPENROUTER_API_KEY",
  "DEEPSEEK_API_KEY",
  "FIRECRAWL_API_KEY",
  "SENTRY_AUTH_TOKEN",
  "DATADOG_API_KEY",
  "DD_API_KEY",
  "DIGITALOCEAN_ACCESS_TOKEN",
  "FLY_API_TOKEN",
  "RAILWAY_TOKEN",
  "RENDER_API_KEY",
  "KUBECONFIG",
  "DOCKER_AUTH_CONFIG",
  "GIT_ASKPASS",
  "NETRC",
  "NPM_CONFIG__AUTHTOKEN",
]);

const SENSITIVE_ENV_PREFIXES = [
  "AGENTLINK_",
  "AWS_SECRET",
  "AWS_ACCESS",
  "AZURE_",
  "GCP_",
  "GOOGLE_",
  "CLOUDFLARE_API_",
  "TWILIO_",
];

const SENSITIVE_ENV_SUFFIXES = [
  "_SECRET",
  "_TOKEN",
  "_API_KEY",
  "_PASSWORD",
  "_PASSWD",
  "_PRIVATE_KEY",
  "_AUTH_TOKEN",
  "_SERVICE_ROLE_KEY",
  "_ACCESS_KEY",
  "_CLIENT_SECRET",
  "_AUTHTOKEN",
];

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
    // Explicit allowTools (even empty []) fails closed; undefined means no allowlist.
    this.allowSet = opts.allowTools !== undefined ? new Set(opts.allowTools) : null;
    this.denySet = new Set(opts.denyTools ?? []);
  }

  public isActive(): boolean {
    return this.readOnly || this.allowSet !== null || this.denySet.size > 0;
  }

  public evaluateMethod(method: string): { allowed: boolean; reason?: string } {
    if (method.startsWith("notifications/")) {
      return { allowed: true };
    }
    if (this.allowSet !== null && !ALWAYS_ALLOWED_METHODS.has(method)) {
      return {
        allowed: false,
        reason: `Method "${method}" is denied while strict --allow-tools policy is active.`,
      };
    }
    if (this.readOnly && READ_ONLY_DENIED_METHODS.has(method)) {
      return {
        allowed: false,
        reason: `Method "${method}" is blocked by --read-only policy.`,
      };
    }
    return { allowed: true };
  }

  public evaluate(toolName: string): { allowed: boolean; reason?: string } {
    if (this.denySet.has(toolName)) {
      return { allowed: false, reason: `Tool "${toolName}" is denied by --deny-tools policy.` };
    }
    if (this.allowSet !== null && !this.allowSet.has(toolName)) {
      return { allowed: false, reason: `Tool "${toolName}" is not in --allow-tools allowlist.` };
    }
    if (this.readOnly && DESTRUCTIVE_TOOL_NAME_RE.test(normalizeToolNameForMatch(toolName))) {
      return {
        allowed: false,
        reason: `Tool "${toolName}" blocked by --read-only heuristic (use --allow-tools for strict enforcement).`,
      };
    }
    return { allowed: true };
  }

  /**
   * Filters tools/list results on an already-parsed JSON-RPC response object.
   * Returns null if untouched so callers preserve exact raw wire bytes.
   */
  public filterToolsListObject(msg: Record<string, unknown>): string | null {
    if (!this.isActive()) return null;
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
    return this.filterToolsListObject(parsed as Record<string, unknown>);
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
  const isWin = process.platform === "win32";
  const allow = new Set(isWin ? passEnv.map((k) => k.toUpperCase()) : passEnv);
  const clean: Record<string, string> = {};
  for (const [key, value] of Object.entries(sourceEnv)) {
    if (value === undefined) continue;
    const upper = key.toUpperCase();
    // Never leak AgentLink's own pairing secrets into a child MCP server.
    if (upper.startsWith("AGENTLINK_")) continue;
    if (allow.has(isWin ? upper : key)) {
      clean[key] = value;
      continue;
    }
    if (SENSITIVE_ENV_EXACT.has(upper)) continue;
    if (SENSITIVE_ENV_PREFIXES.some((prefix) => upper.startsWith(prefix))) continue;
    if (SENSITIVE_ENV_SUFFIXES.some((suffix) => upper.endsWith(suffix))) continue;
    clean[key] = value;
  }
  return clean;
}
