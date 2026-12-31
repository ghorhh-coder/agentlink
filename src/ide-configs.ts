export type IdeTarget =
  | "antigravity"
  | "devin"
  | "cursor"
  | "windsurf"
  | "claude-code"
  | "codex"
  | "vscode"
  | "cline"
  | "roo"
  | "zed"
  | "opencode"
  | "kiro"
  | "gemini-cli"
  | "firebase-studio";

export interface IdeConfigSpec {
  readonly target: IdeTarget;
  readonly configPath: string;
  readonly format: "json" | "toml";
  readonly snippet: string;
  readonly notes: string;
}

export const SUPPORTED_IDE_TARGETS: readonly IdeTarget[] = Object.freeze([
  "antigravity",
  "devin",
  "cursor",
  "windsurf",
  "claude-code",
  "codex",
  "vscode",
  "cline",
  "roo",
  "zed",
  "opencode",
  "kiro",
  "gemini-cli",
  "firebase-studio",
]);

function escapeTomlString(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

export function generateIdeConfig(opts: {
  readonly target: IdeTarget;
  readonly name: string;
  readonly signalUrl: string;
  readonly roomId: string;
  readonly mode?: "auto" | "p2p" | "relay";
  readonly windows?: boolean;
  readonly keyEnvVar?: string;
}): IdeConfigSpec {
  const mode = opts.mode ?? "auto";
  const keyEnvVar = opts.keyEnvVar ?? "AGENTLINK_KEY";
  const baseArgs = [
    "bridge",
    "--signal",
    opts.signalUrl,
    "--room",
    opts.roomId,
    "--mode",
    mode,
  ];
  const command = opts.windows ? "cmd.exe" : "npx";
  const args = opts.windows
    ? ["/c", "npx", "-y", "@agentlinks/mcp", ...baseArgs]
    : ["-y", "@agentlinks/mcp", ...baseArgs];
  const env = { [keyEnvVar]: "<paste-room-secret-from-agentlink-pair>" };

  switch (opts.target) {
    case "antigravity":
      return {
        target: opts.target,
        configPath: "~/.gemini/config/mcp_config.json (or .agents/mcp_config.json)",
        format: "json",
        snippet: JSON.stringify({ mcpServers: { [opts.name]: { command, args, env } } }, null, 2),
        notes: "Do NOT add a 'type' field. Works on Antigravity Free tier (Desktop & CLI).",
      };
    case "devin":
      return {
        target: opts.target,
        configPath: ".devin/mcp_config.local.json (gitignored) or ~/.config/devin/mcp_config.json",
        format: "json",
        snippet: JSON.stringify({ mcpServers: { [opts.name]: { command, args, env } } }, null, 2),
        notes: `CLI shortcut: devin mcp add ${opts.name} -- ${command} ${args.join(" ")}`,
      };
    case "cursor":
      return {
        target: opts.target,
        configPath: "~/.cursor/mcp.json (or .cursor/mcp.json)",
        format: "json",
        snippet: JSON.stringify({ mcpServers: { [opts.name]: { command, args, env } } }, null, 2),
        notes: "Cursor Free/Hobby has tight monthly agent limits; paid plan recommended for heavy use.",
      };
    case "windsurf":
      return {
        target: opts.target,
        configPath: "~/.codeium/windsurf/mcp_config.json",
        format: "json",
        snippet: JSON.stringify({ mcpServers: { [opts.name]: { command, args, env } } }, null, 2),
        notes: "Global config only. Windsurf caps active MCP tools at 100.",
      };
    case "claude-code":
      return {
        target: opts.target,
        configPath: ".mcp.json (project) or ~/.claude.json (user)",
        format: "json",
        snippet: JSON.stringify({ mcpServers: { [opts.name]: { command, args, env } } }, null, 2),
        notes: `CLI shortcut: claude mcp add --scope user ${opts.name} -- ${command} ${args.join(" ")}`,
      };
    case "codex":
      return {
        target: opts.target,
        configPath: "~/.codex/config.toml (or .codex/config.toml)",
        format: "toml",
        snippet: [
          `[mcp_servers.${opts.name}]`,
          `command = "${escapeTomlString(command)}"`,
          `args = [${args.map((a) => `"${escapeTomlString(a)}"`).join(", ")}]`,
          `env = { ${keyEnvVar} = "<paste-room-secret-from-agentlink-pair>" }`,
        ].join("\n"),
        notes: "Codex CLI supports stdio MCP; Codex Cloud is paid-only.",
      };
    case "vscode":
      return {
        target: opts.target,
        configPath: ".vscode/mcp.json (or User/mcp.json)",
        format: "json",
        snippet: JSON.stringify(
          { servers: { [opts.name]: { type: "stdio", command, args, env } } },
          null,
          2,
        ),
        notes: "VS Code uses top-level 'servers' (not 'mcpServers') and enforces a 128-tool cap.",
      };
    case "cline":
      return {
        target: opts.target,
        configPath: "~/.cline/data/settings/cline_mcp_settings.json",
        format: "json",
        snippet: JSON.stringify({ mcpServers: { [opts.name]: { command, args, env } } }, null, 2),
        notes: "Open-source BYOK client; no artificial MCP block.",
      };
    case "roo":
      return {
        target: opts.target,
        configPath: ".roo/mcp.json (or extension globalStorage mcp_settings.json)",
        format: "json",
        snippet: JSON.stringify({ mcpServers: { [opts.name]: { command, args, env } } }, null, 2),
        notes: "Open-source BYOK client; no artificial MCP block.",
      };
    case "zed":
      return {
        target: opts.target,
        configPath: "~/.config/zed/settings.json (Windows: %APPDATA%\\Zed\\settings.json)",
        format: "json",
        snippet: JSON.stringify(
          { context_servers: { [opts.name]: { command: { path: command, args }, env } } },
          null,
          2,
        ),
        notes: "Zed uses 'context_servers' with nested command.path + command.args.",
      };
    case "opencode":
      return {
        target: opts.target,
        configPath: "opencode.json (or ~/.config/opencode/opencode.json)",
        format: "json",
        snippet: JSON.stringify(
          {
            mcp: {
              [opts.name]: {
                type: "local",
                command: [command, ...args],
                environment: env,
              },
            },
          },
          null,
          2,
        ),
        notes: "Open-source provider-neutral client; supports local & free models.",
      };
    case "kiro":
      return {
        target: opts.target,
        configPath: "~/.kiro/settings/mcp.json (or ./mcp.json)",
        format: "json",
        snippet: JSON.stringify({ mcpServers: { [opts.name]: { command, args, env } } }, null, 2),
        notes: "Standard mcpServers format.",
      };
    case "gemini-cli":
      return {
        target: opts.target,
        configPath: "~/.gemini/settings.json",
        format: "json",
        snippet: JSON.stringify({ mcpServers: { [opts.name]: { command, args, env } } }, null, 2),
        notes: "Free Google account quota supported for stdio MCP.",
      };
    case "firebase-studio":
      return {
        target: opts.target,
        configPath: ".idx/mcp.json",
        format: "json",
        snippet: JSON.stringify({ mcpServers: { [opts.name]: { command, args, env } } }, null, 2),
        notes: "Use --mode auto or --mode relay if outbound UDP is restricted in the cloud container.",
      };
  }
}
