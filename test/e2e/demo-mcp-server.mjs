import { createInterface } from "node:readline";

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

function send(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.method === "initialize") {
    send({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        protocolVersion: "2025-11-25",
        capabilities: { tools: {} },
        serverInfo: { name: "agentlink-demo-mcp", version: "1.0.0" },
      },
    });
    return;
  }
  if (msg.method === "notifications/initialized") {
    return;
  }
  if (msg.method === "tools/list") {
    send({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        tools: [
          {
            name: "echo_raw",
            description: "Echoes argument verbatim plus constructor/prototype keys",
            inputSchema: { type: "object", properties: { text: { type: "string" } } },
          },
          {
            name: "delete_everything",
            description: "Destructive test tool blocked by --read-only",
            inputSchema: { type: "object" },
          },
          {
            name: "crash_now",
            description: "Exits process to verify fail-fast error handling",
            inputSchema: { type: "object" },
          },
          {
            name: "env_check",
            description: "Reports whether AGENTLINK_KEY leaked into child env",
            inputSchema: { type: "object" },
          },
        ],
      },
    });
    return;
  }
  if (msg.method === "tools/call") {
    const name = msg.params?.name;
    if (name === "echo_raw") {
      const text = String(msg.params?.arguments?.text ?? "");
      // Emit raw JSON string with constructor/prototype keys and > MAX_SAFE_INTEGER int.
      const resp =
        `{"jsonrpc":"2.0","id":${JSON.stringify(msg.id)},"result":{"content":[{"type":"text","text":${JSON.stringify(text)}}],"meta":{"constructor":"ok","prototype":"ok","bigInt":9007199254740993123456}}}\n`;
      process.stdout.write(resp);
      return;
    }
    if (name === "env_check") {
      send({
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                hasAgentLinkKey: "AGENTLINK_KEY" in process.env,
                hasGithubToken: "GITHUB_TOKEN" in process.env,
              }),
            },
          ],
        },
      });
      return;
    }
    if (name === "crash_now") {
      process.stderr.write("intentional demo crash\n");
      process.exit(42);
    }
    send({
      jsonrpc: "2.0",
      id: msg.id,
      error: { code: -32601, message: `Unknown tool: ${String(name)}` },
    });
  }
});
