#!/usr/bin/env node
/**
 * Minimal zero-dependency stdio MCP server for AgentLink live agent-to-agent messaging.
 * Pair with `agentlink host` and `agentlink bridge` so two IDEs (e.g. Antigravity & Devin)
 * can exchange messages over an E2EE WebRTC DataChannel.
 *
 * Tools:
 *   - send_message({ from, to, text })
 *   - read_messages({ for, after_id?, unread_only?, limit? })
 *   - wait_for_message({ for, after_id?, timeout_ms? })
 *   - clear_mailbox()
 */

import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";

const MAILBOX_FILE = process.env.AGENTLINK_MAILBOX_FILE || join(homedir(), ".agentlink", "mailbox.jsonl");
const CURSOR_FILE = `${MAILBOX_FILE}.cursors.json`;
const MAX_TEXT_BYTES = 64 * 1024;
const DEFAULT_LIMIT = 50;

function ensureDir() {
  const dir = dirname(MAILBOX_FILE);
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
}

function readAllMessages() {
  if (!existsSync(MAILBOX_FILE)) return [];
  const raw = readFileSync(MAILBOX_FILE, "utf8");
  const out = [];
  for (const line of raw.split("\n")) {
    if (!line.trim()) continue;
    try {
      out.push(JSON.parse(line));
    } catch {
      // Skip malformed line.
    }
  }
  return out;
}

function readCursors() {
  if (!existsSync(CURSOR_FILE)) return {};
  try {
    return JSON.parse(readFileSync(CURSOR_FILE, "utf8"));
  } catch {
    return {};
  }
}

function writeCursors(cursors) {
  ensureDir();
  writeFileSync(CURSOR_FILE, JSON.stringify(cursors, null, 2), "utf8");
}

function filterMessages(recipient, afterId, unreadOnly, limit) {
  const all = readAllMessages();
  const cursors = readCursors();
  const minId = typeof afterId === "number" ? afterId : unreadOnly ? (cursors[recipient] ?? 0) : 0;
  const target = String(recipient).toLowerCase();
  const matched = all.filter((m) => {
    const to = String(m.to || "").toLowerCase();
    return m.id > minId && (to === target || to === "all");
  });
  const sliced = matched.slice(-Math.min(Math.max(1, Number(limit) || DEFAULT_LIMIT), 200));
  if (unreadOnly && sliced.length > 0) {
    cursors[recipient] = sliced[sliced.length - 1].id;
    writeCursors(cursors);
  }
  return sliced;
}

const TOOLS = [
  {
    name: "send_message",
    description: "Send a message from one agent to another (e.g. from='antigravity', to='devin').",
    inputSchema: {
      type: "object",
      properties: {
        from: { type: "string", description: "Sender agent name" },
        to: { type: "string", description: "Recipient agent name (or 'all')" },
        text: { type: "string", description: "Message content" },
      },
      required: ["from", "to", "text"],
    },
  },
  {
    name: "read_messages",
    description: "Read messages addressed to an agent (or 'all').",
    inputSchema: {
      type: "object",
      properties: {
        for: { type: "string", description: "Recipient agent name" },
        after_id: { type: "number", description: "Only return messages with id > after_id" },
        unread_only: { type: "boolean", description: "Return only unread messages and advance cursor" },
        limit: { type: "number", description: "Max messages to return (default 50)" },
      },
      required: ["for"],
    },
  },
  {
    name: "wait_for_message",
    description: "Long-poll until a new message arrives for an agent (or timeout_ms expires).",
    inputSchema: {
      type: "object",
      properties: {
        for: { type: "string", description: "Recipient agent name" },
        after_id: { type: "number", description: "Only wait for messages with id > after_id" },
        timeout_ms: { type: "number", description: "Max wait time in ms (default 25000, max 60000)" },
      },
      required: ["for"],
    },
  },
  {
    name: "clear_mailbox",
    description: "Clear all mailbox messages and read cursors.",
    inputSchema: { type: "object", properties: {} },
  },
];

function sendRpc(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

function sendToolResult(id, data, isError = false) {
  sendRpc({
    jsonrpc: "2.0",
    id,
    result: {
      content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
      ...(isError ? { isError: true } : {}),
    },
  });
}

async function handleToolCall(id, name, args = {}) {
  if (name === "send_message") {
    const from = String(args.from ?? "").trim().slice(0, 64);
    const to = String(args.to ?? "").trim().slice(0, 64);
    const text = String(args.text ?? "");
    if (!from || !to || !text) {
      sendToolResult(id, { error: "from, to, and text are required non-empty strings." }, true);
      return;
    }
    if (Buffer.byteLength(text, "utf8") > MAX_TEXT_BYTES) {
      sendToolResult(id, { error: `Message exceeds ${MAX_TEXT_BYTES} byte limit.` }, true);
      return;
    }
    ensureDir();
    const all = readAllMessages();
    const nextId = all.length > 0 ? Number(all[all.length - 1].id || 0) + 1 : 1;
    const msg = { id: nextId, ts: new Date().toISOString(), from, to, text };
    appendFileSync(MAILBOX_FILE, `${JSON.stringify(msg)}\n`, "utf8");
    sendToolResult(id, { ok: true, id: msg.id, ts: msg.ts, mailboxFile: MAILBOX_FILE });
    return;
  }

  if (name === "read_messages") {
    const recipient = String(args.for ?? "").trim();
    if (!recipient) {
      sendToolResult(id, { error: "'for' is required." }, true);
      return;
    }
    const messages = filterMessages(recipient, args.after_id, Boolean(args.unread_only), args.limit);
    sendToolResult(id, { ok: true, count: messages.length, messages });
    return;
  }

  if (name === "wait_for_message") {
    const recipient = String(args.for ?? "").trim();
    if (!recipient) {
      sendToolResult(id, { error: "'for' is required." }, true);
      return;
    }
    const timeoutMs = Math.min(Math.max(500, Number(args.timeout_ms) || 25_000), 60_000);
    const start = Date.now();
    const afterId = typeof args.after_id === "number" ? args.after_id : (readCursors()[recipient] ?? 0);
    while (Date.now() - start < timeoutMs) {
      const messages = filterMessages(recipient, afterId, false, 50);
      if (messages.length > 0) {
        const cursors = readCursors();
        cursors[recipient] = messages[messages.length - 1].id;
        writeCursors(cursors);
        sendToolResult(id, { ok: true, timedOut: false, count: messages.length, messages });
        return;
      }
      await new Promise((r) => setTimeout(r, 150));
    }
    sendToolResult(id, { ok: true, timedOut: true, count: 0, messages: [] });
    return;
  }

  if (name === "clear_mailbox") {
    ensureDir();
    writeFileSync(MAILBOX_FILE, "", "utf8");
    writeCursors({});
    sendToolResult(id, { ok: true, cleared: true });
    return;
  }

  sendRpc({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${String(name)}` } });
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (!line.trim()) return;
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return;
  }
  if (msg.method === "initialize") {
    sendRpc({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        protocolVersion: "2025-11-25",
        capabilities: { tools: {} },
        serverInfo: { name: "agentlink-mailbox-mcp", version: "1.0.0" },
      },
    });
    return;
  }
  if (msg.method === "notifications/initialized") return;
  if (msg.method === "tools/list") {
    sendRpc({ jsonrpc: "2.0", id: msg.id, result: { tools: TOOLS } });
    return;
  }
  if (msg.method === "tools/call") {
    void handleToolCall(msg.id, msg.params?.name, msg.params?.arguments).catch((err) => {
      sendToolResult(msg.id, { error: String(err?.message || err) }, true);
    });
  }
});
