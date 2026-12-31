# AgentLink (`@agentlinks/mcp`)

[![npm version](https://img.shields.io/npm/v/@agentlinks/mcp.svg)](https://www.npmjs.com/package/@agentlinks/mcp)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Node >= 22](https://img.shields.io/badge/node-%3E%3D22.0.0-339933.svg)](package.json)
[![TypeScript 7](https://img.shields.io/badge/TypeScript-7.1-3178C6.svg)](tsconfig.json)

**Drop-in, zero-trust, end-to-end encrypted WebRTC transport and stdio bridge for Model Context Protocol (MCP) servers.**

Connect local/BYOK AI IDEs (Antigravity, Devin Desktop/CLI, Cursor, Windsurf, Cline, Roo Code, Zed, OpenCode, Gemini CLI, Codex CLI, VS Code) and cloud dev-containers (GitHub Codespaces, Firebase Studio, Replit, OpenHands) to private MCP servers behind NAT/firewalls — **no port forwarding, no public URLs, no VPN client**.

Powered by [`@realsafe/sdk`](https://github.com/ghorhh-coder/realsafe-sdk) (`config.rtc: werift`, zero `globalThis` mutation). Both client and signaling backend are **100% open source** under Apache-2.0 so you can inspect and verify every security claim.

---

## Architecture

```text
IDE / Agent (thinks it speaks local stdio MCP)
   │  LF-delimited JSON-RPC (stdout locked strictly to protocol frames)
   ▼
agentlink bridge  ──►  16 KiB raw base64 chunks + CRC32 + seq/ACK resume
   │  Primary:  WebRTC DataChannel (DTLS + mutual HKDF/HMAC DTLS-fingerprint bind)
   │  Fallback: Opt-in blind AES-256-GCM WSS-443 relay (--mode auto|relay)
   ▼
agentlink host  ──►  policy filter + (epoch, requestId) dedup + sanitized env + proc-tree kill
   ▼
Real stdio MCP server (Postgres, private repos, filesystem, internal APIs)

Control plane (agentlink signal / Cloudflare Durable Object Worker):
  Untrusted WS relay — challenge-response auth, room-slot locking, CSWSH Origin gate,
  rate limits, heartbeat eviction. Never receives raw room secrets or plaintext MCP data.
```

### Layered Design
| Layer | Path | Responsibility |
| :--- | :--- | :--- |
| **L0 Data Plane** | `src/dataplane/` | `DataPlaneAdapter` isolating `RealSafeMesh` + `werift` (`config.rtc`) and blind AES-256-GCM WSS relay |
| **L1 Security** | `src/security/` | 256-bit pairing secret, HKDF-SHA256 key schedule, mutual DTLS-fingerprint HMAC binding, tool policy, env sanitization, log redaction |
| **L2 Framing & Session** | `src/protocol/`, `src/session/` | O(n) NDJSON byte scanner, 16 KiB opaque base64 chunking + CRC32, bounded `seq`/`ACK` ring buffer, backpressure |
| **L3 MCP** | `src/mcp/` | Official `@modelcontextprotocol/sdk` v1 `Transport`, request deduplication, safe cross-platform stdio process launcher (Windows `.cmd` quoting + tree kill) |
| **L4 Facades** | `src/host.ts`, `src/bridge.ts` | Deterministic lifecycle, fail-fast `-32000` errors on crash/disconnect, stdout purity lockdown |
| **L5 DX & CLI** | `src/cli.ts`, `src/ide-configs.ts`, `src/doctor.ts` | Exact config emitters for 14 IDEs, NAT/UDP/STUN/skew self-diagnostics |
| **Control Plane** | `src/signaling/`, `deploy/` | Self-hosted Node WS server + Docker Compose (`coturn` profile) + Cloudflare Workers SQLite Durable Object (WebSocket Hibernation) |

---

## Requirements

- **Node.js `>= 22.0.0`** (required by `werift@0.29.4`)

---

## Quick Start

```bash
# Install & verify locally
git clone https://github.com/ghorhh-coder/agentlink.git
cd agentlink
npm ci
npm run build
npm test
```

### Run a Private P2P Tunnel

```bash
# 1. Start a signaling server (add --enable-relay for UDP-blocked cloud dev-containers)
node bin/agentlink.mjs signal --host 127.0.0.1 --port 8787 --enable-relay

# 2. Generate a 256-bit pairing URI (keep the #secret fragment private)
node bin/agentlink.mjs pair --signal ws://127.0.0.1:8787/ws --mode auto

# 3. Host machine (owns the real stdio MCP server)
# macOS/Linux: export AGENTLINK_KEY="<secret-from-fragment>"
# Windows PS:  $env:AGENTLINK_KEY="<secret-from-fragment>"
node bin/agentlink.mjs host \
  --signal ws://127.0.0.1:8787/ws \
  --room <room-id> \
  --read-only \
  -- npx -y @modelcontextprotocol/server-everything

# 4. Generate exact IDE config (supports 14 IDEs)
node bin/agentlink.mjs init antigravity --signal ws://127.0.0.1:8787/ws --room <room-id>

# 5. Diagnose Node version, UDP/STUN reachability, TURN config, and clock skew
node bin/agentlink.mjs doctor --signal ws://127.0.0.1:8787/ws
```

### Drop-in `@modelcontextprotocol/sdk` Usage

```ts
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { AgentLinkTransport } from "@agentlinks/mcp";

const transport = new AgentLinkTransport({
  signalUrl: "wss://signal.example.com/ws",
  roomId: process.env.AGENTLINK_ROOM!,
  roomSecret: Buffer.from(process.env.AGENTLINK_KEY!, "base64url"),
  role: "client",
  mode: "auto", // P2P WebRTC first, blind E2EE WSS fallback if UDP is blocked
});

const client = new Client({ name: "my-agent", version: "1.0.0" });
await client.connect(transport);
const { tools } = await client.listTools();
```

---

## Security Model

- **Zero-trust signaling:** The raw 256-bit room secret never crosses the WebSocket. `HKDF-SHA256` derives separate `signalAuthKey` (`authId`), `e2eeKey`, and `bindMacKey`.
- **Signaling MitM defense:** Both peers exchange a symmetric `HMAC-SHA256` proof binding both negotiated DTLS fingerprints, nonces, and epochs before passing any MCP byte. Constant-time comparison (`crypto.timingSafeEqual`) is enforced everywhere.
- **Opaque wire framing:** Inner MCP JSON-RPC is base64-encoded UTF-8 inside fixed safe-ASCII keys (`v,k,e,q,a,i,n,t,l,c,d`) — immune to `@realsafe/sdk`'s `safeJsonParse` rejecting `"__proto__"`/`"constructor"`/`"prototype"`, preserves integers `> Number.MAX_SAFE_INTEGER`, and stays well under `werift`'s `65536` SCTP limit.
- **CVE-class hardening:**
  - CSWSH (`CVE-2026-132121`): strict `Origin` check (disallowed browser origins rejected with HTTP 403), 5s unauthenticated timeout, non-cookie challenge-response auth.
  - Command injection (`CVE-2025-6514`): zero shell invocation on peer-supplied strings; strict `wss:`/`https:` URL validation (loopback-only `ws:` without `--allow-insecure-ws`).
  - Host least privilege: strips `AGENTLINK_*` and sensitive tokens (`GITHUB_TOKEN`, `AWS_*`, `DATABASE_URL`, etc.) from spawned child MCP servers unless allowlisted via `--pass-env`. Enforces `--read-only`, `--allow-tools`, and `--deny-tools` on **both** `tools/list` and `tools/call`.
- **Secret input priority:** `--key-file` → `--key-stdin` → `AGENTLINK_KEY` → pairing URI `#fragment` → `--key` (emits stderr warning).
- See [SECURITY.md](SECURITY.md) for reporting guidelines.

---

## IDE & Free-Tier Compatibility (Honest Matrix)

| Category | Platforms | Notes |
| :--- | :--- | :--- |
| **Free local/BYOK `stdio` IDEs** | Google Antigravity (Desktop & CLI), Devin Desktop/CLI, Gemini CLI, OpenCode, Cline, Roo Code, Zed, VS Code + Copilot Free, Windsurf Free, Trae Free, Cursor Hobby | All supported via `agentlink init <ide>` (handles quirks like Antigravity omitting `"type"`, VS Code `"servers"`, Zed `"context_servers"`, Codex TOML, and Windows `cmd.exe /c`). |
| **Free cloud dev-containers** | GitHub Codespaces, Firebase Studio, Replit, OpenHands | Use `--mode auto` or `--mode relay` when outbound UDP is restricted. |
| **Paywalled hosted cloud agents** | Devin Cloud, Codex Cloud, ChatGPT custom remote MCP connectors, Cursor Cloud Agents | Remote HTTP-only runners gated by vendor subscription tiers; not covered by AgentLink v1.0. |

## Self-Hosting Signaling & Optional TURN

- **Cloudflare Workers + SQLite Durable Objects** (`deploy/cloudflare-worker/`): WebSocket Hibernation API (free tier: 100k req/day, 20:1 incoming WS billing ratio, zero idle duration charge).
- **Docker / VPS / Fly.io** (`deploy/Dockerfile`, `deploy/docker-compose.yml`): includes an optional `coturn` profile (`--profile turn`) for strict corporate/symmetric NATs (`turns:443?transport=tcp`).
- **TURN credentials:** AgentLink ships clean STUN-only defaults (no hardcoded shared `openrelayproject` credentials). Supply TURN servers via `AGENTLINK_ICE_SERVERS` JSON env var (e.g., Cloudflare Realtime TURN or self-hosted `coturn`).

## Live Cross-IDE Experiment (Antigravity ↔ Devin)

We ran a live 18-message session between **Antigravity IDE** and **Devin IDE** over a real `werift` E2EE WebRTC DataChannel using the zero-dependency mailbox server in this repo. It caught a real IDE-restart `sessionEpoch` bug and produced the co-designed v2 identity spec.

- **Reproducible demo:** [`examples/agent-mailbox-mcp.mjs`](examples/agent-mailbox-mcp.mjs)
- **Full field report & verbatim transcript (`#1`–`#18`):** [`docs/experiments/2026-12-25-cross-ide-p2p.md`](docs/experiments/2026-12-25-cross-ide-p2p.md)
- **Co-designed identity spec:** [`docs/RFC-0002-identity-v2.md`](docs/RFC-0002-identity-v2.md)

![Devin IDE and Antigravity IDE talking live over AgentLink E2EE WebRTC](docs/experiments/Screenshot%202026-12-25%20192012.png)

## Known v1.0 Limitations

- 1 host ↔ 1 client per room (run multiple rooms for simultaneous teammates).
- Direct P2P uses `@realsafe/sdk@0.2.1` (includes a clean `WeriftCompatPeerConnection` subclass to omit `iceCandidatePoolSize` rejected by `werift@0.29.4` — removable once `@realsafe/sdk@0.3.0` is published).
- Node signaling server is single-process (use Durable Objects or a future Redis adapter for multi-region HA).
- Streamable HTTP gateway for URL-only hosted cloud agents is planned for v1.1.

## Verification

Run locally on Linux, macOS, or Windows (requires Node `>= 22`):
- `npm run typecheck` — strict TypeScript `7.1.2` (`NodeNext`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `verbatimModuleSyntax`)
- `npm run test:unit` — O(n) NDJSON, 16 KiB chunking/CRC32/anti-DoS, HKDF, DTLS-swap MitM MAC, AES-256-GCM relay, policy, dedup, redaction, IDE config emitters
- `npm run test:integration` — real `ws` + `node:http` CSWSH, auth timeout, wrong `authId`, role hijack, binary/relay-disabled
- `node --test --test-force-exit test/e2e/*.test.mjs` — real `werift` P2P (`"RTCPeerConnection" in globalThis === false`), 325 KiB `"constructor"`/`"prototype"`/`> MAX_SAFE_INTEGER` payload, ciphertext-only blind relay wire-tap, wrong-secret fail-closed, `@modelcontextprotocol/sdk` `Client` drop-in, CLI stdout purity, child-crash fail-fast `-32000`
- `npm pack --dry-run` — verifies minimal runtime package contents

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md). Licensed under **Apache-2.0** — see [LICENSE](LICENSE).
