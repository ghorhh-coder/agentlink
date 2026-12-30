# AGENTS.md — AgentLink (`@agentlinks/mcp`) Engineering Constitution

Rules for every coding agent and contributor working in this repository.

## 1. Product Positioning & Scope
- AgentLink is a **drop-in, zero-trust, E2EE transport for MCP** (`@agentlinks/mcp`): primary P2P WebRTC DataChannel via `@realsafe/sdk@^0.2.1` (`config.rtc: werift`), plus opt-in blind E2EE WSS-443 relay fallback for UDP-blocked cloud dev-containers and corporate networks.
- Keep the codebase lean, single-package ESM, minimal runtime dependencies (`@realsafe/sdk`, `@modelcontextprotocol/sdk`, `werift`, `ws`). Do not add speculative frameworks or unrelated refactors.
- Never claim support for paywalled hosted cloud agents as "free tier." Document actual platform constraints honestly.

## 2. Architecture & Layer Seams (Do Not Violate)
- **L0 `src/dataplane/`**: `DataPlaneAdapter` isolates WebRTC (`realsafe-engine.ts`) and blind relay (`relay-engine.ts`). L1–L5 must never import `werift` or touch `RTCPeerConnection` directly.
- **L1 `src/security/`**: Pairing secret resolution, HKDF-SHA256 key schedule, mutual E2E HMAC proof binding DTLS fingerprints, AES-256-GCM relay cipher, tool policy filter, secret redaction.
- **L2 `src/protocol/` & `src/session/`**: Opaque UTF-8 wire framing (`16 KiB` raw chunk cap), O(n) NDJSON byte scanner, bounded `seq`/`ACK` ring buffer for reconnect resume, backpressure.
- **L3 `src/mcp/`**: Raw JSON-RPC passthrough (never mutate valid MCP payloads via `JSON.parse`/`JSON.stringify` before forwarding!), v1 `Transport` adapter, safe cross-platform stdio process launcher, Host request deduplication.
- **L4 `src/host.ts`, `src/bridge.ts`**: Stdio/loopback-HTTP facades with deterministic lifecycle and shutdown.
- **L5 `src/cli.ts`, `src/ide-configs.ts`, `src/doctor.ts`**: UX, exact IDE config emitters, self-diagnostics.
- **Control Plane `src/signaling/`**: Untrusted WS relay with challenge-response auth, room-slot locking, `Origin` check, rate limits, heartbeat eviction, and optional ciphertext-only blind relay.

## 3. Hard Runtime & TypeScript 7 Invariants
- **ESM + Node >= 22**: `package.json` uses `"type": "module"` and `"engines": { "node": ">=22.0.0" }` (required by `werift@0.29.4`). Always use `.js` extensions in relative TS imports (`moduleResolution: "NodeNext"`).
- **TypeScript 7.1.2 strictness**: Keep `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `verbatimModuleSyntax`. Never use `baseUrl`, `moduleResolution: "node"`, `target: "es5"`, or `assert` import attributes.
- **Zero `globalThis` mutation**: Always pass `werift` to `@realsafe/sdk` via `config.rtc`. Verify `"RTCPeerConnection" in globalThis === false` in tests.
- **Stdout purity lockdown**: In `bridge` mode, capture raw `process.stdout.write` exclusively for LF-delimited (`\n`) JSON-RPC frames and redirect `console.log`/`info`/`debug`/`warn` to `process.stderr` **before** dynamically importing `werift` or `@realsafe/sdk`.
- **O(n) framing**: Never implement quadratic string-concatenation line readers. Scan only newly arrived bytes for `0x0A`, strip optional trailing `\r`, enforce `maxMessageBytes`.
- **Wire opacity**: Always base64-encode raw UTF-8 MCP JSON inside fixed safe-ASCII outer envelope keys (`v,k,e,q,a,i,n,t,l,c,d`). This guarantees immunity to `@realsafe/sdk`'s `safeJsonParse` rejecting `"__proto__"`/`"constructor"`/`"prototype"`, preserves integers `> Number.MAX_SAFE_INTEGER`, and eliminates JSON-escape size blowup past `werift`'s `65536` SCTP ceiling.

## 4. Security & Zero-Trust Invariants (Non-Negotiable)
- **No secret exposure**: Never send raw `roomSecret` over WS or store it on the signaling server. Derive domain-separated keys via HKDF-SHA256 (`signalAuthKey`, `e2eeKey`, `bindMacKey`). Prefer `AGENTLINK_KEY`, `--key-file`, or `--key-stdin`; emit a stderr warning when `--key` is passed in argv. Redact secrets/tokens from all logs and error messages.
- **MitM defense**: Refuse to pass any MCP byte until both peers complete mutual `timingSafeEqual` HMAC verification binding both DTLS fingerprints (or relay transcript) with `bindMacKey`.
- **CVE-class immunity**:
  - **DNS rebinding (CVE-2025-49596)**: Any local HTTP mode binds strictly to `127.0.0.1` / `::1`, requires a CSPRNG Bearer token, and validates `Host` and `Origin`.
  - **Command injection (CVE-2025-6514)**: Zero shell invocation on peer-supplied strings. Validate URL schemes strictly (`wss:`/`https:`, loopback-only opt-in `ws:`/`http:`). Never allow remote peers to influence `command`, `args`, `env`, or `cwd`.
  - **CSWSH (CVE-2026-132121)**: Enforce `Origin` policy and non-cookie challenge-response auth on signaling WS; close unauthenticated sockets after 5s.
- **DoS bounds**: Enforce hard caps on `maxMessageBytes` (16 MiB default), `maxConcurrentReassemblies` (16), `reassemblyTimeoutMs` (30s), `maxReplayBufferMessages` (256) / `maxReplayBufferBytes` (4 MiB), `maxQueuedOutboundBytes` (8 MiB), signaling WS `maxPayload` (64 KiB), room count, and per-IP/per-room rate limits.
- **Least privilege on Host**: Strip sensitive env vars (including all `AGENTLINK_*`) from spawned child MCP servers unless explicitly allowlisted via `--pass-env`. Enforce `--read-only`, `--allow-tools`, and `--deny-tools` on **both** `tools/list` and `tools/call`.
- **Constant-time comparisons**: Use `crypto.timingSafeEqual` (checking equal byte lengths first) for every MAC, auth token, and verifier check.
- **No public shared TURN creds**: Never hardcode third-party shared TURN credentials like `openrelayproject`. Always override `iceServers` explicitly.

## 5. Reliability, Lifecycle & Cross-Platform Invariants
- **No silent drops or double-execution**: Use monotonic `(sessionEpoch, seq, ack)` ring buffer + Host-side `(sessionEpoch, requestId)` deduplication cache so reconnects never double-execute mutating `tools/call` requests. Emit JSON-RPC `-32000` immediately on unrecoverable disconnect or child crash.
- **Backpressure & bounded memory**: Pause stdin/producers when outbound queue or `bufferedAmount` exceeds high-water mark; resume on drain.
- **Clock skew awareness**: Compare `Date.now()` against signaling `welcome.serverTime`; warn loudly on `|skew| > 10s` and fall back to blind WSS relay in `mode=auto` when `|skew| > 45s` (since `@realsafe/sdk` enforces a 60s window).
- **Windows safety**: Handle Node's `EINVAL` on direct `.cmd`/`.bat` spawns safely without raw shell string concatenation; resolve `node` + JS entrypoint when possible or use explicit `cmd.exe /d /s /c` quoting. Always kill the full process tree (`taskkill /T /F` on Windows, negative PID process group on POSIX) with bounded shutdown timers (`<= 3s`) and `try/finally` cleanup for listeners, timers, and `werift` sockets.
- **No silent catch blocks**: Catch errors explicitly, log structured context to `stderr`, redact secrets, and never swallow fatal protocol/security errors.

## 6. Code Style & Comment Discipline
- Match terse, idiomatic TypeScript with explicit return types on exported APIs.
- Write `why`-only comments (security invariants, protocol edge cases, platform quirks) — never narrate what the code obviously does.
- Keep functions cohesive and single-purpose. Validate untrusted external inputs (`null`, `undefined`, `""`, wrong types, oversized values) at module boundaries before trusting them.

## 7. Mandatory Verification Before Declaring Done
- Run `npm run typecheck`, `npm run build`, and `npm test` (unit + real `ws` integration + real `werift` P2P + blind WSS relay E2E + dedup + MitM rejection + CSWSH + Windows process-tree cleanup + stdout purity + zero `globalThis` mutation).
- Verify `npm pack --dry-run` includes only intended runtime artifacts (`dist`, `bin`, `README.md`, `LICENSE`, `SECURITY.md`).
- Never run `git push`, `gh pr create`, or publish without explicit user confirmation.
