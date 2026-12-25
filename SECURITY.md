# Security Policy

## Reporting a Vulnerability
Do not open public issues for security vulnerabilities. Report privately to the maintainers with reproduction steps, affected versions, and impact.

## Security Model Summary
- **End-to-end encryption**: Primary P2P WebRTC DataChannels use DTLS, bound to a 256-bit room secret via HKDF-SHA256 and mutual constant-time HMAC proof over both peers' DTLS fingerprints before any MCP frame is accepted.
- **Untrusted signaling & relay**: The signaling server never receives the room secret and verifies only a derived `authId` challenge-response proof. Opt-in blind WSS relay fallback transports AES-256-GCM ciphertext only.
- **Host least privilege**: Spawned stdio MCP servers receive a sanitized environment (sensitive tokens and all `AGENTLINK_*` vars stripped unless allowlisted via `--pass-env`), plus optional `--read-only`, `--allow-tools`, and `--deny-tools` enforcement on both `tools/list` and `tools/call`.
- **Localhost & WS hardening**: Loopback HTTP listeners bind strictly to `127.0.0.1` / `::1`, require Bearer auth, and enforce `Host`/`Origin` checks (preventing DNS rebinding and CSWSH).
- **Secret handling**: Prefer `AGENTLINK_KEY`, `--key-file`, or `--key-stdin` over CLI `--key`.
