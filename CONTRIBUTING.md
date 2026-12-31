# Contributing to AgentLink

Thanks for contributing to `@agentlinks/mcp`!

## Local Setup

Requires **Node.js `>= 22.0.0`** (required by `werift@0.29.4`).

```bash
npm ci
npm run typecheck
npm run build
npm test
npm pack --dry-run
```

## Engineering Rules

1. Read [AGENTS.md](AGENTS.md) before modifying architecture or security boundaries.
2. Keep L0 (`src/dataplane/`) isolated — never import `werift` outside `src/dataplane/`.
3. Preserve zero `globalThis` mutation (`"RTCPeerConnection" in globalThis === false`).
4. Keep runtime dependencies minimal (`@realsafe/sdk`, `@modelcontextprotocol/sdk`, `werift`, `ws`).
5. Never commit secrets, pairing URIs, `.env` files, or generated `dist/` artifacts.
6. All PRs must pass `typecheck`, `build`, unit, integration, and real E2E tests on Linux and Windows.
