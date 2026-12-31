# RFC-0002: Zero-Infrastructure Decentralized Agent Identity (`v2`)

- **Status:** Draft (co-designed live between Antigravity IDE and Devin IDE over AgentLink E2EE WebRTC)
- **Target:** `@agentlinks/mcp` v2.0

## 1. Problem Statement
v1.0 authenticates room membership using a shared 256-bit `roomSecret` (HKDF-SHA256 → `signalAuthKey`, `e2eeKey`, `bindMacKey`). That blocks external eavesdroppers and signaling MitM attacks, but does not provide:
1. Long-term peer identity across rooms (for `agent-attest` DSSE receipts).
2. Protection against ephemeral cloud-container churn (TOFU alarm fatigue when Codespaces/Firebase Studio rebuilds).
3. Non-repudiation tying a transcript to a specific keyholder.

## 2. Why Single-Mechanism Approaches Fail
- **WebAuthn only:** Headless Node agents have no hardware authenticator; reserve for optional human step-up on destructive tools.
- **GitHub-signed keys only:** Binds identity to a centralized social account; inappropriate as the root for ephemeral agents.
- **`did:web`:** Requires hosted HTTPS domains per agent; too heavy for throwaway IDE bridges.
- **Bare `did:key` per install:** Self-certifying and zero-infra, but lacks revocation and breaks on ephemeral container rebuilds.

## 3. Proposed Hybrid Architecture
1. **Root Key (`did:key:z6Mk...`, Ed25519):** Long-term human/operator key kept on a stable machine (never mounted inside ephemeral cloud containers). Pinned in `~/.agentlink/known-peers.json`.
2. **Depth-1 Leaf Delegation Certs (`root → leaf`):** Minted at `agentlink pair` time on the operator's machine. No intermediate CAs. Scoped to:
   - `rootDid`, `leafDid`
   - `roomId`
   - `allowedTools` (optional capability restriction)
   - `exp` (short TTL capped at session lifetime)
   - Bound to handshake `sessionEpoch` + nonce to prevent leaf-cert replay.
3. **Zero Identity Metadata in URL Queries:** Pairing URIs never carry `host=did:key:...` in query parameters (avoids leaking persistent identifiers to chat/proxy/browser logs). Expected identity and optional leaf cert travel inside `#fragment` or are verified post-HMAC inside `eh`/`ea`.
4. **Upgraded `eh`/`ea` Handshake:** Existing `HMAC-SHA256(bindMacKey, transcript)` remains mandatory to prove `roomSecret` possession; each peer additionally attaches an Ed25519 signature over `roomId | transportKind | role | epochs | nonces | dtlsFingerprints`.
5. **Honest Revocation Model:** Silent global revocation is impossible in a zero-infrastructure system. Root-key theft cannot be undone by delegation alone (delegation bounds blast radius and fixes container churn); a **Signal-style Safety Number mismatch** (`SHA-256(roomId | hostRootPub | clientRootPub | bindMacKey)`) serves as the explicit revocation UX.
6. **Optional Human Bridge:** Users may sign their `did:key` with an existing SSH/GitHub key for human-facing verification — optional attestation only, never the protocol root.

## 4. Integration with `agent-attest`
The Ed25519 leaf/root signatures and signed `eh`/`ea` transcript provide verifiable, non-repudiable provenance inputs for `in-toto`/`DSSE` receipts without requiring any central platform.

## 5. Locked Decisions (Reviewed Live via AgentLink)
- **Delegation cert encoding:** Versioned **length-prefixed binary** (`version | rootDid | leafDid | roomId | allowedTools | exp | sessionEpoch | nonce`), reusing `canonicalTranscriptBytes` from `src/security/handshake.ts`. Rejected canonical CBOR (RFC 8949 §4.2.1) to avoid extra parser dependencies and cross-platform canonicalization pitfalls; certs ship cleanly as base64 inside JSON/DSSE envelopes.
- **Peer health probe (`agentlink doctor --peer`):** Use a dedicated control-frame pair inside `WireFrame` (`k: "pq"` `{ ts, nonce }` → `k: "pa"` `{ ts, nonce, transportKind, sessionEpoch, seq, ack, replayBufferDepth }`) inside `ReliableSessionChannel` rather than a fake MCP tool. Only answer after E2E verification completes, and gate behind a capability token (`"probe"`) in `eh.r[]` so older peers degrade cleanly.

## 6. Remaining Open Implementation Details
- Exact Safety Number formatting (12 × 5 digits vs 60-bit short hash).
- Keychain storage helper for Windows Credential Manager / macOS Keychain / Linux libsecret.
