import { createHmac } from "node:crypto";
import { safeEqualBytes } from "../config.js";
import type { PeerRole } from "../protocol/signal-types.js";

/**
 * Extracts and canonicalizes DTLS fingerprints from an SDP string so both peers
 * bind the exact DTLS certificates negotiated over an untrusted signaling server.
 */
export function extractDtlsFingerprints(sdp: string | null | undefined): string {
  if (!sdp || typeof sdp !== "string") return "";
  const fps: string[] = [];
  for (const line of sdp.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed.toLowerCase().startsWith("a=fingerprint:")) continue;
    const value = trimmed.slice("a=fingerprint:".length).trim().toLowerCase().replace(/\s+/g, " ");
    if (value.length > 0 && !fps.includes(value)) {
      fps.push(value);
    }
  }
  fps.sort();
  return fps.join(";");
}

export interface BindTranscript {
  readonly roomId: string;
  readonly transportKind: "webrtc" | "relay";
  readonly signerRole: PeerRole;
  readonly peerRole: PeerRole;
  readonly signerEpoch: string;
  readonly peerEpoch: string;
  readonly signerNonce: string;
  readonly peerNonce: string;
  readonly signerFingerprint: string;
  readonly peerFingerprint: string;
}

function lenPrefix(value: string): Buffer {
  const buf = Buffer.from(value, "utf8");
  const hdr = Buffer.allocUnsafe(4);
  hdr.writeUInt32BE(buf.byteLength, 0);
  return Buffer.concat([hdr, buf]);
}

function canonicalTranscriptBytes(t: BindTranscript): Buffer {
  return Buffer.concat([
    lenPrefix("agentlink-bind-v1"),
    lenPrefix(t.roomId),
    lenPrefix(t.transportKind),
    lenPrefix(t.signerRole),
    lenPrefix(t.peerRole),
    lenPrefix(t.signerEpoch),
    lenPrefix(t.peerEpoch),
    lenPrefix(t.signerNonce),
    lenPrefix(t.peerNonce),
    lenPrefix(t.signerFingerprint),
    lenPrefix(t.peerFingerprint),
  ]);
}

export function computeBindMac(bindMacKey: Uint8Array, transcript: BindTranscript): string {
  return createHmac("sha256", bindMacKey)
    .update(canonicalTranscriptBytes(transcript))
    .digest("base64url");
}

export function verifyBindMac(
  bindMacKey: Uint8Array,
  transcript: BindTranscript,
  providedMacBase64Url: string,
): boolean {
  if (typeof providedMacBase64Url !== "string" || providedMacBase64Url.length === 0) {
    return false;
  }
  const expected = Buffer.from(computeBindMac(bindMacKey, transcript), "base64url");
  const provided = Buffer.from(providedMacBase64Url, "base64url");
  return safeEqualBytes(expected, provided);
}
