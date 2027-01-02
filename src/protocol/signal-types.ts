import { isValidRoomId } from "../config.js";

export type PeerRole = "host" | "client";

export type ClientSignalFrame =
  | {
      readonly type: "auth";
      readonly roomId: string;
      readonly role: PeerRole;
      readonly peerId: string;
      readonly authId: string;
      readonly mac: string;
    }
  | {
      readonly type: "signal";
      readonly to: string;
      readonly signalType: string;
      readonly payload: unknown;
    }
  | {
      readonly type: "relay";
      readonly data: string;
    }
  | {
      readonly type: "ping";
      readonly ts: number;
    };

export type ServerSignalFrame =
  | {
      readonly type: "challenge";
      readonly nonce: string;
      readonly serverTime: number;
    }
  | {
      readonly type: "welcome";
      readonly sessionId: string;
      readonly peerId: string | null;
      readonly peerPresent: boolean;
      readonly relayEnabled: boolean;
      readonly serverTime: number;
    }
  | {
      readonly type: "peer-joined";
      readonly role: PeerRole;
      readonly peerId: string;
    }
  | {
      readonly type: "peer-left";
      readonly role: PeerRole;
      readonly peerId: string;
    }
  | {
      readonly type: "signal";
      readonly from: string;
      readonly signalType: string;
      readonly payload: unknown;
    }
  | {
      readonly type: "relay";
      readonly from: string;
      readonly data: string;
    }
  | {
      readonly type: "pong";
      readonly ts: number;
      readonly serverTime: number;
    }
  | {
      readonly type: "error";
      readonly code: string;
      readonly message: string;
    };

const PEER_ID_RE = /^[A-Za-z0-9._:-]{1,64}$/;
const SIGNAL_TYPES = new Set(["offer", "answer", "candidate", "ready", "peer-ready", "fallback-relay"]);

export function isValidPeerId(v: unknown): v is string {
  return typeof v === "string" && PEER_ID_RE.test(v);
}

export function isPeerRole(v: unknown): v is PeerRole {
  return v === "host" || v === "client";
}

export function parseClientSignalFrame(raw: string): ClientSignalFrame | null {
  let obj: unknown;
  try {
    obj = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
  const o = obj as Record<string, unknown>;
  switch (o["type"]) {
    case "auth":
      if (
        !isValidRoomId(o["roomId"]) ||
        !isPeerRole(o["role"]) ||
        !isValidPeerId(o["peerId"]) ||
        typeof o["authId"] !== "string" ||
        o["authId"].length < 32 ||
        o["authId"].length > 128 ||
        typeof o["mac"] !== "string" ||
        o["mac"].length < 32 ||
        o["mac"].length > 128
      ) {
        return null;
      }
      return {
        type: "auth",
        roomId: o["roomId"],
        role: o["role"],
        peerId: o["peerId"],
        authId: o["authId"],
        mac: o["mac"],
      };
    case "signal":
      if (
        !isValidPeerId(o["to"]) ||
        typeof o["signalType"] !== "string" ||
        !SIGNAL_TYPES.has(o["signalType"])
      ) {
        return null;
      }
      return {
        type: "signal",
        to: o["to"],
        signalType: o["signalType"],
        payload: o["payload"],
      };
    case "relay":
      if (typeof o["data"] !== "string" || o["data"].length === 0) return null;
      return { type: "relay", data: o["data"] };
    case "ping":
      if (typeof o["ts"] !== "number" || !Number.isFinite(o["ts"])) return null;
      return { type: "ping", ts: o["ts"] };
    default:
      return null;
  }
}

export function parseServerSignalFrame(raw: string): ServerSignalFrame | null {
  let obj: unknown;
  try {
    obj = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
  const o = obj as Record<string, unknown>;
  switch (o["type"]) {
    case "challenge":
      if (typeof o["nonce"] !== "string" || typeof o["serverTime"] !== "number") return null;
      return { type: "challenge", nonce: o["nonce"], serverTime: o["serverTime"] };
    case "welcome":
      if (
        typeof o["sessionId"] !== "string" ||
        (o["peerId"] !== null && typeof o["peerId"] !== "string") ||
        typeof o["peerPresent"] !== "boolean" ||
        typeof o["relayEnabled"] !== "boolean" ||
        typeof o["serverTime"] !== "number"
      ) {
        return null;
      }
      return {
        type: "welcome",
        sessionId: o["sessionId"],
        peerId: o["peerId"],
        peerPresent: o["peerPresent"],
        relayEnabled: o["relayEnabled"],
        serverTime: o["serverTime"],
      };
    case "peer-joined":
    case "peer-left":
      if (!isPeerRole(o["role"]) || !isValidPeerId(o["peerId"])) return null;
      return { type: o["type"], role: o["role"], peerId: o["peerId"] };
    case "signal":
      if (!isValidPeerId(o["from"]) || typeof o["signalType"] !== "string") return null;
      return { type: "signal", from: o["from"], signalType: o["signalType"], payload: o["payload"] };
    case "relay":
      if (!isValidPeerId(o["from"]) || typeof o["data"] !== "string") return null;
      return { type: "relay", from: o["from"], data: o["data"] };
    case "pong":
      if (typeof o["ts"] !== "number" || typeof o["serverTime"] !== "number") return null;
      return { type: "pong", ts: o["ts"], serverTime: o["serverTime"] };
    case "error":
      if (typeof o["code"] !== "string" || typeof o["message"] !== "string") return null;
      return { type: "error", code: o["code"], message: o["message"] };
    default:
      return null;
  }
}
