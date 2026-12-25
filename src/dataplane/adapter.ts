import type { WireFrame } from "../protocol/wire.js";

export type DataPlaneKind = "webrtc" | "relay";

export interface DataPlaneCallbacks {
  readonly onOpen: () => void;
  readonly onFrame: (frame: WireFrame) => void;
  readonly onClose: (reason: string) => void;
  readonly onError: (error: Error) => void;
}

export interface DataPlaneAdapter {
  readonly kind: DataPlaneKind;
  isOpen(): boolean;
  sendFrame(frame: WireFrame): boolean;
  getLocalFingerprint(): string;
  getRemoteFingerprint(): string;
  close(): void;
}
