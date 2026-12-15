import type { ApprovalInfo, BridgeEvent, DaemonStatus, DataDirs, Request } from "./types";

/**
 * Everything the UI needs from the outside world. The real implementation
 * talks to the Rust side of the Tauri app, which talks to the daemon. The
 * mock implementation exists only for UI tests and is compiled in only when
 * Vite runs in "mock" mode; it never produces terminal output.
 */
export interface Backend {
  readonly kind: "tauri" | "mock" | "unavailable";
  connect(): Promise<DaemonStatus>;
  call<T>(request: Request): Promise<T>;
  input(sessionId: string, data: string): Promise<void>;
  vote(approvalId: string, digest: string, approve: boolean): Promise<ApprovalInfo>;
  onEvent(handler: (e: BridgeEvent) => void): Promise<() => void>;
  dataDirs(): Promise<DataDirs>;
  /** Ask the user where to save a file. Resolves to an absolute path or null. */
  chooseSavePath(defaultName: string): Promise<string | null>;
}

export function errorMessage(e: unknown): string {
  if (e && typeof e === "object" && "message" in e) return String((e as { message: unknown }).message);
  return String(e);
}

export function errorCode(e: unknown): string | null {
  if (e && typeof e === "object" && "code" in e) return String((e as { code: unknown }).code);
  return null;
}

class UnavailableBackend implements Backend {
  readonly kind = "unavailable" as const;
  private fail(): never {
    throw { code: "unavailable", message: "This page only works inside the TermQuorum desktop app." };
  }
  connect(): Promise<DaemonStatus> {
    return Promise.reject({ code: "unavailable", message: "This page only works inside the TermQuorum desktop app." });
  }
  call<T>(): Promise<T> {
    return Promise.resolve().then(() => this.fail());
  }
  input(): Promise<void> {
    return Promise.resolve().then(() => this.fail());
  }
  vote(): Promise<ApprovalInfo> {
    return Promise.resolve().then(() => this.fail());
  }
  onEvent(): Promise<() => void> {
    return Promise.resolve(() => {});
  }
  dataDirs(): Promise<DataDirs> {
    return Promise.resolve().then(() => this.fail());
  }
  chooseSavePath(): Promise<string | null> {
    return Promise.resolve(null);
  }
}

export async function createBackend(): Promise<Backend> {
  if (import.meta.env.MODE === "mock") {
    const { MockBackend } = await import("./mockBackend");
    return new MockBackend();
  }
  if (typeof window !== "undefined" && "__TAURI_INTERNALS__" in window) {
    const { TauriBackend } = await import("./tauriBackend");
    return new TauriBackend();
  }
  return new UnavailableBackend();
}
