import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { save } from "@tauri-apps/plugin-dialog";
import type { Backend } from "./backend";
import type { ApprovalInfo, BridgeEvent, DaemonStatus, DataDirs, Request } from "./types";

export class TauriBackend implements Backend {
  readonly kind = "tauri" as const;

  connect(): Promise<DaemonStatus> {
    return invoke<DaemonStatus>("connect");
  }

  call<T>(request: Request): Promise<T> {
    return invoke<T>("call", { request });
  }

  input(sessionId: string, data: string): Promise<void> {
    return invoke<void>("input", { sessionId, data });
  }

  vote(approvalId: string, digest: string, approve: boolean): Promise<ApprovalInfo> {
    return invoke<ApprovalInfo>("vote", { approvalId, digest, approve });
  }

  async onEvent(handler: (e: BridgeEvent) => void): Promise<() => void> {
    return listen<BridgeEvent>("tq-event", (e) => handler(e.payload));
  }

  dataDirs(): Promise<DataDirs> {
    return invoke<DataDirs>("data_dirs");
  }

  async chooseSavePath(defaultName: string): Promise<string | null> {
    const p = await save({ defaultPath: defaultName, filters: [{ name: "JSON", extensions: ["json"] }] });
    return p ?? null;
  }
}
