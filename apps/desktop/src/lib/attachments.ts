// Shares one daemon attachment per session among every pane that shows it.
//
// The first pane to show a session attaches and receives the daemon's
// scrollback. Later panes get a copy of what this window has seen so far.
// When the last pane goes away the window detaches; the session keeps
// running in the daemon.

import { b64ToBytes } from "./b64";
import type { AttachResult, DaemonEvent, Request } from "./types";

type Sink = (bytes: Uint8Array) => void;

interface Entry {
  sinks: Set<Sink>;
  buffer: Uint8Array[];
  bufferBytes: number;
  ready: Promise<void>;
}

/** How much output to keep per session for panes opened later. */
export const REPLAY_LIMIT = 1024 * 1024;

export interface Caller {
  call<T>(request: Request): Promise<T>;
}

export class AttachmentHub {
  private entries = new Map<string, Entry>();
  constructor(private caller: Caller) {}

  /** Start showing a session. Resolves to a function that stops showing it. */
  async subscribe(sessionId: string, sink: Sink): Promise<() => void> {
    let entry = this.entries.get(sessionId);
    if (!entry) {
      const e: Entry = { sinks: new Set(), buffer: [], bufferBytes: 0, ready: Promise.resolve() };
      e.ready = this.caller.call<AttachResult>({ op: "attach", session_id: sessionId }).then((res) => {
        // Output events can reach the window before the attach reply does.
        // They are newer than the scrollback, so the scrollback goes first.
        const bytes = b64ToBytes(res.scrollback_b64);
        if (bytes.length) {
          e.buffer.unshift(bytes);
          e.bufferBytes += bytes.length;
        }
      });
      this.entries.set(sessionId, e);
      entry = e;
      try {
        await e.ready;
      } catch (err) {
        this.entries.delete(sessionId);
        throw err;
      }
    } else {
      await entry.ready;
    }
    for (const chunk of entry.buffer) sink(chunk);
    entry.sinks.add(sink);
    const e = entry;
    return () => {
      e.sinks.delete(sink);
      if (e.sinks.size === 0 && this.entries.get(sessionId) === e) {
        this.entries.delete(sessionId);
        this.caller.call({ op: "detach", session_id: sessionId }).catch(() => {});
      }
    };
  }

  private push(e: Entry, bytes: Uint8Array, deliver: boolean) {
    e.buffer.push(bytes);
    e.bufferBytes += bytes.length;
    while (e.bufferBytes > REPLAY_LIMIT && e.buffer.length > 1) {
      e.bufferBytes -= e.buffer.shift()!.length;
    }
    if (deliver) for (const s of e.sinks) s(bytes);
  }

  handle(ev: DaemonEvent) {
    if (ev.kind === "output") {
      const e = this.entries.get(ev.session_id);
      if (e) this.push(e, b64ToBytes(ev.data_b64), true);
    } else if (ev.kind === "detached") {
      // Another client used "detach all". Forget the attachment; panes
      // reattach when the user asks.
      this.entries.delete(ev.session_id);
    }
  }

  isAttached(sessionId: string): boolean {
    return this.entries.has(sessionId);
  }

  /** Drop everything, for example after the daemon connection closed. */
  reset() {
    this.entries.clear();
  }
}
