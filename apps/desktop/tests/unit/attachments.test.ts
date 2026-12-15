import { describe, expect, it } from "vitest";
import { AttachmentHub, REPLAY_LIMIT, type Caller } from "../../src/lib/attachments";
import { bytesToB64 } from "../../src/lib/b64";
import type { Request } from "../../src/lib/types";

const enc = (s: string) => new TextEncoder().encode(s);
const dec = (chunks: Uint8Array[]) => chunks.map((c) => new TextDecoder().decode(c)).join("");

class FakeCaller implements Caller {
  calls: Request[] = [];
  release?: () => void;
  constructor(private scrollback: string, private hold = false) {}
  call<T>(request: Request): Promise<T> {
    this.calls.push(request);
    if (request.op === "attach") {
      const res = { session: {}, scrollback_b64: bytesToB64(enc(this.scrollback)) } as T;
      if (this.hold) return new Promise((r) => (this.release = () => r(res)));
      return Promise.resolve(res);
    }
    return Promise.resolve(null as T);
  }
}

describe("attachment hub", () => {
  it("attaches once, replays to later panes, detaches after the last", async () => {
    const caller = new FakeCaller("hello ");
    const hub = new AttachmentHub(caller);
    const a: Uint8Array[] = [];
    const b: Uint8Array[] = [];
    const offA = await hub.subscribe("s", (x) => a.push(x));
    hub.handle({ kind: "output", session_id: "s", data_b64: bytesToB64(enc("world")) });
    const offB = await hub.subscribe("s", (x) => b.push(x));
    expect(dec(a)).toBe("hello world");
    expect(dec(b)).toBe("hello world");
    expect(caller.calls.filter((c) => c.op === "attach")).toHaveLength(1);
    offA();
    expect(caller.calls.some((c) => c.op === "detach")).toBe(false);
    offB();
    expect(caller.calls.filter((c) => c.op === "detach")).toHaveLength(1);
    expect(hub.isAttached("s")).toBe(false);
  });

  it("puts scrollback before output that raced ahead of the attach reply", async () => {
    const caller = new FakeCaller("old ", true);
    const hub = new AttachmentHub(caller);
    const got: Uint8Array[] = [];
    const pending = hub.subscribe("s", (x) => got.push(x));
    hub.handle({ kind: "output", session_id: "s", data_b64: bytesToB64(enc("new")) });
    caller.release!();
    await pending;
    expect(dec(got)).toBe("old new");
  });

  it("bounds the replay buffer", async () => {
    const hub = new AttachmentHub(new FakeCaller(""));
    await hub.subscribe("s", () => {});
    const chunk = bytesToB64(new Uint8Array(256 * 1024));
    for (let i = 0; i < 10; i++) hub.handle({ kind: "output", session_id: "s", data_b64: chunk });
    let total = 0;
    await hub.subscribe("s", (x) => (total += x.length));
    expect(total).toBeLessThanOrEqual(REPLAY_LIMIT);
    expect(total).toBeGreaterThan(0);
  });
});
