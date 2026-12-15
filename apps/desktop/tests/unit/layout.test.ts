import { describe, expect, it } from "vitest";
import * as L from "../../src/lib/layout";

describe("pane layout", () => {
  it("splits, closes and keeps focus on a pane that exists", () => {
    const tab = L.newTab("s1", "one");
    const a = tab.root.id;
    const r1 = L.split(tab.root, a, "row", "s2");
    expect(L.leaves(r1.root).map((l) => l.sessionId)).toEqual(["s1", "s2"]);
    const r2 = L.split(r1.root, r1.paneId, "column", "s3");
    expect(L.leaves(r2.root).map((l) => l.sessionId)).toEqual(["s1", "s2", "s3"]);
    const closed = L.close(r2.root, r1.paneId)!;
    expect(L.leaves(closed).map((l) => l.sessionId)).toEqual(["s1", "s3"]);
    expect(L.close(L.close(closed, a)!, r2.paneId)).toBeNull();
  });

  it("clamps split ratios and cycles focus", () => {
    const tab = L.newTab("s1", "one");
    const r = L.split(tab.root, tab.root.id, "row", "s2");
    const id = (r.root as Extract<L.PaneNode, { kind: "split" }>).id;
    const tight = L.setRatio(r.root, id, 0.01) as Extract<L.PaneNode, { kind: "split" }>;
    expect(tight.ratio).toBe(0.1);
    expect(L.neighbor(r.root, tab.root.id, 1)).toBe(r.paneId);
    expect(L.neighbor(r.root, tab.root.id, -1)).toBe(r.paneId);
  });

  it("points panes at a restarted session", () => {
    const tab = L.newTab("old", "one");
    const r = L.split(tab.root, tab.root.id, "row", "old");
    expect(L.leaves(L.replaceSession(r.root, "old", "new")).every((l) => l.sessionId === "new")).toBe(true);
  });
});
