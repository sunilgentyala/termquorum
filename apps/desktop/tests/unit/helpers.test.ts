import { describe, expect, it } from "vitest";
import { fuzzyFilter, fuzzyScore } from "../../src/lib/fuzzy";
import { splitArgs, timeLeft } from "../../src/lib/format";
import { b64ToBytes, bytesToB64 } from "../../src/lib/b64";
import { shortcutFor } from "../../src/lib/commands";

describe("fuzzy matching", () => {
  it("matches subsequences and ranks word starts first", () => {
    expect(fuzzyScore("spr", "Split pane right")).not.toBeNull();
    expect(fuzzyScore("xyz", "Split pane right")).toBeNull();
    const out = fuzzyFilter(["Open audit log", "Toggle sidebar", "Show approvals"], "aud", (s) => s);
    expect(out[0]).toBe("Open audit log");
  });
});

describe("argument splitting", () => {
  it("respects quotes and never expands anything", () => {
    expect(splitArgs(`git commit -m "fix: it's fine"`)).toEqual(["git", "commit", "-m", "fix: it's fine"]);
    expect(splitArgs(`echo $HOME '' x`)).toEqual(["echo", "$HOME", "", "x"]);
    expect(splitArgs("   ")).toEqual([]);
  });
});

describe("base64", () => {
  it("round-trips arbitrary bytes", () => {
    const bytes = new Uint8Array(70000).map((_, i) => (i * 31) % 256);
    expect(b64ToBytes(bytesToB64(bytes))).toEqual(bytes);
  });
});

describe("time left", () => {
  it("reports expiry", () => {
    const now = Date.parse("2026-01-01T00:00:00Z");
    expect(timeLeft("2026-01-01T00:01:05Z", now)).toBe("in 1m 5s");
    expect(timeLeft("2025-12-31T23:59:00Z", now)).toBe("expired");
  });
});

describe("shortcuts", () => {
  const ev = (code: string, mods: Partial<KeyboardEvent> = {}) => ({ code, key: "", ctrlKey: true, shiftKey: true, altKey: false, ...mods }) as KeyboardEvent;
  it("maps Ctrl+Shift combinations by physical key", () => {
    expect(shortcutFor(ev("KeyP"))).toBe("palette");
    expect(shortcutFor(ev("KeyD"))).toBe("split-right");
    expect(shortcutFor(ev("KeyD", { shiftKey: false }))).toBeNull();
    expect(shortcutFor(ev("Tab", { shiftKey: false }))).toBe("next-tab");
  });
});
