import { describe, expect, it } from "vitest";
import { clipboardAction } from "../../src/lib/clipboardKeys";

const key = (letter: string, mods: { shift?: boolean; alt?: boolean; ctrl?: boolean } = {}) => ({
  ctrlKey: mods.ctrl ?? true,
  shiftKey: mods.shift ?? false,
  altKey: mods.alt ?? false,
  metaKey: false,
  key: letter,
  code: `Key${letter.toUpperCase()}`,
});

describe("clipboard keys on Windows and Linux", () => {
  it("pastes with Ctrl+V and Ctrl+Shift+V", () => {
    expect(clipboardAction(key("v"), false, false)).toBe("paste-native");
    expect(clipboardAction(key("V", { shift: true }), false, false)).toBe("paste-native");
  });
  it("copies with Ctrl+C only when text is selected", () => {
    expect(clipboardAction(key("c"), true, false)).toBe("copy-native");
    expect(clipboardAction(key("c"), false, false)).toBeNull();
    expect(clipboardAction(key("C", { shift: true }), false, false)).toBe("copy");
  });
  it("leaves AltGr and unrelated keys alone", () => {
    expect(clipboardAction(key("v", { alt: true }), false, false)).toBeNull();
    expect(clipboardAction(key("x"), true, false)).toBeNull();
    expect(clipboardAction(key("v", { ctrl: false }), false, false)).toBeNull();
  });
  it("uses the physical key on non-Latin layouts", () => {
    expect(clipboardAction({ ...key("v"), key: "м" }, false, false)).toBe("paste-native");
  });
});

describe("clipboard keys on macOS", () => {
  it("keeps Ctrl+C and Ctrl+V for the shell", () => {
    expect(clipboardAction(key("c"), true, true)).toBeNull();
    expect(clipboardAction(key("v"), false, true)).toBeNull();
  });
});
