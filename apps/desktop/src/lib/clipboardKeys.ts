/**
 * What a key press in a terminal pane means for the clipboard.
 *
 * - "copy-native" / "paste-native": keep the key away from the shell and let
 *   the web view do its own copy or paste, which xterm.js already handles
 *   (this is the same path the right-click menu uses).
 * - "copy" / "paste": do it through the clipboard API.
 * - null: not a clipboard key; the terminal handles it.
 *
 * On Windows and Linux this follows Windows Terminal: Ctrl+V pastes, and
 * Ctrl+C copies when text is selected and interrupts when nothing is. On macOS
 * Cmd+C and Cmd+V already work and Ctrl keys belong to the shell.
 */
export type ClipboardAction = "copy-native" | "paste-native" | "copy" | "paste";

type Key = Pick<KeyboardEvent, "ctrlKey" | "shiftKey" | "altKey" | "metaKey" | "key" | "code">;

export function clipboardAction(ev: Key, hasSelection: boolean, isMac: boolean): ClipboardAction | null {
  // Alt is excluded so AltGr combinations still type their characters.
  if (!ev.ctrlKey || ev.altKey || ev.metaKey) return null;
  // Follow the keyboard layout (Dvorak and so on); fall back to the physical
  // key for layouts that do not produce Latin letters.
  const letter = /^[a-z]$/i.test(ev.key) ? ev.key.toLowerCase() : ev.code.replace("Key", "").toLowerCase();

  if (letter === "c") {
    if (ev.shiftKey) return "copy";
    return !isMac && hasSelection ? "copy-native" : null;
  }
  if (letter === "v") {
    if (isMac) return ev.shiftKey ? "paste" : null;
    return "paste-native";
  }
  return null;
}
