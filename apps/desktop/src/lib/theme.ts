import type { ITheme } from "@xterm/xterm";

// Original TermQuorum palette: graphite surfaces with emerald and teal accents.

export const darkTerminal: ITheme = {
  background: "#14171a",
  foreground: "#d7dde2",
  cursor: "#34d399",
  cursorAccent: "#14171a",
  selectionBackground: "#2dd4bf55",
  black: "#1c2024",
  red: "#f0727a",
  green: "#34d399",
  yellow: "#e9c46a",
  blue: "#6aa9f0",
  magenta: "#c49bf0",
  cyan: "#2dd4bf",
  white: "#d7dde2",
  brightBlack: "#5b646d",
  brightRed: "#ff9aa0",
  brightGreen: "#6ee7b7",
  brightYellow: "#f4d58d",
  brightBlue: "#94c3f7",
  brightMagenta: "#d9bcf7",
  brightCyan: "#5eead4",
  brightWhite: "#f3f5f7",
};

export const lightTerminal: ITheme = {
  background: "#f7f8f9",
  foreground: "#22272c",
  cursor: "#047857",
  cursorAccent: "#f7f8f9",
  selectionBackground: "#0d948833",
  black: "#22272c",
  red: "#c2343e",
  green: "#047857",
  yellow: "#8a6100",
  blue: "#1d5fae",
  magenta: "#7a3fb8",
  cyan: "#0f766e",
  white: "#d7dde2",
  brightBlack: "#5b646d",
  brightRed: "#d9454f",
  brightGreen: "#059669",
  brightYellow: "#a87700",
  brightBlue: "#2a74cc",
  brightMagenta: "#9353d3",
  brightCyan: "#0d9488",
  brightWhite: "#ffffff",
};

export const FONT_FAMILY = '"Cascadia Mono", "Cascadia Code", "JetBrains Mono", "SF Mono", Menlo, Consolas, "DejaVu Sans Mono", monospace';
