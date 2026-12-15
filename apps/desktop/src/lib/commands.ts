import type { App } from "../state/app";

export interface Command {
  id: string;
  title: string;
  shortcut?: string;
  run(app: App): void;
  enabled?(app: App): boolean;
}

const hasTab = (a: App) => !!a.activeTab;
const focused = (a: App) => {
  const t = a.tabs.find((x) => x.id === a.activeTab);
  return t ? { tab: t.id, pane: t.focused } : null;
};

export function commands(app: App): Command[] {
  const list: Command[] = [
    { id: "new-session", title: "New session...", shortcut: "Ctrl+Shift+T", run: (a) => a.setDialog({ kind: "new-session" }) },
    { id: "split-right", title: "Split pane right", shortcut: "Ctrl+Shift+D", run: (a) => void a.splitFocused("row"), enabled: hasTab },
    { id: "split-down", title: "Split pane down", shortcut: "Ctrl+Shift+E", run: (a) => void a.splitFocused("column"), enabled: hasTab },
    {
      id: "close-pane",
      title: "Close pane (session keeps running)",
      shortcut: "Ctrl+Shift+W",
      run: (a) => {
        const f = focused(a);
        if (f) a.closePane(f.tab, f.pane);
      },
      enabled: hasTab,
    },
    { id: "next-tab", title: "Next tab", shortcut: "Ctrl+Tab", run: (a) => a.cycleTab(1), enabled: hasTab },
    { id: "prev-tab", title: "Previous tab", shortcut: "Ctrl+Shift+Tab", run: (a) => a.cycleTab(-1), enabled: hasTab },
    { id: "next-pane", title: "Focus next pane", shortcut: "Ctrl+Shift+]", run: (a) => a.focusNextPane(1), enabled: hasTab },
    { id: "prev-pane", title: "Focus previous pane", shortcut: "Ctrl+Shift+[", run: (a) => a.focusNextPane(-1), enabled: hasTab },
    {
      id: "rename-tab",
      title: "Rename tab...",
      run: (a) => a.activeTab && a.setDialog({ kind: "rename-tab", tabId: a.activeTab }),
      enabled: hasTab,
    },
    {
      id: "rename-session",
      title: "Rename session...",
      shortcut: "Ctrl+Shift+R",
      run: (a) => {
        const s = a.focusedSession();
        if (s) a.setDialog({ kind: "rename-session", sessionId: s.id });
      },
      enabled: (a) => !!a.focusedSession(),
    },
    {
      id: "find",
      title: "Find in terminal",
      shortcut: "Ctrl+Shift+F",
      run: (a) => {
        const f = focused(a);
        if (f) a.setSearchPane(f.pane);
      },
      enabled: hasTab,
    },
    {
      id: "stop-session",
      title: "Stop focused session",
      run: (a) => {
        const s = a.focusedSession();
        if (s)
          a.setDialog({
            kind: "confirm",
            title: `Stop ${s.name}?`,
            body: "The session's process is terminated.",
            confirmLabel: "Stop session",
            danger: true,
            onConfirm: () => void a.stopSession(s.id),
          });
      },
      enabled: (a) => !!a.focusedSession(),
    },
    {
      id: "detach-all",
      title: "Detach every viewer of the focused session",
      run: (a) => {
        const s = a.focusedSession();
        if (s) void a.detachAll(s.id);
      },
      enabled: (a) => !!a.focusedSession(),
    },
    { id: "approvals", title: "Show approvals", run: (a) => (a.setSettings({ inspector: true }), a.setInspectorTab("approvals")) },
    { id: "jobs", title: "Show agent jobs", run: (a) => (a.setSettings({ inspector: true }), a.setInspectorTab("jobs")) },
    { id: "audit", title: "Open audit log", run: (a) => a.setDialog({ kind: "audit" }) },
    { id: "policy", title: "Check a command against policy...", run: (a) => a.setDialog({ kind: "policy" }) },
    { id: "add-host", title: "Add SSH host...", run: (a) => a.setDialog({ kind: "add-host" }) },
    { id: "toggle-sidebar", title: "Toggle sidebar", shortcut: "Ctrl+Shift+B", run: (a) => a.setSettings({ sidebar: !a.settings.sidebar }) },
    { id: "toggle-inspector", title: "Toggle inspector", shortcut: "Ctrl+Shift+I", run: (a) => a.setSettings({ inspector: !a.settings.inspector }) },
    { id: "toggle-theme", title: "Toggle light or dark theme", run: (a) => a.setSettings({ theme: a.settings.theme === "dark" ? "light" : "dark" }) },
    { id: "font-up", title: "Increase font size", shortcut: "Ctrl+Shift+=", run: (a) => a.setSettings({ fontSize: Math.min(28, a.settings.fontSize + 1) }) },
    { id: "font-down", title: "Decrease font size", shortcut: "Ctrl+Shift+-", run: (a) => a.setSettings({ fontSize: Math.max(9, a.settings.fontSize - 1) }) },
    { id: "reconnect", title: "Reconnect to the daemon", run: (a) => void a.reconnect() },
    { id: "refresh", title: "Refresh sessions, hosts and approvals", run: (a) => void a.refresh() },
    { id: "shortcuts", title: "Keyboard shortcuts", shortcut: "F1", run: (a) => a.setDialog({ kind: "shortcuts" }) },
  ];
  for (const p of app.profiles) {
    list.push({ id: `profile-${p.id}`, title: `New ${p.name} session`, run: (a) => void a.createSession({ profile_id: p.id }) });
  }
  for (const s of app.sessions) {
    list.push({ id: `open-${s.id}`, title: `Open session: ${s.name}`, run: (a) => a.openSession(s.id) });
  }
  return list;
}

/** Keyboard shortcut to command id. Matching uses KeyboardEvent.code so layouts do not matter. */
export function shortcutFor(e: KeyboardEvent): string | null {
  if (e.key === "F1") return "shortcuts";
  if (e.ctrlKey && e.code === "Tab") return e.shiftKey ? "prev-tab" : "next-tab";
  if (!(e.ctrlKey && e.shiftKey) || e.altKey) return null;
  const map: Record<string, string> = {
    KeyP: "palette",
    KeyT: "new-session",
    KeyD: "split-right",
    KeyE: "split-down",
    KeyW: "close-pane",
    KeyF: "find",
    KeyR: "rename-session",
    KeyB: "toggle-sidebar",
    KeyI: "toggle-inspector",
    BracketRight: "next-pane",
    BracketLeft: "prev-pane",
    Equal: "font-up",
    Minus: "font-down",
  };
  return map[e.code] ?? null;
}
