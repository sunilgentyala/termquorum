import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { AttachmentHub } from "../lib/attachments";
import { errorMessage, type Backend } from "../lib/backend";
import * as L from "../lib/layout";
import type {
  ApprovalInfo,
  BridgeEvent,
  CreateSession,
  DaemonStatus,
  EnvironmentClass,
  HostProfile,
  JobInfo,
  ProfileInfo,
  SessionInfo,
} from "../lib/types";

export type Connection = "connecting" | "connected" | "disconnected" | "unavailable";
export type InspectorTab = "approvals" | "jobs" | "session";
export type Dialog =
  | { kind: "none" }
  | { kind: "new-session" }
  | { kind: "add-host" }
  | { kind: "audit" }
  | { kind: "policy" }
  | { kind: "rename-session"; sessionId: string }
  | { kind: "rename-tab"; tabId: string }
  | { kind: "vote"; approval: ApprovalInfo; approve: boolean }
  | { kind: "shortcuts" }
  | { kind: "confirm"; title: string; body: string; confirmLabel: string; danger?: boolean; onConfirm: () => void };

export interface Toast {
  id: number;
  tone: "info" | "ok" | "error";
  text: string;
}

export interface Settings {
  theme: "dark" | "light";
  fontSize: number;
  sidebar: boolean;
  inspector: boolean;
}

const SETTINGS_KEY = "termquorum.settings.v1";

function loadSettings(): Settings {
  const base: Settings = { theme: "dark", fontSize: 14, sidebar: true, inspector: true };
  try {
    const raw = localStorage.getItem(SETTINGS_KEY);
    if (raw) return { ...base, ...JSON.parse(raw) };
  } catch {
    // Ignore unreadable settings and use the defaults.
  }
  return base;
}

export interface App {
  backend: Backend;
  hub: AttachmentHub;
  connection: Connection;
  connectionError: string | null;
  status: DaemonStatus | null;
  profiles: ProfileInfo[];
  sessions: SessionInfo[];
  approvals: ApprovalInfo[];
  jobs: JobInfo[];
  hosts: HostProfile[];
  tabs: L.Tab[];
  activeTab: string | null;
  /** Bumped when the daemon connection is re-established, so panes reattach. */
  epoch: number;
  /** Sessions whose view another client detached; panes offer to reattach. */
  kicked: Set<string>;
  settings: Settings;
  dialog: Dialog;
  paletteOpen: boolean;
  inspectorTab: InspectorTab;
  toasts: Toast[];
  searchPane: string | null;

  reconnect(): Promise<void>;
  refresh(): Promise<void>;
  createSession(req: Partial<CreateSession>, where?: { split?: L.Direction }): Promise<void>;
  openSession(sessionId: string): void;
  splitFocused(direction: L.Direction): Promise<void>;
  closePane(tabId: string, paneId: string): void;
  closeTab(tabId: string): void;
  focusPane(tabId: string, paneId: string): void;
  focusNextPane(step: 1 | -1): void;
  setActiveTab(tabId: string): void;
  cycleTab(step: 1 | -1): void;
  renameTab(tabId: string, title: string): void;
  setRatio(tabId: string, splitId: string, ratio: number): void;
  stopSession(sessionId: string): Promise<void>;
  removeSession(sessionId: string): Promise<void>;
  renameSession(sessionId: string, name: string): Promise<void>;
  detachAll(sessionId: string): Promise<void>;
  reattach(sessionId: string): void;
  restartSession(sessionId: string): Promise<void>;
  connectHost(name: string): Promise<void>;
  focusedSession(): SessionInfo | undefined;
  setSettings(patch: Partial<Settings>): void;
  setDialog(d: Dialog): void;
  setPaletteOpen(open: boolean): void;
  setInspectorTab(t: InspectorTab): void;
  setSearchPane(paneId: string | null): void;
  toast(tone: Toast["tone"], text: string): void;
  dismissToast(id: number): void;
  defaultEnvironment: EnvironmentClass;
}

const Ctx = createContext<App | null>(null);

export function useApp(): App {
  const v = useContext(Ctx);
  if (!v) throw new Error("useApp outside AppProvider");
  return v;
}

export function AppProvider({ backend, children }: { backend: Backend; children: ReactNode }) {
  const hub = useMemo(() => new AttachmentHub(backend), [backend]);
  const [connection, setConnection] = useState<Connection>(backend.kind === "unavailable" ? "unavailable" : "connecting");
  const [connectionError, setConnectionError] = useState<string | null>(null);
  const [status, setStatus] = useState<DaemonStatus | null>(null);
  const [profiles, setProfiles] = useState<ProfileInfo[]>([]);
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [approvals, setApprovals] = useState<ApprovalInfo[]>([]);
  const [jobs, setJobs] = useState<JobInfo[]>([]);
  const [hosts, setHosts] = useState<HostProfile[]>([]);
  const [tabs, setTabs] = useState<L.Tab[]>([]);
  const [activeTab, setActiveTabState] = useState<string | null>(null);
  const [epoch, setEpoch] = useState(0);
  const [kicked, setKicked] = useState<Set<string>>(new Set());
  const [settings, setSettingsState] = useState<Settings>(loadSettings);
  const [dialog, setDialog] = useState<Dialog>({ kind: "none" });
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>("approvals");
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [searchPane, setSearchPane] = useState<string | null>(null);
  const toastSeq = useRef(0);
  const tabsRef = useRef(tabs);
  tabsRef.current = tabs;
  const activeRef = useRef(activeTab);
  activeRef.current = activeTab;
  const profilesRef = useRef(profiles);
  profilesRef.current = profiles;
  const sessionsRef = useRef(sessions);
  sessionsRef.current = sessions;

  const toast = useCallback((tone: Toast["tone"], text: string) => {
    const id = ++toastSeq.current;
    setToasts((t) => [...t.slice(-3), { id, tone, text }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), tone === "error" ? 9000 : 4500);
  }, []);
  const dismissToast = useCallback((id: number) => setToasts((t) => t.filter((x) => x.id !== id)), []);

  const setSettings = useCallback((patch: Partial<Settings>) => {
    setSettingsState((s) => {
      const next = { ...s, ...patch };
      try {
        localStorage.setItem(SETTINGS_KEY, JSON.stringify(next));
      } catch {
        // Settings still apply for this run.
      }
      return next;
    });
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = settings.theme;
  }, [settings.theme]);

  const loadSessions = useCallback(async () => setSessions(await backend.call<SessionInfo[]>({ op: "list_sessions" })), [backend]);
  const loadApprovals = useCallback(async () => setApprovals(await backend.call<ApprovalInfo[]>({ op: "list_approvals" })), [backend]);
  const loadJobs = useCallback(async () => setJobs(await backend.call<JobInfo[]>({ op: "list_jobs" })), [backend]);
  const loadHosts = useCallback(async () => setHosts(await backend.call<HostProfile[]>({ op: "list_hosts" })), [backend]);
  const loadStatus = useCallback(async () => setStatus(await backend.call<DaemonStatus>({ op: "status" })), [backend]);

  const refresh = useCallback(async () => {
    try {
      const [p] = await Promise.all([
        backend.call<ProfileInfo[]>({ op: "list_profiles" }),
        loadSessions(),
        loadApprovals(),
        loadJobs(),
        loadHosts(),
        loadStatus(),
      ]);
      setProfiles(p);
    } catch (e) {
      toast("error", `Could not load data from the daemon: ${errorMessage(e)}`);
    }
  }, [backend, loadSessions, loadApprovals, loadJobs, loadHosts, loadStatus, toast]);

  const reconnect = useCallback(async () => {
    if (backend.kind === "unavailable") return;
    setConnection("connecting");
    try {
      const st = await backend.connect();
      setStatus(st);
      setConnection("connected");
      setConnectionError(null);
      hub.reset();
      setKicked(new Set());
      setEpoch((e) => e + 1);
      await refresh();
    } catch (e) {
      setConnection("disconnected");
      setConnectionError(errorMessage(e));
    }
  }, [backend, hub, refresh]);

  // Daemon events.
  useEffect(() => {
    let off: (() => void) | undefined;
    let cancelled = false;
    const debounce = new Map<string, ReturnType<typeof setTimeout>>();
    const soon = (key: string, f: () => Promise<void>) => {
      clearTimeout(debounce.get(key));
      debounce.set(
        key,
        setTimeout(() => f().catch(() => {}), 120),
      );
    };
    const handle = (e: BridgeEvent) => {
      if (e.type === "connection") {
        if (!e.connected) {
          hub.reset();
          setConnection("disconnected");
          setConnectionError(e.error);
        }
        return;
      }
      const ev = e.event;
      hub.handle(ev);
      switch (ev.kind) {
        case "output":
          break;
        case "session_state":
          setSessions((list) => list.map((s) => (s.id === ev.session_id ? { ...s, state: ev.state, exit_code: ev.exit_code } : s)));
          soon("sessions", loadSessions);
          break;
        case "sessions_changed":
          soon("sessions", loadSessions);
          soon("status", loadStatus);
          break;
        case "detached":
          setKicked((k) => new Set(k).add(ev.session_id));
          break;
        case "approvals_changed":
          soon("approvals", loadApprovals);
          soon("status", loadStatus);
          break;
        case "jobs_changed":
          soon("jobs", loadJobs);
          break;
        case "audit_appended":
          setStatus((s) => (s ? { ...s, audit_events: Math.max(s.audit_events, ev.seq) } : s));
          break;
      }
    };
    backend.onEvent(handle).then((u) => {
      if (cancelled) u();
      else off = u;
    });
    return () => {
      cancelled = true;
      off?.();
      debounce.forEach((t) => clearTimeout(t));
    };
  }, [backend, hub, loadSessions, loadApprovals, loadJobs, loadStatus]);

  useEffect(() => {
    void reconnect();
  }, [reconnect]);

  // Keep approval countdowns and expiry honest even when no event arrives.
  useEffect(() => {
    if (connection !== "connected") return;
    const t = setInterval(() => {
      loadApprovals().catch(() => {});
    }, 15000);
    return () => clearInterval(t);
  }, [connection, loadApprovals]);

  const updateTab = useCallback((tabId: string, f: (t: L.Tab) => L.Tab | null) => {
    setTabs((list) => {
      const out: L.Tab[] = [];
      for (const t of list) {
        if (t.id !== tabId) out.push(t);
        else {
          const n = f(t);
          if (n) out.push(n);
        }
      }
      return out;
    });
  }, []);

  const setActiveTab = useCallback((id: string) => setActiveTabState(id), []);

  const openSession = useCallback(
    (sessionId: string) => {
      for (const t of tabsRef.current) {
        const l = L.leaves(t.root).find((x) => x.sessionId === sessionId);
        if (l) {
          setActiveTabState(t.id);
          updateTab(t.id, (tab) => ({ ...tab, focused: l.id }));
          return;
        }
      }
      const s = sessionsRef.current.find((x) => x.id === sessionId);
      const tab = L.newTab(sessionId, s?.name ?? "session");
      setTabs((list) => [...list, tab]);
      setActiveTabState(tab.id);
    },
    [updateTab],
  );

  const defaultEnvironment: EnvironmentClass = "development";

  const createSession = useCallback(
    async (req: Partial<CreateSession>, where?: { split?: L.Direction }) => {
      try {
        const profileId = req.command ? null : (req.profile_id ?? profilesRef.current[0]?.id ?? null);
        if (!req.command && !profileId) {
          toast("error", "No shell profile was found on this machine.");
          return;
        }
        const s = await backend.call<SessionInfo>({
          op: "create_session",
          profile_id: profileId,
          command: req.command ?? null,
          name: req.name ?? null,
          cwd: req.cwd ?? null,
          cols: req.cols ?? 120,
          rows: req.rows ?? 32,
          environment: req.environment ?? defaultEnvironment,
          record: req.record ?? false,
        });
        setSessions((list) => (list.some((x) => x.id === s.id) ? list : [...list, s]));
        const tabId = activeRef.current;
        if (where?.split && tabId) {
          updateTab(tabId, (t) => {
            const r = L.split(t.root, t.focused, where.split!, s.id);
            return { ...t, root: r.root, focused: r.paneId };
          });
        } else {
          const tab = L.newTab(s.id, s.name);
          setTabs((list) => [...list, tab]);
          setActiveTabState(tab.id);
        }
      } catch (e) {
        toast("error", `Could not start the session: ${errorMessage(e)}`);
      }
    },
    [backend, toast, updateTab],
  );

  const focusedSession = useCallback((): SessionInfo | undefined => {
    const t = tabsRef.current.find((x) => x.id === activeRef.current);
    if (!t) return undefined;
    const l = L.findLeaf(t.root, t.focused);
    return l ? sessionsRef.current.find((s) => s.id === l.sessionId) : undefined;
  }, []);

  const splitFocused = useCallback(
    async (direction: L.Direction) => {
      const cur = focusedSession();
      if (!activeRef.current) {
        await createSession({});
        return;
      }
      if (cur && cur.kind.type === "local") {
        await createSession({ profile_id: cur.kind.profile_id, environment: cur.environment }, { split: direction });
      } else {
        await createSession({}, { split: direction });
      }
    },
    [createSession, focusedSession],
  );

  const closePane = useCallback(
    (tabId: string, paneId: string) => {
      updateTab(tabId, (t) => {
        const root = L.close(t.root, paneId);
        if (!root) return null;
        const focused = L.findLeaf(root, t.focused) ? t.focused : L.leaves(root)[0].id;
        return { ...t, root, focused };
      });
      setTabs((list) => {
        if (!list.some((t) => t.id === activeRef.current)) setActiveTabState(list.at(-1)?.id ?? null);
        return list;
      });
    },
    [updateTab],
  );

  const closeTab = useCallback((tabId: string) => {
    setTabs((list) => {
      const i = list.findIndex((t) => t.id === tabId);
      const next = list.filter((t) => t.id !== tabId);
      if (activeRef.current === tabId) setActiveTabState(next[Math.min(i, next.length - 1)]?.id ?? null);
      return next;
    });
  }, []);

  const focusPane = useCallback(
    (tabId: string, paneId: string) => {
      setActiveTabState(tabId);
      updateTab(tabId, (t) => (t.focused === paneId ? t : { ...t, focused: paneId }));
    },
    [updateTab],
  );

  const focusNextPane = useCallback(
    (step: 1 | -1) => {
      const id = activeRef.current;
      if (id) updateTab(id, (t) => ({ ...t, focused: L.neighbor(t.root, t.focused, step) }));
    },
    [updateTab],
  );

  const cycleTab = useCallback((step: 1 | -1) => {
    const list = tabsRef.current;
    if (!list.length) return;
    const i = list.findIndex((t) => t.id === activeRef.current);
    setActiveTabState(list[(i + step + list.length) % list.length].id);
  }, []);

  const renameTab = useCallback(
    (tabId: string, title: string) => updateTab(tabId, (t) => ({ ...t, title: title.trim() || t.title, customTitle: !!title.trim() })),
    [updateTab],
  );

  const setRatio = useCallback(
    (tabId: string, splitId: string, ratio: number) => updateTab(tabId, (t) => ({ ...t, root: L.setRatio(t.root, splitId, ratio) })),
    [updateTab],
  );

  const act = useCallback(
    async (what: string, f: () => Promise<unknown>, done?: string) => {
      try {
        await f();
        if (done) toast("ok", done);
      } catch (e) {
        toast("error", `${what}: ${errorMessage(e)}`);
      }
    },
    [toast],
  );

  const stopSession = useCallback(
    (sessionId: string) => act("Could not stop the session", () => backend.call({ op: "stop", session_id: sessionId }), "Session stopped"),
    [act, backend],
  );

  const removeSession = useCallback(
    (sessionId: string) =>
      act("Could not remove the session", async () => {
        await backend.call({ op: "remove", session_id: sessionId });
        for (const t of tabsRef.current) {
          for (const l of L.leaves(t.root)) if (l.sessionId === sessionId) closePane(t.id, l.id);
        }
        await loadSessions();
      }),
    [act, backend, closePane, loadSessions],
  );

  const renameSession = useCallback(
    (sessionId: string, name: string) =>
      act("Could not rename the session", async () => {
        await backend.call({ op: "rename", session_id: sessionId, name });
        await loadSessions();
      }),
    [act, backend, loadSessions],
  );

  const detachAll = useCallback(
    (sessionId: string) =>
      act(
        "Could not detach viewers",
        () => backend.call({ op: "detach_all", session_id: sessionId }),
        "Every viewer was detached. The session keeps running.",
      ),
    [act, backend],
  );

  const reattach = useCallback((sessionId: string) => {
    setKicked((k) => {
      const n = new Set(k);
      n.delete(sessionId);
      return n;
    });
    setEpoch((e) => e + 1);
  }, []);

  const restartSession = useCallback(
    (sessionId: string) =>
      act("Could not restart", async () => {
        const old = sessionsRef.current.find((s) => s.id === sessionId);
        if (!old || old.kind.type !== "local") throw { message: "only local sessions can be restarted" };
        const s = await backend.call<SessionInfo>({
          op: "create_session",
          profile_id: old.kind.profile_id,
          command: null,
          name: old.name,
          cwd: null,
          cols: old.cols,
          rows: old.rows,
          environment: old.environment,
          record: old.recording,
        });
        setTabs((list) => list.map((t) => ({ ...t, root: L.replaceSession(t.root, sessionId, s.id) })));
        await loadSessions();
      }),
    [act, backend, loadSessions],
  );

  const connectHost = useCallback(
    (name: string) =>
      act("Could not connect", async () => {
        const s = await backend.call<SessionInfo>({ op: "connect_host", name, cols: 120, rows: 32 });
        setSessions((list) => [...list.filter((x) => x.id !== s.id), s]);
        const tab = L.newTab(s.id, s.name);
        setTabs((list) => [...list, tab]);
        setActiveTabState(tab.id);
      }),
    [act, backend],
  );

  // Tab titles follow their focused session's name unless the user renamed the tab.
  useEffect(() => {
    setTabs((list) => {
      let changed = false;
      const next = list.map((t) => {
        if (t.customTitle) return t;
        const l = L.findLeaf(t.root, t.focused);
        const s = l && sessions.find((x) => x.id === l.sessionId);
        if (s && s.name !== t.title) {
          changed = true;
          return { ...t, title: s.name };
        }
        return t;
      });
      return changed ? next : list;
    });
  }, [sessions, tabs]);

  const value: App = {
    backend,
    hub,
    connection,
    connectionError,
    status,
    profiles,
    sessions,
    approvals,
    jobs,
    hosts,
    tabs,
    activeTab,
    epoch,
    kicked,
    settings,
    dialog,
    paletteOpen,
    inspectorTab,
    toasts,
    searchPane,
    reconnect,
    refresh,
    createSession,
    openSession,
    splitFocused,
    closePane,
    closeTab,
    focusPane,
    focusNextPane,
    setActiveTab,
    cycleTab,
    renameTab,
    setRatio,
    stopSession,
    removeSession,
    renameSession,
    detachAll,
    reattach,
    restartSession,
    connectHost,
    focusedSession,
    setSettings,
    setDialog,
    setPaletteOpen,
    setInspectorTab,
    setSearchPane,
    toast,
    dismissToast,
    defaultEnvironment,
  };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}
