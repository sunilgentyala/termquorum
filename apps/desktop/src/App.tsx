import { useEffect } from "react";
import { useApp } from "./state/app";
import { Sidebar } from "./components/Sidebar";
import { TabBar } from "./components/TabBar";
import { PaneTree } from "./components/PaneTree";
import { Inspector } from "./components/Inspector";
import { StatusBar } from "./components/StatusBar";
import { CommandPalette } from "./components/CommandPalette";
import { Dialogs } from "./components/Dialogs";
import { commands, shortcutFor } from "./lib/commands";
import { isLive } from "./lib/types";
import { STATE_LABEL } from "./lib/format";

export function App() {
  const app = useApp();

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const id = shortcutFor(e);
      if (!id) return;
      if (id === "palette") {
        e.preventDefault();
        app.setPaletteOpen(!app.paletteOpen);
        return;
      }
      const c = commands(app).find((x) => x.id === id);
      if (!c || (c.enabled && !c.enabled(app))) return;
      e.preventDefault();
      c.run(app);
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [app]);

  if (app.connection === "unavailable") {
    return (
      <div className="tq-center">
        <div className="tq-card max-w-md">
          <h1 className="mb-2 text-lg font-semibold">TermQuorum</h1>
          <p>This page only works inside the TermQuorum desktop app, which connects to your local TermQuorum daemon.</p>
        </div>
      </div>
    );
  }

  const s = app.settings;
  return (
    <div className="tq-shell" data-sidebar={s.sidebar} data-inspector={s.inspector}>
      <header className="tq-titlebar">
        <button className="tq-btn-ghost" aria-label="Toggle sidebar" title="Toggle sidebar (Ctrl+Shift+B)" onClick={() => app.setSettings({ sidebar: !s.sidebar })}>
          ☰
        </button>
        <span className="tq-brand">
          <img src="/icon.png" alt="" width={18} height={18} />
          TermQuorum
        </span>
        <button className="tq-command-center" onClick={() => app.setPaletteOpen(true)} aria-label="Open the command palette">
          Search commands, sessions and profiles
          <kbd>Ctrl+Shift+P</kbd>
        </button>
        <span className="flex-1" />
        <button className="tq-btn-ghost" onClick={() => app.setDialog({ kind: "policy" })} title="Check a command against policy">
          Policy
        </button>
        <button className="tq-btn-ghost" onClick={() => app.setDialog({ kind: "audit" })} title="Audit log">
          Audit
        </button>
        <button className="tq-btn-ghost" aria-label="Toggle inspector" title="Toggle inspector (Ctrl+Shift+I)" onClick={() => app.setSettings({ inspector: !s.inspector })}>
          ◧
        </button>
      </header>
      {s.sidebar && <Sidebar />}
      <main className="tq-main">
        <TabBar />
        <div className="tq-stage">
          {app.tabs.map((t) => (
            <PaneTree key={t.id} tab={t} visible={t.id === app.activeTab} />
          ))}
          {app.tabs.length === 0 && <Welcome />}
        </div>
      </main>
      {s.inspector && <Inspector />}
      <StatusBar />
      {app.paletteOpen && <CommandPalette />}
      <Dialogs />
      <div className="tq-toasts" aria-live="polite">
        {app.toasts.map((t) => (
          <div key={t.id} className={`tq-toast tq-toast-${t.tone}`} role={t.tone === "error" ? "alert" : "status"}>
            <span>{t.text}</span>
            <button className="tq-btn-ghost" aria-label="Dismiss" onClick={() => app.dismissToast(t.id)}>
              ✕
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}

function Welcome() {
  const app = useApp();
  const running = app.sessions.filter((s) => isLive(s.state));
  if (app.connection === "connecting") return <div className="tq-center tq-sub">Connecting to the TermQuorum daemon...</div>;
  if (app.connection === "disconnected") {
    return (
      <div className="tq-center">
        <div className="tq-card max-w-lg">
          <h2 className="mb-2 font-semibold">The daemon is not reachable</h2>
          <p className="mb-2">{app.connectionError}</p>
          <p className="tq-help mb-3">
            The app starts <code>termquorumd</code> when it is installed next to the app or on your PATH. You can also start it yourself with <code>termquorum daemon start</code>.
          </p>
          <button className="tq-btn tq-btn-primary" onClick={() => app.reconnect()}>
            Try again
          </button>
        </div>
      </div>
    );
  }
  return (
    <div className="tq-center">
      <div className="tq-welcome">
        <h1>One terminal. Many agents. Trusted execution.</h1>
        <p className="tq-sub mb-4">Start a shell, or reattach to a session that kept running while no window was open.</p>
        <div className="mb-5 flex flex-wrap gap-2">
          {app.profiles.slice(0, 6).map((p) => (
            <button key={p.id} className="tq-btn" onClick={() => app.createSession({ profile_id: p.id })}>
              {p.name}
            </button>
          ))}
          <button className="tq-btn tq-btn-primary" onClick={() => app.setDialog({ kind: "new-session" })}>
            New session...
          </button>
        </div>
        {running.length > 0 && (
          <>
            <div className="tq-section-title">Running sessions</div>
            <div className="space-y-1">
              {running.map((s) => (
                <button key={s.id} className="tq-row w-full text-left" onClick={() => app.openSession(s.id)}>
                  <span className="truncate">{s.name}</span>
                  <span className="tq-sub ml-auto">{STATE_LABEL[s.state]}</span>
                </button>
              ))}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
