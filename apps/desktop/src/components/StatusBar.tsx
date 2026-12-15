import { useApp } from "../state/app";

export function StatusBar() {
  const app = useApp();
  const st = app.status;
  const pending = app.approvals.filter((a) => a.status === "pending").length;
  const conn = {
    connecting: { cls: "tq-dot-warn", text: "Connecting to the daemon" },
    connected: { cls: "tq-dot-ok", text: "Daemon connected" },
    disconnected: { cls: "tq-dot-bad", text: "Daemon not connected" },
    unavailable: { cls: "tq-dot-bad", text: "Desktop backend unavailable" },
  }[app.connection];
  return (
    <footer className="tq-statusbar" role="contentinfo">
      <span className="flex items-center gap-1.5" data-testid="connection-state" data-state={app.connection}>
        <span className={`tq-dot ${conn.cls}`} aria-hidden />
        {conn.text}
      </span>
      {app.connection === "disconnected" && (
        <button className="tq-link" onClick={() => app.reconnect()}>
          Reconnect
        </button>
      )}
      {app.backend.kind === "mock" && <span className="tq-mock-flag">UI test mode: mock backend, no real terminals</span>}
      <span className="flex-1" />
      {st && (
        <>
          <span title="Sessions in the daemon">{app.sessions.length} sessions</span>
          <button
            className={`tq-link ${pending ? "tq-attn" : ""}`}
            onClick={() => {
              app.setSettings({ inspector: true });
              app.setInspectorTab("approvals");
            }}
          >
            {pending} pending approval{pending === 1 ? "" : "s"}
          </button>
          <button className="tq-link" onClick={() => app.setDialog({ kind: "audit" })} title="Open the audit log">
            audit #{st.audit_events}
          </button>
          <span title="Active QuorumGuard policy">policy {st.policy_version}</span>
          <span title={`daemon pid ${st.pid}, ${st.platform}`}>v{st.version}</span>
        </>
      )}
      <button className="tq-link" onClick={() => app.setSettings({ theme: app.settings.theme === "dark" ? "light" : "dark" })} aria-label="Toggle light or dark theme">
        {app.settings.theme === "dark" ? "Light" : "Dark"} theme
      </button>
    </footer>
  );
}
