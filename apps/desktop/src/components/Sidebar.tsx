import { useState } from "react";
import { useApp } from "../state/app";
import { ENV_LABEL, STATE_LABEL, STATE_TONE, sessionTarget, shortId } from "../lib/format";
import { isLive, type SessionInfo } from "../lib/types";
import { errorMessage } from "../lib/backend";

export function Sidebar() {
  const app = useApp();
  const [filter, setFilter] = useState("");
  const f = filter.trim().toLowerCase();
  const match = (s: SessionInfo) => !f || `${s.name} ${sessionTarget(s)} ${s.environment} ${s.id}`.toLowerCase().includes(f);
  const live = app.sessions.filter((s) => isLive(s.state) && match(s));
  const ended = app.sessions.filter((s) => !isLive(s.state) && match(s));
  const hosts = app.hosts.filter((h) => !f || `${h.name} ${h.hostname} ${h.group ?? ""} ${h.tags.join(" ")}`.toLowerCase().includes(f));

  return (
    <aside className="tq-sidebar" aria-label="Sessions and hosts">
      <div className="p-3 pb-2">
        <input className="tq-input w-full" placeholder="Filter sessions and hosts" aria-label="Filter sessions and hosts" value={filter} onChange={(e) => setFilter(e.target.value)} />
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto px-2 pb-3">
        <Section title="Sessions" action={{ label: "New", onClick: () => app.setDialog({ kind: "new-session" }) }}>
          {live.length === 0 && <p className="tq-empty">No running sessions.</p>}
          {live.map((s) => (
            <SessionRow key={s.id} s={s} />
          ))}
        </Section>
        {ended.length > 0 && (
          <Section title="Finished">
            {ended.map((s) => (
              <SessionRow key={s.id} s={s} />
            ))}
          </Section>
        )}
        <Section title="Hosts" action={{ label: "Add", onClick: () => app.setDialog({ kind: "add-host" }) }}>
          {hosts.length === 0 && <p className="tq-empty">No saved hosts.</p>}
          {hosts.map((h) => (
            <div key={h.name} className="tq-row group" data-testid="host-row">
              <span className={`tq-dot ${h.favorite ? "tq-dot-ok" : "tq-dot-off"}`} aria-hidden />
              <div className="min-w-0 flex-1">
                <div className="truncate text-[13px]">{h.name}</div>
                <div className="tq-sub truncate">
                  {h.user}@{h.hostname}:{h.port} · {ENV_LABEL[h.environment]}
                </div>
              </div>
              <div className="tq-row-actions">
                <button className="tq-mini" onClick={() => app.connectHost(h.name)} title="Connect over SSH">
                  Connect
                </button>
                <button
                  className="tq-mini"
                  title="Remove this host"
                  onClick={() =>
                    app.setDialog({
                      kind: "confirm",
                      title: `Remove host ${h.name}?`,
                      body: "The saved connection details are deleted. Its trusted host key stays in known_hosts.",
                      confirmLabel: "Remove host",
                      danger: true,
                      onConfirm: async () => {
                        try {
                          await app.backend.call({ op: "remove_host", name: h.name });
                          await app.refresh();
                        } catch (e) {
                          app.toast("error", errorMessage(e));
                        }
                      },
                    })
                  }
                >
                  ✕
                </button>
              </div>
            </div>
          ))}
        </Section>
        <Section title="Profiles">
          {app.profiles.map((p) => (
            <button key={p.id} className="tq-row w-full text-left" onClick={() => app.createSession({ profile_id: p.id })} title={`${p.program} ${p.args.join(" ")}`}>
              <span className="tq-glyph" aria-hidden>
                ›
              </span>
              <span className="truncate text-[13px]">{p.name}</span>
            </button>
          ))}
          {app.profiles.length === 0 && <p className="tq-empty">No shells found.</p>}
        </Section>
      </div>
    </aside>
  );
}

function Section({ title, action, children }: { title: string; action?: { label: string; onClick: () => void }; children: React.ReactNode }) {
  return (
    <section className="mb-3">
      <div className="tq-section-title">
        <span>{title}</span>
        {action && (
          <button className="tq-link" onClick={action.onClick}>
            {action.label}
          </button>
        )}
      </div>
      {children}
    </section>
  );
}

function SessionRow({ s }: { s: SessionInfo }) {
  const app = useApp();
  const live = isLive(s.state);
  return (
    <div className="tq-row group" data-testid="session-row" data-session={s.id}>
      <span className={`tq-dot tq-dot-${STATE_TONE[s.state]}`} title={STATE_LABEL[s.state]} aria-label={STATE_LABEL[s.state]} />
      <button className="min-w-0 flex-1 text-left" onClick={() => app.openSession(s.id)} title="Open in a tab">
        <div className="flex items-center gap-1.5">
          <span className="truncate text-[13px]">{s.name}</span>
          {s.environment !== "development" && <span className={`tq-env tq-env-${s.environment}`}>{ENV_LABEL[s.environment]}</span>}
        </div>
        <div className="tq-sub truncate">
          {sessionTarget(s)} · {shortId(s.id)}
          {s.attached_clients > 0 ? ` · ${s.attached_clients} viewing` : ""}
          {s.recording ? " · recording" : ""}
        </div>
      </button>
      <div className="tq-row-actions">
        <button className="tq-mini" title="Rename" onClick={() => app.setDialog({ kind: "rename-session", sessionId: s.id })}>
          ✎
        </button>
        {live ? (
          <>
            <button className="tq-mini" title="Detach every viewer; the session keeps running" onClick={() => app.detachAll(s.id)}>
              ⏏
            </button>
            <button
              className="tq-mini"
              title="Stop the session"
              onClick={() =>
                app.setDialog({
                  kind: "confirm",
                  title: `Stop ${s.name}?`,
                  body: "The session's process is terminated. Its output stays available until you remove the session.",
                  confirmLabel: "Stop session",
                  danger: true,
                  onConfirm: () => void app.stopSession(s.id),
                })
              }
            >
              ■
            </button>
          </>
        ) : (
          <button className="tq-mini" title="Remove from the list" onClick={() => app.removeSession(s.id)}>
            ✕
          </button>
        )}
      </div>
    </div>
  );
}
