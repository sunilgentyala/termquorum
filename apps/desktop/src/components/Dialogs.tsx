import { useEffect, useState, type ReactNode } from "react";
import { useApp } from "../state/app";
import { errorMessage } from "../lib/backend";
import { DECISION_LABEL, ENV_LABEL, RISK_TONE, splitArgs } from "../lib/format";
import {
  ENVIRONMENTS,
  type AgentInfo,
  type AuditBundle,
  type AuditEvent,
  type EnvironmentClass,
  type HostKeyInfo,
  type HostProfile,
  type PolicyEvaluation,
  type VerifyReport,
} from "../lib/types";
import { commands } from "../lib/commands";

function Modal({ title, children, onClose, wide }: { title: string; children: ReactNode; onClose: () => void; wide?: boolean }) {
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  return (
    <div className="tq-overlay" onMouseDown={onClose}>
      <div className={`tq-modal ${wide ? "tq-modal-wide" : ""}`} role="dialog" aria-modal="true" aria-label={title} onMouseDown={(e) => e.stopPropagation()}>
        <div className="tq-modal-head">
          <h2>{title}</h2>
          <button className="tq-btn-ghost" aria-label="Close" onClick={onClose}>
            ✕
          </button>
        </div>
        <div className="tq-modal-body">{children}</div>
      </div>
    </div>
  );
}

function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="tq-field">
      <span>{label}</span>
      {children}
      {hint && <small>{hint}</small>}
    </label>
  );
}

function EnvSelect({ value, onChange }: { value: EnvironmentClass; onChange: (v: EnvironmentClass) => void }) {
  return (
    <select className="tq-input" value={value} onChange={(e) => onChange(e.target.value as EnvironmentClass)}>
      {ENVIRONMENTS.map((e) => (
        <option key={e} value={e}>
          {ENV_LABEL[e]}
        </option>
      ))}
    </select>
  );
}

export function Dialogs() {
  const app = useApp();
  const close = () => app.setDialog({ kind: "none" });
  const d = app.dialog;
  switch (d.kind) {
    case "none":
      return null;
    case "new-session":
      return <NewSession onClose={close} />;
    case "add-host":
      return <AddHost onClose={close} />;
    case "audit":
      return <Audit onClose={close} />;
    case "policy":
      return <PolicyCheck onClose={close} />;
    case "rename-session": {
      const s = app.sessions.find((x) => x.id === d.sessionId);
      return (
        <Rename
          title="Rename session"
          initial={s?.name ?? ""}
          onClose={close}
          onSave={(name) => {
            void app.renameSession(d.sessionId, name);
            close();
          }}
        />
      );
    }
    case "rename-tab": {
      const t = app.tabs.find((x) => x.id === d.tabId);
      return (
        <Rename
          title="Rename tab"
          initial={t?.title ?? ""}
          hint="Leave empty to follow the session name again."
          allowEmpty
          onClose={close}
          onSave={(name) => {
            app.renameTab(d.tabId, name);
            close();
          }}
        />
      );
    }
    case "vote":
      return <Vote onClose={close} />;
    case "confirm":
      return (
        <Modal title={d.title} onClose={close}>
          <p className="mb-4">{d.body}</p>
          <div className="tq-actions">
            <button className="tq-btn" onClick={close}>
              Cancel
            </button>
            <button
              className={`tq-btn ${d.danger ? "tq-btn-danger" : "tq-btn-primary"}`}
              autoFocus
              onClick={() => {
                close();
                d.onConfirm();
              }}
            >
              {d.confirmLabel}
            </button>
          </div>
        </Modal>
      );
    case "shortcuts":
      return (
        <Modal title="Keyboard shortcuts" onClose={close}>
          <table className="tq-table">
            <tbody>
              {commands(app)
                .filter((c) => c.shortcut)
                .map((c) => (
                  <tr key={c.id}>
                    <td>{c.title}</td>
                    <td className="text-right">
                      <kbd>{c.shortcut}</kbd>
                    </td>
                  </tr>
                ))}
              <tr>
                <td>Command palette</td>
                <td className="text-right">
                  <kbd>Ctrl+Shift+P</kbd>
                </td>
              </tr>
              <tr>
                <td>Copy selection / paste</td>
                <td className="text-right">
                  <kbd>Ctrl+Shift+C</kbd> <kbd>Ctrl+Shift+V</kbd>
                </td>
              </tr>
            </tbody>
          </table>
        </Modal>
      );
  }
}

function Rename({ title, initial, onClose, onSave, hint, allowEmpty }: { title: string; initial: string; onClose: () => void; onSave: (v: string) => void; hint?: string; allowEmpty?: boolean }) {
  const [v, setV] = useState(initial);
  return (
    <Modal title={title} onClose={onClose}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (allowEmpty || v.trim()) onSave(v.trim());
        }}
      >
        <Field label="Name" hint={hint}>
          <input className="tq-input" autoFocus value={v} maxLength={80} onChange={(e) => setV(e.target.value)} />
        </Field>
        <div className="tq-actions">
          <button type="button" className="tq-btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="tq-btn tq-btn-primary" disabled={!allowEmpty && !v.trim()}>
            Save
          </button>
        </div>
      </form>
    </Modal>
  );
}

function NewSession({ onClose }: { onClose: () => void }) {
  const app = useApp();
  const [profile, setProfile] = useState(app.profiles[0]?.id ?? "");
  const [custom, setCustom] = useState("");
  const [useCustom, setUseCustom] = useState(false);
  const [name, setName] = useState("");
  const [cwd, setCwd] = useState("");
  const [env, setEnv] = useState<EnvironmentClass>(app.defaultEnvironment);
  const [record, setRecord] = useState(false);
  const argv = splitArgs(custom);
  const ok = useCustom ? argv.length > 0 : !!profile;
  return (
    <Modal title="New session" onClose={onClose}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (!ok) return;
          onClose();
          void app.createSession({
            profile_id: useCustom ? null : profile,
            command: useCustom ? argv : null,
            name: name.trim() || null,
            cwd: cwd.trim() || null,
            environment: env,
            record,
          });
        }}
      >
        <div className="tq-segment mb-3" role="radiogroup" aria-label="Shell">
          <button type="button" role="radio" aria-checked={!useCustom} className={!useCustom ? "on" : ""} onClick={() => setUseCustom(false)}>
            Shell profile
          </button>
          <button type="button" role="radio" aria-checked={useCustom} className={useCustom ? "on" : ""} onClick={() => setUseCustom(true)}>
            Custom command
          </button>
        </div>
        {useCustom ? (
          <Field label="Program and arguments" hint="Started directly, without a shell. Quotes group words.">
            <input className="tq-input font-mono" autoFocus value={custom} onChange={(e) => setCustom(e.target.value)} placeholder="pwsh -NoLogo" />
          </Field>
        ) : (
          <Field label="Profile">
            <select className="tq-input" value={profile} onChange={(e) => setProfile(e.target.value)} autoFocus>
              {app.profiles.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </Field>
        )}
        <Field label="Name (optional)">
          <input className="tq-input" value={name} maxLength={80} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Working directory (optional)">
          <input className="tq-input font-mono" value={cwd} onChange={(e) => setCwd(e.target.value)} />
        </Field>
        <Field label="Environment class" hint="Agent commands checked from this session use this class.">
          <EnvSelect value={env} onChange={setEnv} />
        </Field>
        <label className="tq-check">
          <input type="checkbox" checked={record} onChange={(e) => setRecord(e.target.checked)} />
          Record output for replay (secrets are redacted on a best-effort basis)
        </label>
        <div className="tq-actions">
          <button type="button" className="tq-btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="tq-btn tq-btn-primary" disabled={!ok}>
            Start session
          </button>
        </div>
      </form>
    </Modal>
  );
}

function AddHost({ onClose }: { onClose: () => void }) {
  const app = useApp();
  const [h, setH] = useState<HostProfile>({
    name: "",
    hostname: "",
    port: 22,
    user: "",
    auth: { method: "agent" },
    environment: "development",
    group: null,
    tags: [],
    favorite: false,
    description: null,
  });
  const [keyPath, setKeyPath] = useState("");
  const [step, setStep] = useState<"form" | "key" | "done">("form");
  const [key, setKey] = useState<HostKeyInfo | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const set = (p: Partial<HostProfile>) => setH((x) => ({ ...x, ...p }));
  const valid = /^[A-Za-z0-9._-]{1,64}$/.test(h.name) && h.hostname.trim() && h.user.trim() && h.port > 0 && h.port < 65536;

  const save = async () => {
    setBusy(true);
    setErr(null);
    try {
      const host: HostProfile = { ...h, auth: h.auth.method === "key" ? { method: "key", path: keyPath.trim() } : h.auth };
      await app.backend.call({ op: "add_host", host });
      const k = await app.backend.call<HostKeyInfo>({ op: "scan_host_key", name: h.name });
      setKey(k);
      setStep("key");
      await app.refresh();
    } catch (e) {
      setErr(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const trust = async () => {
    if (!key) return;
    setBusy(true);
    setErr(null);
    try {
      await app.backend.call({ op: "trust_host_key", name: h.name, fingerprint_sha256: key.fingerprint_sha256 });
      setStep("done");
    } catch (e) {
      setErr(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title="Add SSH host" onClose={onClose}>
      {step === "form" && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (valid && !busy) void save();
          }}
        >
          <Field label="Name" hint="Letters, digits, dot, dash and underscore.">
            <input className="tq-input" autoFocus value={h.name} onChange={(e) => set({ name: e.target.value })} />
          </Field>
          <div className="grid grid-cols-[1fr_6rem] gap-2">
            <Field label="Host name or address">
              <input className="tq-input" value={h.hostname} onChange={(e) => set({ hostname: e.target.value })} />
            </Field>
            <Field label="Port">
              <input className="tq-input" type="number" min={1} max={65535} value={h.port} onChange={(e) => set({ port: Number(e.target.value) })} />
            </Field>
          </div>
          <Field label="User">
            <input className="tq-input" value={h.user} onChange={(e) => set({ user: e.target.value })} />
          </Field>
          <Field label="Authentication">
            <select
              className="tq-input"
              value={h.auth.method}
              onChange={(e) => set({ auth: e.target.value === "key" ? { method: "key", path: keyPath } : { method: e.target.value as "agent" | "password" } })}
            >
              <option value="agent">SSH agent</option>
              <option value="key">Private key file</option>
              <option value="password">Password from the credential store</option>
            </select>
          </Field>
          {h.auth.method === "key" && (
            <Field label="Private key path" hint="A passphrase, if any, is read from the OS credential store. Set it with the CLI.">
              <input className="tq-input font-mono" value={keyPath} onChange={(e) => setKeyPath(e.target.value)} />
            </Field>
          )}
          {h.auth.method === "password" && (
            <p className="tq-help mb-2">
              Store the password with <code>termquorum host set-secret {h.name || "NAME"}</code>. The app never shows or keeps it.
            </p>
          )}
          <Field label="Environment class">
            <EnvSelect value={h.environment} onChange={(environment) => set({ environment })} />
          </Field>
          <label className="tq-check">
            <input type="checkbox" checked={h.favorite} onChange={(e) => set({ favorite: e.target.checked })} /> Favorite
          </label>
          {err && <p className="tq-error">{err}</p>}
          <div className="tq-actions">
            <button type="button" className="tq-btn" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="tq-btn tq-btn-primary" disabled={!valid || busy || (h.auth.method === "key" && !keyPath.trim())}>
              {busy ? "Checking host key..." : "Save and check host key"}
            </button>
          </div>
        </form>
      )}
      {step === "key" && key && (
        <div>
          <p className="mb-2">
            The server at <strong>{key.host}</strong> presented this {key.algorithm} key:
          </p>
          <pre className="tq-command select-all" data-testid="host-fingerprint">
            {key.fingerprint_sha256}
          </pre>
          <p className="tq-help my-3">
            Compare it with the fingerprint from the server's administrator or console (for example <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code> on the server).
            Trust it only if it matches. TermQuorum refuses to connect while the key is unknown or different.
          </p>
          {err && <p className="tq-error">{err}</p>}
          <div className="tq-actions">
            <button className="tq-btn" onClick={onClose}>
              Not now
            </button>
            <button className="tq-btn tq-btn-primary" disabled={busy} onClick={trust}>
              The fingerprint matches, trust it
            </button>
          </div>
        </div>
      )}
      {step === "done" && (
        <div>
          <p className="mb-4">
            Host <strong>{h.name}</strong> is saved and its key is trusted.
          </p>
          <div className="tq-actions">
            <button className="tq-btn" onClick={onClose}>
              Close
            </button>
            <button
              className="tq-btn tq-btn-primary"
              onClick={() => {
                onClose();
                void app.connectHost(h.name);
              }}
            >
              Connect now
            </button>
          </div>
        </div>
      )}
    </Modal>
  );
}

function Vote({ onClose }: { onClose: () => void }) {
  const app = useApp();
  const d = app.dialog;
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  if (d.kind !== "vote") return null;
  const a = d.approval;
  const submit = async () => {
    setBusy(true);
    setErr(null);
    try {
      const r = await app.backend.vote(a.id, a.request_digest, d.approve);
      app.toast("ok", d.approve ? `Approved. Status: ${r.status}.` : "Rejected. The command will not run.");
      onClose();
    } catch (e) {
      setErr(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal title={d.approve ? "Approve this command?" : "Reject this command?"} onClose={onClose}>
      <pre className="tq-command">{a.command_display}</pre>
      <dl className="tq-dl my-3">
        <dt>Agent</dt>
        <dd>{a.agent_id}</dd>
        <dt>Risk</dt>
        <dd>
          <span className={`tq-risk tq-risk-${RISK_TONE[a.risk]}`}>{a.risk}</span> {DECISION_LABEL[a.decision]}
        </dd>
        <dt>Where</dt>
        <dd>
          {a.target}, {ENV_LABEL[a.environment]}, {a.cwd}
        </dd>
        <dt>Policy</dt>
        <dd>{a.policy_version}</dd>
      </dl>
      <p className="tq-help mb-3">
        {d.approve
          ? "Your signed vote covers this exact command, directory, agent and policy version. Another agent agreeing is not a substitute for your review."
          : "The agent is told the command was rejected. Nothing runs."}
      </p>
      {err && <p className="tq-error">{err}</p>}
      <div className="tq-actions">
        <button className="tq-btn" onClick={onClose}>
          Cancel
        </button>
        <button className={`tq-btn ${d.approve ? "tq-btn-primary" : "tq-btn-danger"}`} disabled={busy} onClick={submit} data-testid="confirm-vote">
          {d.approve ? "Approve and sign" : "Reject and sign"}
        </button>
      </div>
    </Modal>
  );
}

function Audit({ onClose }: { onClose: () => void }) {
  const app = useApp();
  const [events, setEvents] = useState<AuditEvent[] | null>(null);
  const [report, setReport] = useState<VerifyReport | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [open, setOpen] = useState<number | null>(null);
  const load = () =>
    app.backend
      .call<AuditEvent[]>({ op: "audit_tail", limit: 300 })
      .then((e) => setEvents(e.reverse()))
      .catch((e) => setErr(errorMessage(e)));
  useEffect(() => {
    void load();
    // Load once when the dialog opens; Refresh reloads.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const verify = () =>
    app.backend
      .call<VerifyReport>({ op: "audit_verify" })
      .then(setReport)
      .catch((e) => setErr(errorMessage(e)));
  const exportBundle = async () => {
    try {
      const stamp = new Date().toISOString().replace(/[:.]/g, "").slice(0, 15);
      const path = await app.backend.chooseSavePath(`termquorum-audit-${stamp}.json`);
      if (!path) return;
      const b = await app.backend.call<AuditBundle>({ op: "audit_export", path });
      app.toast("ok", `Exported ${b.event_count} records. Check it with: termquorum audit verify "${path}"`);
    } catch (e) {
      setErr(errorMessage(e));
    }
  };
  const f = filter.trim().toLowerCase();
  const shown = (events ?? []).filter((e) => !f || `${e.kind} ${e.command ?? ""} ${e.agent_id ?? ""} ${e.session_id ?? ""} ${e.decision ?? ""}`.toLowerCase().includes(f));
  return (
    <Modal title="Audit log" onClose={onClose} wide>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <input className="tq-input flex-1" placeholder="Filter by kind, command, agent or decision" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Filter audit records" />
        <button className="tq-btn" onClick={() => void load()}>
          Refresh
        </button>
        <button className="tq-btn tq-btn-primary" onClick={() => void verify()} data-testid="verify-audit">
          Verify chain
        </button>
        <button className="tq-btn" onClick={() => void exportBundle()}>
          Export bundle...
        </button>
      </div>
      {report && (
        <div className={`tq-card mb-3 ${report.ok ? "tq-ok" : "tq-bad"}`} data-testid="verify-result" data-ok={report.ok}>
          <strong>{report.ok ? "Chain verified." : "Verification failed."}</strong> {report.events} records, sequence {report.first_seq ?? "none"} to {report.last_seq ?? "none"}.
          {report.head_hash && (
            <div className="tq-sub mt-1">
              Head hash <code>{report.head_hash.slice(0, 24)}</code>. Keep a copy of it elsewhere to notice records removed from the end.
            </div>
          )}
          {report.issues.map((i, k) => (
            <div key={k} className="tq-error">
              Record {i.index}
              {i.seq !== null ? ` (seq ${i.seq})` : ""}: {i.problem}
            </div>
          ))}
          {report.warnings.map((w, k) => (
            <div key={k} className="tq-sub">
              {w}
            </div>
          ))}
          <div className="tq-sub mt-1">Tamper-evident, not tamper-proof: someone with the signing key and file access could rewrite the whole log.</div>
        </div>
      )}
      {err && <p className="tq-error">{err}</p>}
      <div className="max-h-[52vh] overflow-auto">
        <table className="tq-table" data-testid="audit-table">
          <thead>
            <tr>
              <th>#</th>
              <th>Time (UTC)</th>
              <th>Event</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((e) => (
              <tr key={e.seq} onClick={() => setOpen(open === e.seq ? null : e.seq)} className="cursor-pointer">
                <td>{e.seq}</td>
                <td title={e.timestamp}>{e.timestamp.replace("T", " ").slice(0, 19)}</td>
                <td>{e.kind}</td>
                <td className="break-all">
                  {[
                    e.decision,
                    e.risk,
                    e.agent_id && `agent ${e.agent_id}`,
                    e.session_id && `session ${e.session_id.slice(0, 8)}`,
                    e.command,
                    e.exit_status != null && `exit ${e.exit_status}`,
                    voteSummary(e),
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                  {open === e.seq && <pre className="tq-output mt-1">{JSON.stringify(e, null, 2)}</pre>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {events && shown.length === 0 && <p className="tq-empty p-2">No records match.</p>}
      </div>
    </Modal>
  );
}

function PolicyCheck({ onClose }: { onClose: () => void }) {
  const app = useApp();
  const [line, setLine] = useState("");
  const [env, setEnv] = useState<EnvironmentClass>("development");
  const [cwd, setCwd] = useState("");
  const [agent, setAgent] = useState("");
  const [agents, setAgents] = useState<AgentInfo[]>([]);
  const [res, setRes] = useState<PolicyEvaluation | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    app.backend
      .call<AgentInfo[]>({ op: "list_agents" })
      .then(setAgents)
      .catch(() => setAgents([]));
  }, [app.backend]);
  const argv = splitArgs(line);
  const check = async () => {
    setErr(null);
    setRes(null);
    try {
      const r = await app.backend.call<PolicyEvaluation>({
        op: "policy_check",
        agent_id: agent || null,
        spec: { executable: argv[0], args: argv.slice(1), cwd: cwd.trim() || null, target: "local", environment: env, env: [], timeout_secs: null },
      });
      setRes(r);
    } catch (e) {
      setErr(errorMessage(e));
    }
  };
  return (
    <Modal title="Check a command against policy" onClose={onClose}>
      <p className="tq-help mb-3">This only evaluates the command with the active QuorumGuard policy. Nothing is run.</p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (argv.length) void check();
        }}
      >
        <Field label="Program and arguments" hint="Checked as a structured command, not through a shell.">
          <input className="tq-input font-mono" autoFocus value={line} onChange={(e) => setLine(e.target.value)} placeholder="git push --force origin main" />
        </Field>
        <div className="grid grid-cols-2 gap-2">
          <Field label="Environment class">
            <EnvSelect value={env} onChange={setEnv} />
          </Field>
          <Field label="Agent (optional)">
            <select className="tq-input" value={agent} onChange={(e) => setAgent(e.target.value)}>
              <option value="">No agent</option>
              {agents.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.display_name || a.id}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <Field label="Working directory (optional)">
          <input className="tq-input font-mono" value={cwd} onChange={(e) => setCwd(e.target.value)} />
        </Field>
        <div className="tq-actions">
          <button type="button" className="tq-btn" onClick={onClose}>
            Close
          </button>
          <button type="submit" className="tq-btn tq-btn-primary" disabled={!argv.length}>
            Check
          </button>
        </div>
      </form>
      {err && <p className="tq-error">{err}</p>}
      {res && (
        <div className="tq-card mt-3" data-testid="policy-result">
          <div className="mb-2 flex items-center gap-2">
            <span className={`tq-risk tq-risk-${RISK_TONE[res.risk]}`}>{res.risk}</span>
            <strong>{DECISION_LABEL[res.decision]}</strong>
            {res.ambiguous && <span className="tq-pill">ambiguous</span>}
          </div>
          <ul className="tq-reasons">
            {res.reasons.map((r, i) => (
              <li key={i}>{r}</li>
            ))}
          </ul>
          <div className="tq-sub mt-2">
            Policy {res.policy_version} · normalized <code>{res.normalized}</code>
          </div>
        </div>
      )}
    </Modal>
  );
}

function voteSummary(e: AuditEvent): string | null {
  const ev = e.evidence as Record<string, unknown> | null | undefined;
  if (!ev || typeof ev.vote !== "string") return null;
  return `${typeof ev.reviewer === "string" ? ev.reviewer : "reviewer"} voted ${ev.vote}`;
}
