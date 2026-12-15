import { useEffect, useState } from "react";
import { useApp, type InspectorTab } from "../state/app";
import { DECISION_LABEL, ENV_LABEL, RISK_TONE, STATE_LABEL, sessionTarget, shortId, timeAgo, timeLeft } from "../lib/format";
import type { ApprovalInfo, JobInfo } from "../lib/types";
import { errorMessage } from "../lib/backend";

export function Inspector() {
  const app = useApp();
  const pending = app.approvals.filter((a) => a.status === "pending").length;
  const runningJobs = app.jobs.filter((j) => j.status === "running" || j.status === "waiting_for_approval").length;
  const tabs: { id: InspectorTab; label: string; count?: number }[] = [
    { id: "approvals", label: "Approvals", count: pending },
    { id: "jobs", label: "Agent jobs", count: runningJobs },
    { id: "session", label: "Session" },
  ];
  return (
    <aside className="tq-inspector" aria-label="Inspector">
      <div className="tq-inspector-tabs" role="tablist">
        {tabs.map((t) => (
          <button key={t.id} role="tab" aria-selected={app.inspectorTab === t.id} className={`tq-itab ${app.inspectorTab === t.id ? "tq-itab-active" : ""}`} onClick={() => app.setInspectorTab(t.id)}>
            {t.label}
            {!!t.count && <span className="tq-badge">{t.count}</span>}
          </button>
        ))}
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto p-3">
        {app.inspectorTab === "approvals" && <Approvals />}
        {app.inspectorTab === "jobs" && <Jobs />}
        {app.inspectorTab === "session" && <SessionDetails />}
      </div>
    </aside>
  );
}

function useNow(ms: number) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(t);
  }, [ms]);
  return now;
}

function Approvals() {
  const app = useApp();
  const now = useNow(1000);
  const pending = app.approvals.filter((a) => a.status === "pending");
  const past = app.approvals.filter((a) => a.status !== "pending").slice(-10).reverse();
  return (
    <div className="space-y-3">
      <p className="tq-help">
        Agents ask here before running commands that policy holds back. Your vote is signed with your local reviewer key and is bound to the exact command shown.
      </p>
      {pending.length === 0 && <p className="tq-empty">Nothing is waiting for you.</p>}
      {pending.map((a) => (
        <ApprovalCard key={a.id} a={a} now={now} />
      ))}
      {past.length > 0 && <div className="tq-section-title mt-4">Recent</div>}
      {past.map((a) => (
        <div key={a.id} className="tq-card tq-card-muted">
          <div className="flex items-center justify-between gap-2">
            <code className="truncate">{a.command_display}</code>
            <span className={`tq-pill tq-pill-${a.status}`}>{a.status}</span>
          </div>
          <div className="tq-sub mt-1">
            {a.agent_id} · {timeAgo(a.created_at, now)}
          </div>
        </div>
      ))}
    </div>
  );
}

function ApprovalCard({ a, now }: { a: ApprovalInfo; now: number }) {
  const app = useApp();
  return (
    <div className="tq-card" data-testid="approval-card" data-approval={a.id}>
      <div className="mb-2 flex items-center gap-2">
        <span className={`tq-risk tq-risk-${RISK_TONE[a.risk]}`}>{a.risk}</span>
        <span className="tq-sub">{DECISION_LABEL[a.decision]}</span>
        <span className="flex-1" />
        <span className="tq-sub" title={a.expires_at}>
          expires {timeLeft(a.expires_at, now)}
        </span>
      </div>
      <pre className="tq-command" aria-label="Command">
        {a.command_display}
      </pre>
      <dl className="tq-dl mt-2">
        <dt>Agent</dt>
        <dd>{a.agent_id}</dd>
        <dt>Where</dt>
        <dd>
          {a.target} · {ENV_LABEL[a.environment]}
        </dd>
        <dt>Directory</dt>
        <dd className="break-all">{a.cwd}</dd>
        <dt>Needs</dt>
        <dd>{a.strategy}</dd>
        <dt>Votes</dt>
        <dd>{a.votes.length ? a.votes.map((v) => `${v.reviewer} ${v.decision}${v.counted ? "" : " (not counted)"}`).join(", ") : "none yet"}</dd>
        <dt>Digest</dt>
        <dd>
          <code title={a.request_digest}>{a.request_digest.slice(0, 16)}</code>
        </dd>
      </dl>
      {a.reasons.length > 0 && (
        <ul className="tq-reasons mt-2">
          {a.reasons.map((r, i) => (
            <li key={i}>{r}</li>
          ))}
        </ul>
      )}
      <div className="mt-3 flex gap-2">
        <button className="tq-btn tq-btn-primary" onClick={() => app.setDialog({ kind: "vote", approval: a, approve: true })}>
          Approve
        </button>
        <button className="tq-btn tq-btn-danger" onClick={() => app.setDialog({ kind: "vote", approval: a, approve: false })}>
          Reject
        </button>
      </div>
    </div>
  );
}

function Jobs() {
  const app = useApp();
  const now = useNow(5000);
  const jobs = [...app.jobs].reverse();
  const [open, setOpen] = useState<string | null>(null);
  return (
    <div className="space-y-2">
      <p className="tq-help">Structured commands that agents asked TermQuorum to run. Output is redacted and truncated.</p>
      {jobs.length === 0 && <p className="tq-empty">No agent jobs yet.</p>}
      {jobs.map((j) => (
        <JobRow key={j.id} j={j} now={now} open={open === j.id} toggle={() => setOpen(open === j.id ? null : j.id)} onCancel={() =>
          app.backend
            .call({ op: "cancel_job", job_id: j.id })
            .then(() => app.toast("ok", "Job cancelled"))
            .catch((e) => app.toast("error", errorMessage(e)))
        } />
      ))}
    </div>
  );
}

function JobRow({ j, now, open, toggle, onCancel }: { j: JobInfo; now: number; open: boolean; toggle: () => void; onCancel: () => void }) {
  const cmd = [j.spec.executable, ...j.spec.args].join(" ");
  const cancellable = j.status === "running" || j.status === "waiting_for_approval" || j.status === "pending";
  return (
    <div className="tq-card" data-testid="job-row">
      <button className="w-full text-left" onClick={toggle} aria-expanded={open}>
        <div className="flex items-center justify-between gap-2">
          <code className="truncate">{cmd}</code>
          <span className={`tq-pill tq-pill-${j.status}`}>{j.status.replace(/_/g, " ")}</span>
        </div>
        <div className="tq-sub mt-1">
          {j.agent_id} · {DECISION_LABEL[j.evaluation.decision]} · {timeAgo(j.created_at, now)}
          {j.exit_code !== null ? ` · exit ${j.exit_code}` : ""}
        </div>
      </button>
      {open && (
        <div className="mt-2">
          {j.evaluation.reasons.length > 0 && (
            <ul className="tq-reasons">
              {j.evaluation.reasons.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
          )}
          {j.output && <pre className="tq-output">{j.output}{j.output_truncated ? "\n[output truncated]" : ""}</pre>}
        </div>
      )}
      {cancellable && (
        <button className="tq-btn mt-2" onClick={onCancel}>
          Cancel job
        </button>
      )}
    </div>
  );
}

function SessionDetails() {
  const app = useApp();
  const s = app.focusedSession();
  if (!s) return <p className="tq-empty">Focus a terminal pane to see its session.</p>;
  return (
    <div className="space-y-3">
      <div className="tq-card">
        <div className="mb-2 text-[14px] font-medium">{s.name}</div>
        <dl className="tq-dl">
          <dt>State</dt>
          <dd>
            {STATE_LABEL[s.state]}
            {s.exit_code !== null ? ` (exit ${s.exit_code})` : ""}
          </dd>
          <dt>Target</dt>
          <dd>{sessionTarget(s)}</dd>
          <dt>Environment</dt>
          <dd>{ENV_LABEL[s.environment]}</dd>
          <dt>Session id</dt>
          <dd>
            <code title={s.id}>{shortId(s.id)}</code>
          </dd>
          <dt>Process id</dt>
          <dd>{s.pid ?? "none"}</dd>
          <dt>Size</dt>
          <dd>
            {s.cols} × {s.rows}
          </dd>
          <dt>Viewers</dt>
          <dd>{s.attached_clients}</dd>
          <dt>Scrollback</dt>
          <dd>{(s.scrollback_bytes / 1024).toFixed(1)} KiB kept by the daemon</dd>
          <dt>Recording</dt>
          <dd>{s.recording ? "on (redacted asciicast)" : "off"}</dd>
          <dt>Started</dt>
          <dd title={s.created_at}>{timeAgo(s.created_at)}</dd>
        </dl>
      </div>
      <p className="tq-help">
        Closing a pane or the window detaches from the session; the daemon keeps it running. Reattach from the sidebar or with <code>termquorum session attach {shortId(s.id)}</code>.
      </p>
    </div>
  );
}
