// UI test double. Compiled in only with `vite --mode mock`.
//
// It keeps an in-memory model of sessions, approvals, jobs, hosts and audit
// records so the interface can be exercised without a daemon. It never
// fabricates terminal output: terminals stay empty unless a test injects
// bytes through window.__tqMock.emitOutput, and keystrokes are only recorded.

import type { Backend } from "./backend";
import { bytesToB64 } from "./b64";
import type {
  ApprovalInfo,
  AttachResult,
  AuditEvent,
  BridgeEvent,
  CreateSession,
  DaemonStatus,
  DataDirs,
  HostProfile,
  JobInfo,
  ProfileInfo,
  Request,
  SessionInfo,
} from "./types";

interface MockControl {
  inputs: { sessionId: string; data: string }[];
  requests: Request[];
  emitOutput(sessionId: string, text: string): void;
  addApproval(command: string): string;
  disconnect(): void;
}

declare global {
  interface Window {
    __tqMock?: MockControl;
  }
}

const now = () => new Date().toISOString();
let counter = 0;
const id = () => `mock${(++counter).toString(16).padStart(6, "0")}${Math.random().toString(16).slice(2, 10)}`;

export class MockBackend implements Backend {
  readonly kind = "mock" as const;
  private handlers = new Set<(e: BridgeEvent) => void>();
  private connected = false;
  private sessions: SessionInfo[] = [];
  private hosts: HostProfile[] = [];
  private jobs: JobInfo[] = [];
  private approvals: ApprovalInfo[] = [];
  private audit: AuditEvent[] = [];
  private profiles: ProfileInfo[] = [
    { id: "mock-shell", name: "Mock shell (no process)", program: "none", args: [], family: "custom" },
    { id: "mock-second", name: "Second mock profile", program: "none", args: [], family: "custom" },
  ];
  readonly control: MockControl;

  constructor() {
    this.control = {
      inputs: [],
      requests: [],
      emitOutput: (sessionId, text) => {
        const bytes = new TextEncoder().encode(text);
        this.emit({ type: "daemon", event: { kind: "output", session_id: sessionId, data_b64: bytesToB64(bytes) } });
      },
      addApproval: (command) => this.addApproval(command),
      disconnect: () => {
        this.connected = false;
        this.emit({ type: "connection", connected: false, error: "mock disconnect" });
      },
    };
    window.__tqMock = this.control;
    this.addApproval("rm -rf ./build");
  }

  private emit(e: BridgeEvent) {
    for (const h of this.handlers) h(e);
  }

  private record(kind: string, extra: Partial<AuditEvent> = {}) {
    const prev = this.audit.length ? this.audit[this.audit.length - 1].hash : "0".repeat(64);
    const seq = this.audit.length + 1;
    this.audit.push({
      seq,
      event_id: id(),
      timestamp: now(),
      kind,
      user: "mock-user",
      session_id: null,
      agent_id: null,
      target_host: null,
      command: null,
      cwd: null,
      decision: null,
      risk: null,
      policy_version: "mock-policy",
      exit_status: null,
      evidence: {},
      prev_hash: prev,
      hash: seq.toString(16).padStart(64, "0"),
      ...extra,
    });
    this.emit({ type: "daemon", event: { kind: "audit_appended", seq } });
  }

  private addApproval(command: string): string {
    const a: ApprovalInfo = {
      id: id(),
      request_id: id(),
      request_digest: "d".repeat(64),
      agent_id: "mock-agent",
      target: "local",
      environment: "development",
      executable: command.split(" ")[0],
      args: command.split(" ").slice(1),
      cwd: "/mock/workspace",
      command_display: command,
      policy_version: "mock-policy",
      decision: "REQUIRE_APPROVAL",
      risk: "HIGH",
      reasons: ["mock reason: deletes files"],
      strategy: "single human",
      created_at: now(),
      expires_at: new Date(Date.now() + 15 * 60_000).toISOString(),
      status: "pending",
      votes: [],
      source: "job",
    };
    this.approvals.push(a);
    this.emit({ type: "daemon", event: { kind: "approvals_changed" } });
    return a.id;
  }

  private status(): DaemonStatus {
    return {
      version: "0.1.0-mock",
      protocol: 1,
      pid: 0,
      started_at: now(),
      sessions: this.sessions.length,
      pending_approvals: this.approvals.filter((a) => a.status === "pending").length,
      audit_events: this.audit.length,
      audit_public_key: "0".repeat(64),
      policy_version: "mock-policy",
      user: "mock-user",
      platform: "mock",
    };
  }

  async connect(): Promise<DaemonStatus> {
    if (!this.connected) {
      this.connected = true;
      this.emit({ type: "connection", connected: true, error: null });
    }
    return this.status();
  }

  private session(sid: string): SessionInfo {
    const s = this.sessions.find((x) => x.id === sid);
    if (!s) throw { code: "not_found", message: `no session ${sid}` };
    return s;
  }

  async call<T>(req: Request): Promise<T> {
    this.control.requests.push(req);
    if (!this.connected) throw { code: "daemon_unavailable", message: "mock daemon disconnected" };
    const r = (v: unknown) => v as T;
    switch (req.op) {
      case "status":
        return r(this.status());
      case "list_profiles":
        return r(this.profiles);
      case "list_sessions":
        return r(this.sessions);
      case "create_session": {
        const c = req as CreateSession;
        const s: SessionInfo = {
          id: id(),
          name: c.name || this.profiles.find((p) => p.id === c.profile_id)?.name || "session",
          kind: { type: "local", profile_id: c.profile_id ?? "custom" },
          state: "running",
          environment: c.environment,
          owner: "mock-user",
          created_at: now(),
          cols: c.cols,
          rows: c.rows,
          exit_code: null,
          attached_clients: 0,
          pid: null,
          scrollback_bytes: 0,
          recording: c.record,
        };
        this.sessions.push(s);
        this.record("session.created", { session_id: s.id });
        this.emit({ type: "daemon", event: { kind: "sessions_changed" } });
        return r(s);
      }
      case "attach": {
        const s = this.session(req.session_id);
        s.attached_clients += 1;
        const res: AttachResult = { session: s, scrollback_b64: "" };
        return r(res);
      }
      case "detach":
      case "detach_all": {
        const s = this.session(req.session_id);
        s.attached_clients = req.op === "detach" ? Math.max(0, s.attached_clients - 1) : 0;
        return r(null);
      }
      case "resize": {
        const s = this.session(req.session_id);
        s.cols = req.cols;
        s.rows = req.rows;
        return r(null);
      }
      case "stop": {
        const s = this.session(req.session_id);
        s.state = "terminated";
        this.emit({ type: "daemon", event: { kind: "session_state", session_id: s.id, state: "terminated", exit_code: null } });
        this.emit({ type: "daemon", event: { kind: "sessions_changed" } });
        return r(s);
      }
      case "rename": {
        const s = this.session(req.session_id);
        s.name = req.name;
        this.emit({ type: "daemon", event: { kind: "sessions_changed" } });
        return r(s);
      }
      case "remove": {
        const s = this.session(req.session_id);
        if (s.state !== "terminated" && s.state !== "completed" && s.state !== "failed")
          throw { code: "invalid_request", message: "stop the session before removing it" };
        this.sessions = this.sessions.filter((x) => x.id !== s.id);
        this.emit({ type: "daemon", event: { kind: "sessions_changed" } });
        return r(null);
      }
      case "list_hosts":
        return r(this.hosts);
      case "add_host":
        this.hosts.push(req.host);
        return r(req.host);
      case "remove_host":
        this.hosts = this.hosts.filter((h) => h.name !== req.name);
        return r(null);
      case "scan_host_key":
        return r({ host: req.name, algorithm: "ssh-ed25519", fingerprint_sha256: "SHA256:mockmockmockmockmockmockmockmockmockmockmo" });
      case "trust_host_key":
        return r(null);
      case "connect_host":
        throw { code: "invalid_request", message: "the mock backend cannot open SSH connections" };
      case "list_agents":
        return r([]);
      case "list_jobs":
        return r(this.jobs);
      case "job_status":
      case "cancel_job":
        throw { code: "not_found", message: "no such job in the mock backend" };
      case "policy_check":
        return r({
          request_id: id(),
          request_digest: "e".repeat(64),
          decision: req.spec.executable === "rm" ? "REQUIRE_APPROVAL" : "ALLOW",
          risk: req.spec.executable === "rm" ? "HIGH" : "LOW",
          reasons: ["mock evaluation, not the real policy engine"],
          ambiguous: false,
          policy_version: "mock-policy",
          normalized: [req.spec.executable, ...req.spec.args].join(" "),
        });
      case "list_approvals":
        return r(this.approvals);
      case "get_approval": {
        const a = this.approvals.find((x) => x.id === req.approval_id);
        if (!a) throw { code: "not_found", message: "no approval" };
        return r(a);
      }
      case "audit_tail":
        return r(this.audit.slice(-req.limit));
      case "audit_export":
        return r({ format: "mock", created_at: now(), head_hash: this.audit.at(-1)?.hash ?? "", event_count: this.audit.length });
      case "audit_verify":
        return r({
          ok: true,
          events: this.audit.length,
          first_seq: this.audit.length ? 1 : null,
          last_seq: this.audit.length || null,
          head_hash: this.audit.at(-1)?.hash ?? null,
          public_key: "0".repeat(64),
          key_id: "mock",
          key_pinned: true,
          issues: [],
          warnings: ["mock backend: nothing was verified"],
        });
    }
  }

  async input(sessionId: string, data: string): Promise<void> {
    this.control.inputs.push({ sessionId, data });
  }

  async vote(approvalId: string, digest: string, approve: boolean): Promise<ApprovalInfo> {
    const a = this.approvals.find((x) => x.id === approvalId);
    if (!a) throw { code: "not_found", message: "no approval" };
    if (a.request_digest !== digest) throw { code: "denied", message: "the request changed after it was shown" };
    if (a.status !== "pending") throw { code: "denied", message: "no longer pending" };
    a.status = approve ? "approved" : "rejected";
    a.votes.push({ reviewer: "local-user", reviewer_kind: "human", decision: approve ? "approve" : "reject", issued_at: now(), counted: true });
    this.record(approve ? "approval.vote" : "approval.vote", { decision: approve ? "approve" : "reject" });
    this.emit({ type: "daemon", event: { kind: "approvals_changed" } });
    return a;
  }

  async onEvent(handler: (e: BridgeEvent) => void): Promise<() => void> {
    this.handlers.add(handler);
    return () => this.handlers.delete(handler);
  }

  async dataDirs(): Promise<DataDirs> {
    return { config: "/mock/config", data: "/mock/data", audit: "/mock/data/audit", recordings: "/mock/data/recordings" };
  }

  async chooseSavePath(defaultName: string): Promise<string | null> {
    return `/mock/exports/${defaultName}`;
  }
}
