// Types that mirror crates/protocol/src/types.rs. Keep them in sync.

export type EnvironmentClass = "development" | "testing" | "staging" | "production" | "restricted";
export const ENVIRONMENTS: EnvironmentClass[] = ["development", "testing", "staging", "production", "restricted"];

export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type Decision = "ALLOW" | "DENY" | "REQUIRE_APPROVAL" | "REQUIRE_INDEPENDENT_REVIEW" | "REQUIRE_SANDBOX_EXECUTION";

export type SessionState =
  | "running"
  | "idle"
  | "waiting_for_input"
  | "waiting_for_approval"
  | "completed"
  | "failed"
  | "disconnected"
  | "terminated";

export type SessionKind = { type: "local"; profile_id: string } | { type: "ssh"; host: string };

export interface ProfileInfo {
  id: string;
  name: string;
  program: string;
  args: string[];
  family: string;
}

export interface SessionInfo {
  id: string;
  name: string;
  kind: SessionKind;
  state: SessionState;
  environment: EnvironmentClass;
  owner: string;
  created_at: string;
  cols: number;
  rows: number;
  exit_code: number | null;
  attached_clients: number;
  pid: number | null;
  scrollback_bytes: number;
  recording: boolean;
  /** Saved so `session restore` can start it again after a daemon restart. */
  restorable?: boolean;
}

export interface CreateSession {
  profile_id?: string | null;
  command?: string[] | null;
  name?: string | null;
  cwd?: string | null;
  cols: number;
  rows: number;
  environment: EnvironmentClass;
  record: boolean;
  restorable?: boolean;
}

export type HostAuth = { method: "agent" } | { method: "key"; path: string } | { method: "password" };

export interface HostProfile {
  name: string;
  hostname: string;
  port: number;
  user: string;
  auth: HostAuth;
  environment: EnvironmentClass;
  group: string | null;
  tags: string[];
  favorite: boolean;
  description: string | null;
}

export interface HostKeyInfo {
  host: string;
  algorithm: string;
  fingerprint_sha256: string;
}

export interface AgentInfo {
  id: string;
  kind: string;
  display_name: string;
  environments: EnvironmentClass[];
  allowed_executables: string[];
  denied_executables: string[];
  max_runtime_secs: number;
  require_approval: boolean;
  workspace: string | null;
  enabled: boolean;
}

export interface ExecSpec {
  executable: string;
  args: string[];
  cwd: string | null;
  target: string;
  environment: EnvironmentClass;
  env: [string, string][];
  timeout_secs: number | null;
}

export interface PolicyEvaluation {
  request_id: string;
  request_digest: string;
  decision: Decision;
  risk: RiskLevel;
  reasons: string[];
  ambiguous: boolean;
  policy_version: string;
  normalized: string;
}

export type JobStatus =
  | "pending"
  | "waiting_for_approval"
  | "running"
  | "completed"
  | "failed"
  | "denied"
  | "cancelled"
  | "timed_out"
  | "expired";

export interface JobInfo {
  id: string;
  agent_id: string;
  spec: ExecSpec;
  status: JobStatus;
  evaluation: PolicyEvaluation;
  approval_id: string | null;
  created_at: string;
  finished_at: string | null;
  exit_code: number | null;
  output: string;
  output_truncated: boolean;
}

export type ApprovalStatus = "pending" | "approved" | "rejected" | "expired" | "consumed";

export interface ApprovalVote {
  reviewer: string;
  reviewer_kind: string;
  decision: "approve" | "reject";
  issued_at: string;
  counted: boolean;
}

export interface ApprovalInfo {
  id: string;
  request_id: string;
  request_digest: string;
  agent_id: string;
  target: string;
  environment: EnvironmentClass;
  executable: string;
  args: string[];
  cwd: string;
  command_display: string;
  policy_version: string;
  decision: Decision;
  risk: RiskLevel;
  reasons: string[];
  strategy: string;
  created_at: string;
  expires_at: string;
  status: ApprovalStatus;
  votes: ApprovalVote[];
  source: string;
}

export interface DaemonStatus {
  version: string;
  protocol: number;
  pid: number;
  started_at: string;
  sessions: number;
  pending_approvals: number;
  audit_events: number;
  audit_public_key: string;
  policy_version: string;
  user: string;
  platform: string;
}

export interface AttachResult {
  session: SessionInfo;
  scrollback_b64: string;
}

export interface AuditEvent {
  seq: number;
  event_id: string;
  timestamp: string;
  kind: string;
  user: string;
  session_id: string | null;
  agent_id: string | null;
  target_host: string | null;
  command: string | null;
  cwd: string | null;
  decision: string | null;
  risk: string | null;
  policy_version: string | null;
  exit_status: number | null;
  evidence: unknown;
  prev_hash: string;
  hash: string;
}

export interface VerifyReport {
  ok: boolean;
  events: number;
  first_seq: number | null;
  last_seq: number | null;
  head_hash: string | null;
  public_key: string | null;
  key_id: string | null;
  key_pinned: boolean;
  issues: { index: number; seq: number | null; problem: string }[];
  warnings: string[];
}

export interface AuditBundle {
  format: string;
  created_at: string;
  head_hash: string;
  event_count: number;
}

export type DaemonEvent =
  | { kind: "output"; session_id: string; data_b64: string }
  | { kind: "session_state"; session_id: string; state: SessionState; exit_code: number | null }
  | { kind: "sessions_changed" }
  | { kind: "detached"; session_id: string }
  | { kind: "approvals_changed" }
  | { kind: "jobs_changed" }
  | { kind: "audit_appended"; seq: number };

export type BridgeEvent =
  | { type: "daemon"; event: DaemonEvent }
  | { type: "connection"; connected: boolean; error: string | null };

/** Requests the desktop app may send. Mirrors the allow list in bridge.rs. */
export type Request =
  | { op: "status" }
  | { op: "list_profiles" }
  | { op: "list_sessions" }
  | ({ op: "create_session" } & CreateSession)
  | { op: "attach"; session_id: string }
  | { op: "detach"; session_id: string }
  | { op: "detach_all"; session_id: string }
  | { op: "resize"; session_id: string; cols: number; rows: number }
  | { op: "stop"; session_id: string }
  | { op: "rename"; session_id: string; name: string }
  | { op: "remove"; session_id: string }
  | { op: "list_hosts" }
  | { op: "add_host"; host: HostProfile }
  | { op: "remove_host"; name: string }
  | { op: "scan_host_key"; name: string }
  | { op: "trust_host_key"; name: string; fingerprint_sha256: string }
  | { op: "connect_host"; name: string; cols: number; rows: number }
  | { op: "list_agents" }
  | { op: "list_jobs" }
  | { op: "job_status"; job_id: string }
  | { op: "cancel_job"; job_id: string }
  | { op: "policy_check"; agent_id: string | null; spec: ExecSpec }
  | { op: "list_approvals" }
  | { op: "get_approval"; approval_id: string }
  | { op: "audit_tail"; limit: number }
  | { op: "audit_export"; path: string }
  | { op: "audit_verify" };

export interface BridgeError {
  code: string;
  message: string;
}

export interface DataDirs {
  config: string;
  data: string;
  audit: string;
  recordings: string;
}

export const FINISHED_SESSION: SessionState[] = ["completed", "failed", "terminated"];
export const isLive = (s: SessionState) => !FINISHED_SESSION.includes(s);
