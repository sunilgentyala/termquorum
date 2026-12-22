//! Message and data types exchanged over IPC.

use serde::{Deserialize, Serialize};

/// Environment classification of a target. Stricter classes get stricter
/// QuorumGuard defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum EnvironmentClass {
    #[default]
    Development,
    Testing,
    Staging,
    Production,
    Restricted,
}

impl EnvironmentClass {
    pub const ALL: [EnvironmentClass; 5] = [
        EnvironmentClass::Development,
        EnvironmentClass::Testing,
        EnvironmentClass::Staging,
        EnvironmentClass::Production,
        EnvironmentClass::Restricted,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            EnvironmentClass::Development => "development",
            EnvironmentClass::Testing => "testing",
            EnvironmentClass::Staging => "staging",
            EnvironmentClass::Production => "production",
            EnvironmentClass::Restricted => "restricted",
        }
    }
    /// Production and restricted targets fail closed on ambiguity.
    pub fn is_strict(self) -> bool {
        matches!(self, EnvironmentClass::Production | EnvironmentClass::Restricted)
    }
}

impl std::str::FromStr for EnvironmentClass {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "development" | "dev" => Ok(Self::Development),
            "testing" | "test" => Ok(Self::Testing),
            "staging" | "stage" => Ok(Self::Staging),
            "production" | "prod" => Ok(Self::Production),
            "restricted" => Ok(Self::Restricted),
            other => Err(format!("unknown environment class '{other}'")),
        }
    }
}

/// Risk level assigned by QuorumGuard's deterministic rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            RiskLevel::Low => "LOW",
            RiskLevel::Medium => "MEDIUM",
            RiskLevel::High => "HIGH",
            RiskLevel::Critical => "CRITICAL",
        }
    }
}

/// QuorumGuard policy decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Decision {
    Allow,
    Deny,
    RequireApproval,
    RequireIndependentReview,
    RequireSandboxExecution,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "ALLOW",
            Decision::Deny => "DENY",
            Decision::RequireApproval => "REQUIRE_APPROVAL",
            Decision::RequireIndependentReview => "REQUIRE_INDEPENDENT_REVIEW",
            Decision::RequireSandboxExecution => "REQUIRE_SANDBOX_EXECUTION",
        }
    }
    pub fn needs_approval(self) -> bool {
        matches!(self, Decision::RequireApproval | Decision::RequireIndependentReview)
    }
}

/// Lifecycle state of a terminal session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Running,
    Idle,
    WaitingForInput,
    WaitingForApproval,
    Completed,
    Failed,
    Disconnected,
    Terminated,
}

impl SessionState {
    pub fn is_finished(self) -> bool {
        matches!(self, SessionState::Completed | SessionState::Failed | SessionState::Terminated)
    }
}

/// What a session is connected to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionKind {
    Local { profile_id: String },
    Ssh { host: String },
}

/// A launchable shell profile discovered on this machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileInfo {
    pub id: String,
    pub name: String,
    pub program: String,
    pub args: Vec<String>,
    /// "powershell", "cmd", "wsl", "bash", "zsh", "fish", "git-bash", "custom"
    pub family: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: String,
    pub name: String,
    pub kind: SessionKind,
    pub state: SessionState,
    pub environment: EnvironmentClass,
    pub owner: String,
    pub created_at: String,
    pub cols: u16,
    pub rows: u16,
    pub exit_code: Option<i32>,
    pub attached_clients: usize,
    pub pid: Option<u32>,
    pub scrollback_bytes: usize,
    pub recording: bool,
    /// Started with `restorable`, so it can be started again after a daemon restart.
    #[serde(default)]
    pub restorable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CreateSession {
    /// Profile id from `ListProfiles`. Ignored when `command` is set.
    pub profile_id: Option<String>,
    /// Explicit program and arguments, used for custom profiles.
    pub command: Option<Vec<String>>,
    pub name: Option<String>,
    pub cwd: Option<String>,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
    #[serde(default)]
    pub environment: EnvironmentClass,
    /// Record output to an asciicast file (redacted) for later replay.
    #[serde(default)]
    pub record: bool,
    /// Save how this session was started, so `session restore` can start it
    /// again after the daemon restarts. A restore starts a new process.
    #[serde(default)]
    pub restorable: bool,
}

/// How a restorable session was started, kept in `restorable-sessions.json`.
/// Restoring starts a new process from this; the old process is gone.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestorableSession {
    pub name: String,
    /// Shell profile id, or `None` with `command` set.
    #[serde(default)]
    pub profile_id: Option<String>,
    #[serde(default)]
    pub command: Option<Vec<String>>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub environment: EnvironmentClass,
    #[serde(default)]
    pub record: bool,
    /// SSH host profile name, for SSH sessions.
    #[serde(default)]
    pub host: Option<String>,
    pub saved_at: String,
}

/// Result of `Restore`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RestoreResult {
    pub restored: Vec<SessionInfo>,
    /// Names already running under the same name, so not started again.
    pub skipped: Vec<String>,
    /// Name and reason for each session that could not be started.
    pub failed: Vec<(String, String)>,
}

fn default_cols() -> u16 {
    120
}
fn default_rows() -> u16 {
    32
}

/// Remote connection profile, stored in `hosts.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProfile {
    pub name: String,
    pub hostname: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub user: String,
    #[serde(default)]
    pub auth: HostAuth,
    #[serde(default)]
    pub environment: EnvironmentClass,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub description: Option<String>,
}

fn default_ssh_port() -> u16 {
    22
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum HostAuth {
    /// Use the running SSH agent (OpenSSH agent pipe on Windows, SSH_AUTH_SOCK on Unix).
    #[default]
    Agent,
    /// Private key file. A passphrase, if any, is read from the credential store.
    Key { path: String },
    /// Password read from the credential store under this host's name.
    Password,
}

/// Result of an SSH host key check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostKeyInfo {
    pub host: String,
    pub algorithm: String,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentInfo {
    pub id: String,
    pub kind: String,
    pub display_name: String,
    pub environments: Vec<EnvironmentClass>,
    pub allowed_executables: Vec<String>,
    pub denied_executables: Vec<String>,
    pub max_runtime_secs: u64,
    pub require_approval: bool,
    pub workspace: Option<String>,
    pub max_tokens: Option<u64>,
    pub max_cost_usd: Option<f64>,
    pub enabled: bool,
}

/// A structured execution request: one executable plus arguments, no shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecSpec {
    pub executable: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub cwd: Option<String>,
    /// "local" or a host profile name. 0.1.1 executes local targets only.
    #[serde(default = "default_target")]
    pub target: String,
    #[serde(default)]
    pub environment: EnvironmentClass,
    /// Extra environment variables. Names are recorded; values are redacted in audit.
    #[serde(default)]
    pub env: Vec<(String, String)>,
    pub timeout_secs: Option<u64>,
}

fn default_target() -> String {
    "local".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyEvaluation {
    pub request_id: String,
    pub request_digest: String,
    pub decision: Decision,
    pub risk: RiskLevel,
    pub reasons: Vec<String>,
    pub ambiguous: bool,
    pub policy_version: String,
    pub normalized: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Pending,
    WaitingForApproval,
    Running,
    Completed,
    Failed,
    Denied,
    Cancelled,
    TimedOut,
    Expired,
}

impl JobStatus {
    pub fn is_finished(self) -> bool {
        !matches!(self, JobStatus::Pending | JobStatus::WaitingForApproval | JobStatus::Running)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobInfo {
    pub id: String,
    pub agent_id: String,
    pub spec: ExecSpec,
    pub status: JobStatus,
    pub evaluation: PolicyEvaluation,
    pub approval_id: Option<String>,
    pub created_at: String,
    pub finished_at: Option<String>,
    pub exit_code: Option<i32>,
    /// Redacted, truncated output.
    pub output: String,
    pub output_truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Rejected,
    Expired,
    Consumed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalVote {
    pub reviewer: String,
    pub reviewer_kind: String,
    pub decision: VoteDecision,
    pub issued_at: String,
    pub counted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoteDecision {
    Approve,
    Reject,
}

impl VoteDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            VoteDecision::Approve => "approve",
            VoteDecision::Reject => "reject",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalInfo {
    pub id: String,
    pub request_id: String,
    pub request_digest: String,
    pub agent_id: String,
    pub target: String,
    pub environment: EnvironmentClass,
    pub executable: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub command_display: String,
    pub policy_version: String,
    pub decision: Decision,
    pub risk: RiskLevel,
    pub reasons: Vec<String>,
    pub strategy: String,
    pub created_at: String,
    pub expires_at: String,
    pub status: ApprovalStatus,
    pub votes: Vec<ApprovalVote>,
    /// "job" for structured executions, "hook" for commands checked from an agent hook.
    pub source: String,
}

/// A signed vote submitted by a reviewer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedVote {
    pub approval_id: String,
    pub request_digest: String,
    pub reviewer: String,
    pub decision: VoteDecision,
    pub issued_at: String,
    pub signature_hex: String,
}

/// Command check requested by an agent hook adapter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookCheck {
    /// "claude-code", "codex" or "gemini-cli".
    pub agent_kind: String,
    pub agent_token: Option<String>,
    pub command: String,
    pub cwd: Option<String>,
    #[serde(default)]
    pub environment: EnvironmentClass,
    /// The TermQuorum session the agent runs in, from `TERMQUORUM_SESSION_ID`.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookVerdict {
    pub evaluation: PolicyEvaluation,
    pub approval_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub version: String,
    pub protocol: u32,
    pub pid: u32,
    pub started_at: String,
    pub sessions: usize,
    pub pending_approvals: usize,
    pub audit_events: u64,
    pub audit_public_key: String,
    pub policy_version: String,
    pub user: String,
    pub platform: String,
}

/// Client to daemon request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Hello {
        token: String,
        client: String,
        protocol: u32,
    },
    Status,
    ListProfiles,
    ListSessions,
    CreateSession(CreateSession),
    Attach {
        session_id: String,
    },
    Detach {
        session_id: String,
    },
    /// Detach every client attached to the session. The session keeps running.
    DetachAll {
        session_id: String,
    },
    Input {
        session_id: String,
        data_b64: String,
    },
    Resize {
        session_id: String,
        cols: u16,
        rows: u16,
    },
    Stop {
        session_id: String,
    },
    Rename {
        session_id: String,
        name: String,
    },
    Remove {
        session_id: String,
    },
    ListHosts,
    AddHost {
        host: HostProfile,
    },
    RemoveHost {
        name: String,
    },
    /// Fetch the remote host key without authenticating, so the user can confirm it.
    ScanHostKey {
        name: String,
    },
    /// Store a host key fingerprint the user confirmed.
    TrustHostKey {
        name: String,
        fingerprint_sha256: String,
    },
    ConnectHost {
        name: String,
        cols: u16,
        rows: u16,
        /// Save the connection so `Restore` can open it again.
        #[serde(default)]
        restorable: bool,
    },
    /// Sessions saved as restorable.
    ListRestorable,
    /// Start saved sessions again as new processes. Empty `names` means all.
    Restore {
        #[serde(default)]
        names: Vec<String>,
    },
    /// Stop saving a session as restorable.
    Forget {
        name: String,
    },
    ListAgents,
    AgentRun {
        agent_id: String,
        agent_token: String,
        spec: ExecSpec,
    },
    ListJobs,
    JobStatus {
        job_id: String,
    },
    CancelJob {
        job_id: String,
    },
    PolicyCheck {
        agent_id: Option<String>,
        spec: ExecSpec,
    },
    HookCheck(HookCheck),
    ListApprovals,
    GetApproval {
        approval_id: String,
    },
    SubmitVote(SignedVote),
    AuditTail {
        limit: usize,
    },
    AuditExport {
        path: String,
    },
    AuditVerify,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientMessage {
    pub id: u64,
    pub request: Request,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Unauthorized,
    NotFound,
    InvalidRequest,
    Denied,
    Limit,
    HostKeyUnknown,
    HostKeyMismatch,
    Internal,
}

/// Daemon to client message.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    Response {
        id: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        result: Option<serde_json::Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<ErrorBody>,
    },
    Event {
        event: Event,
    },
}

/// Pushed notifications.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Event {
    Output {
        session_id: String,
        data_b64: String,
    },
    SessionState {
        session_id: String,
        state: SessionState,
        exit_code: Option<i32>,
    },
    SessionsChanged,
    /// This connection's view of the session was detached by `DetachAll`.
    Detached {
        session_id: String,
    },
    ApprovalsChanged,
    JobsChanged,
    AuditAppended {
        seq: u64,
    },
}

/// Response to `Attach`: the buffered scrollback, then live `Output` events follow.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachResult {
    pub session: SessionInfo,
    pub scrollback_b64: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_json_shape_is_stable() {
        let r = Request::Attach { session_id: "abc".into() };
        let s = serde_json::to_string(&r).unwrap();
        assert_eq!(s, r#"{"op":"attach","session_id":"abc"}"#);
        let d = Decision::RequireIndependentReview;
        assert_eq!(serde_json::to_string(&d).unwrap(), "\"REQUIRE_INDEPENDENT_REVIEW\"");
        assert_eq!(serde_json::to_string(&RiskLevel::Critical).unwrap(), "\"CRITICAL\"");
    }

    #[test]
    fn environment_parsing() {
        assert_eq!("prod".parse::<EnvironmentClass>().unwrap(), EnvironmentClass::Production);
        assert!("moon".parse::<EnvironmentClass>().is_err());
        assert!(EnvironmentClass::Restricted.is_strict());
        assert!(!EnvironmentClass::Testing.is_strict());
    }
}
