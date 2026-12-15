//! Audit event shape.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// One audit record. Optional fields are always present (as `null`) so every
/// record has the same keys.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub event_id: String,
    /// RFC 3339 UTC timestamp with millisecond precision.
    pub timestamp: String,
    /// Dotted event type, for example `session.created` or `command.decision`.
    pub kind: String,
    /// The operating-system user the daemon runs as.
    pub user: String,
    pub session_id: Option<String>,
    pub agent_id: Option<String>,
    pub target_host: Option<String>,
    /// Command text after secret redaction.
    pub command: Option<String>,
    pub cwd: Option<String>,
    pub decision: Option<String>,
    pub risk: Option<String>,
    pub policy_version: Option<String>,
    pub exit_status: Option<i64>,
    /// Kind-specific details. Callers must redact secrets before adding them.
    pub evidence: Value,
    pub prev_hash: String,
    pub hash: String,
    pub signature: String,
}

/// The caller-supplied part of an event. Sequence, identifiers, time and the
/// chain fields are filled in by the log.
#[derive(Debug, Clone, Default)]
pub struct EventDraft {
    pub kind: String,
    pub session_id: Option<String>,
    pub agent_id: Option<String>,
    pub target_host: Option<String>,
    pub command: Option<String>,
    pub cwd: Option<String>,
    pub decision: Option<String>,
    pub risk: Option<String>,
    pub policy_version: Option<String>,
    pub exit_status: Option<i64>,
    pub evidence: Map<String, Value>,
}

impl EventDraft {
    pub fn new(kind: impl Into<String>) -> Self {
        Self { kind: kind.into(), ..Default::default() }
    }
    pub fn session(mut self, id: impl Into<String>) -> Self {
        self.session_id = Some(id.into());
        self
    }
    pub fn agent(mut self, id: impl Into<String>) -> Self {
        self.agent_id = Some(id.into());
        self
    }
    pub fn host(mut self, h: impl Into<String>) -> Self {
        self.target_host = Some(h.into());
        self
    }
    /// Sets the command after redacting secrets in it.
    pub fn command(mut self, c: &str) -> Self {
        self.command = Some(termquorum_privacy::redact(c).text);
        self
    }
    pub fn cwd(mut self, c: impl Into<String>) -> Self {
        self.cwd = Some(c.into());
        self
    }
    pub fn decision(mut self, d: impl Into<String>) -> Self {
        self.decision = Some(d.into());
        self
    }
    pub fn risk(mut self, r: impl Into<String>) -> Self {
        self.risk = Some(r.into());
        self
    }
    pub fn policy_version(mut self, v: impl Into<String>) -> Self {
        self.policy_version = Some(v.into());
        self
    }
    pub fn exit_status(mut self, code: i64) -> Self {
        self.exit_status = Some(code);
        self
    }
    pub fn evidence(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.evidence.insert(key.to_string(), value.into());
        self
    }
}
