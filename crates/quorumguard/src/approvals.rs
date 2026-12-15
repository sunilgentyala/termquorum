//! Signed quorum approvals.
//!
//! A reviewer approves or rejects by signing
//!
//! ```text
//! termquorum-approval/1|<approval id>|<request digest>|<approve or reject>|<reviewer>|<issued at>
//! ```
//!
//! with their Ed25519 key. Quorum counts distinct registered human keys.
//! Reviewers registered with kind `agent` can sign, and their votes are
//! recorded, but they never count: agreement between AI systems is not
//! independent human review. Any counted rejection rejects the request.
//!
//! An approval is bound to the request digest, which covers the request id,
//! agent, executable and arguments (or the shell string), working directory,
//! target, environment class, extra environment variables and policy version.
//! Executing consumes it, so it cannot be replayed, and execution rechecks the
//! digest, so it cannot be moved to a different command.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use termquorum_protocol::{ApprovalInfo, ApprovalStatus, ApprovalVote, SignedVote, VoteDecision};
use zeroize::Zeroizing;

use crate::engine::Evaluation;
use crate::policy::{ApprovalSettings, StrategyKind};

pub const VOTE_CONTEXT: &str = "termquorum-approval/1";

/// Allowed difference between a vote's timestamp and the daemon's clock.
const CLOCK_SKEW_SECS: i64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReviewerKind {
    Human,
    Agent,
}

impl ReviewerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ReviewerKind::Human => "human",
            ReviewerKind::Agent => "agent",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Reviewer {
    pub name: String,
    pub public_key_hex: String,
    pub key: VerifyingKey,
    pub kind: ReviewerKind,
    pub roles: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReviewers {
    #[serde(default)]
    reviewer: Vec<RawReviewer>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReviewer {
    name: String,
    public_key: String,
    kind: ReviewerKind,
    #[serde(default)]
    roles: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ReviewerRegistry {
    reviewers: Vec<Reviewer>,
}

impl ReviewerRegistry {
    pub fn parse(text: &str) -> Result<Self> {
        let raw: RawReviewers = toml::from_str(text).context("parse reviewers file")?;
        let mut reg = Self::default();
        for r in raw.reviewer {
            reg.add(&r.name, &r.public_key, r.kind, r.roles)?;
        }
        Ok(reg)
    }

    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        Self::parse(&std::fs::read_to_string(path)?).with_context(|| format!("reviewers {}", path.display()))
    }

    pub fn add(&mut self, name: &str, public_key_hex: &str, kind: ReviewerKind, roles: Vec<String>) -> Result<()> {
        if name.trim().is_empty() || name.contains('|') {
            bail!("reviewer name must be non-empty and must not contain '|'");
        }
        let key = termquorum_audit::keys::parse_public_key(public_key_hex)?;
        let hex_lower = public_key_hex.trim().to_ascii_lowercase();
        if self.reviewers.iter().any(|r| r.name == name) {
            bail!("reviewer {name:?} is registered twice");
        }
        if self.reviewers.iter().any(|r| r.public_key_hex == hex_lower) {
            bail!("reviewer key for {name:?} is already registered under another name");
        }
        self.reviewers.push(Reviewer { name: name.to_string(), public_key_hex: hex_lower, key, kind, roles });
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&Reviewer> {
        self.reviewers.iter().find(|r| r.name == name)
    }

    pub fn humans(&self) -> usize {
        self.reviewers.iter().filter(|r| r.kind == ReviewerKind::Human).count()
    }

    pub fn all(&self) -> &[Reviewer] {
        &self.reviewers
    }

    /// Serializes the registry back to TOML.
    pub fn to_toml(&self) -> String {
        let mut s = String::from("# TermQuorum reviewers. Approvals count distinct human keys.\n");
        for r in &self.reviewers {
            s.push_str("\n[[reviewer]]\n");
            s.push_str(&format!("name = {}\n", toml_string(&r.name)));
            s.push_str(&format!("public_key = \"{}\"\n", r.public_key_hex));
            s.push_str(&format!("kind = \"{}\"\n", r.kind.as_str()));
            let roles: Vec<String> = r.roles.iter().map(|x| toml_string(x)).collect();
            s.push_str(&format!("roles = [{}]\n", roles.join(", ")));
        }
        s
    }
}

fn toml_string(s: &str) -> String {
    serde_json::to_string(s).expect("string serializes")
}

/// The message a reviewer signs.
pub fn vote_message(approval_id: &str, digest: &str, decision: VoteDecision, reviewer: &str, issued_at: &str) -> String {
    format!("{VOTE_CONTEXT}|{approval_id}|{digest}|{}|{reviewer}|{issued_at}", decision.as_str())
}

/// A reviewer's private signing key.
pub struct ReviewerKey {
    key: SigningKey,
}

impl ReviewerKey {
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|e| anyhow::anyhow!("random number generator failed: {e}"))?;
        Ok(Self { key: SigningKey::from_bytes(&seed) })
    }

    /// Loads the key, creating it if absent. DPAPI-protected on Windows,
    /// mode 0600 on Unix.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if path.exists() {
            return Self::load(path);
        }
        let k = Self::generate()?;
        let seed = Zeroizing::new(k.key.to_bytes());
        termquorum_credentials::protected_file::write(path, seed.as_ref())?;
        Ok(k)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let bytes = termquorum_credentials::protected_file::read(path)?;
        if bytes.len() != 32 {
            bail!("{} does not hold a 32-byte Ed25519 seed", path.display());
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&bytes);
        Ok(Self { key: SigningKey::from_bytes(&seed) })
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.key.verifying_key().to_bytes())
    }

    pub fn sign_vote(&self, approval_id: &str, digest: &str, decision: VoteDecision, reviewer: &str, issued_at: Timestamp) -> SignedVote {
        let issued_at = ts(issued_at);
        let msg = vote_message(approval_id, digest, decision, reviewer, &issued_at);
        SignedVote {
            approval_id: approval_id.to_string(),
            request_digest: digest.to_string(),
            reviewer: reviewer.to_string(),
            decision,
            issued_at,
            signature_hex: hex::encode(self.key.sign(msg.as_bytes()).to_bytes()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalError {
    #[error("no approval with id {0}")]
    NotFound(String),
    #[error("reviewer {0} is not registered")]
    UnknownReviewer(String),
    #[error("signature does not verify for reviewer {0}")]
    BadSignature(String),
    #[error("vote is for a different request than this approval")]
    DigestMismatch,
    #[error("approval has expired")]
    Expired,
    #[error("approval is {0:?} and cannot take more votes or be used")]
    NotPending(ApprovalStatus),
    #[error("reviewer {0} has already voted")]
    DuplicateVote(String),
    #[error("vote timestamp is outside the approval's validity window")]
    StaleVote,
    #[error("approval has not been granted")]
    NotApproved,
    #[error("approval was already used")]
    AlreadyConsumed,
}

#[derive(Debug, Clone)]
struct Entry {
    info: ApprovalInfo,
    strategy: StrategyKind,
    roles: Vec<String>,
    created: Timestamp,
    expires: Timestamp,
    counted_keys: Vec<String>,
}

/// Pending and decided approvals held by the daemon.
#[derive(Debug, Default)]
pub struct ApprovalBook {
    items: HashMap<String, Entry>,
}

/// RFC 3339 in UTC with millisecond precision, for example
/// `2026-12-15T21:22:06.697Z`.
fn ts(t: Timestamp) -> String {
    format!("{t:.3}")
}

/// Details of the request shown to reviewers.
#[derive(Debug, Clone)]
pub struct RequestDetails {
    pub target: String,
    pub executable: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub source: String,
}

impl ApprovalBook {
    pub fn create(&mut self, eval: &Evaluation, details: RequestDetails, settings: &ApprovalSettings, now: Timestamp) -> ApprovalInfo {
        let strategy = eval.strategy.unwrap_or(settings.approval_strategy);
        let expires = now + SignedDuration::from_secs(settings.ttl_secs as i64);
        let info = ApprovalInfo {
            id: uuid::Uuid::new_v4().to_string(),
            request_id: eval.result.request_id.clone(),
            request_digest: eval.result.request_digest.clone(),
            agent_id: eval.agent_id.clone(),
            target: details.target,
            environment: eval.environment,
            executable: details.executable,
            args: details.args,
            cwd: details.cwd,
            command_display: eval.result.normalized.clone(),
            policy_version: eval.result.policy_version.clone(),
            decision: eval.result.decision,
            risk: eval.result.risk,
            reasons: eval.result.reasons.clone(),
            strategy: strategy.as_str().to_string(),
            created_at: ts(now),
            expires_at: ts(expires),
            status: ApprovalStatus::Pending,
            votes: Vec::new(),
            source: details.source,
        };
        self.items.insert(
            info.id.clone(),
            Entry { info: info.clone(), strategy, roles: settings.roles.clone(), created: now, expires, counted_keys: Vec::new() },
        );
        info
    }

    pub fn get(&self, id: &str) -> Option<&ApprovalInfo> {
        self.items.get(id).map(|e| &e.info)
    }

    pub fn list(&self) -> Vec<ApprovalInfo> {
        let mut v: Vec<ApprovalInfo> = self.items.values().map(|e| e.info.clone()).collect();
        v.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        v
    }

    pub fn pending_count(&self) -> usize {
        self.items.values().filter(|e| e.info.status == ApprovalStatus::Pending).count()
    }

    /// Marks overdue pending approvals expired. Returns their ids.
    pub fn expire(&mut self, now: Timestamp) -> Vec<String> {
        let mut out = Vec::new();
        for e in self.items.values_mut() {
            if matches!(e.info.status, ApprovalStatus::Pending | ApprovalStatus::Approved) && now >= e.expires {
                e.info.status = ApprovalStatus::Expired;
                out.push(e.info.id.clone());
            }
        }
        out
    }

    /// Verifies and records a vote, then re-evaluates the quorum.
    pub fn vote(&mut self, v: &SignedVote, registry: &ReviewerRegistry, now: Timestamp) -> Result<ApprovalInfo, ApprovalError> {
        let e = self.items.get_mut(&v.approval_id).ok_or_else(|| ApprovalError::NotFound(v.approval_id.clone()))?;
        if e.info.status == ApprovalStatus::Pending && now >= e.expires {
            e.info.status = ApprovalStatus::Expired;
        }
        match e.info.status {
            ApprovalStatus::Pending => {}
            ApprovalStatus::Expired => return Err(ApprovalError::Expired),
            s => return Err(ApprovalError::NotPending(s)),
        }
        if v.request_digest != e.info.request_digest {
            return Err(ApprovalError::DigestMismatch);
        }
        let reviewer = registry.get(&v.reviewer).ok_or_else(|| ApprovalError::UnknownReviewer(v.reviewer.clone()))?;
        let issued: Timestamp = v.issued_at.parse().map_err(|_| ApprovalError::StaleVote)?;
        if issued < e.created - SignedDuration::from_secs(CLOCK_SKEW_SECS)
            || issued > e.expires
            || issued > now + SignedDuration::from_secs(CLOCK_SKEW_SECS)
        {
            return Err(ApprovalError::StaleVote);
        }
        let msg = vote_message(&v.approval_id, &v.request_digest, v.decision, &v.reviewer, &v.issued_at);
        let sig = hex::decode(&v.signature_hex)
            .ok()
            .and_then(|b| Signature::from_slice(&b).ok())
            .ok_or_else(|| ApprovalError::BadSignature(v.reviewer.clone()))?;
        reviewer.key.verify_strict(msg.as_bytes(), &sig).map_err(|_| ApprovalError::BadSignature(v.reviewer.clone()))?;
        if e.info.votes.iter().any(|x| x.reviewer == v.reviewer) || e.counted_keys.contains(&reviewer.public_key_hex) {
            return Err(ApprovalError::DuplicateVote(v.reviewer.clone()));
        }
        let counted = reviewer.kind == ReviewerKind::Human;
        if counted {
            e.counted_keys.push(reviewer.public_key_hex.clone());
        }
        e.info.votes.push(ApprovalVote {
            reviewer: v.reviewer.clone(),
            reviewer_kind: reviewer.kind.as_str().to_string(),
            decision: v.decision,
            issued_at: v.issued_at.clone(),
            counted,
        });
        e.info.status = quorum_status(e, registry);
        Ok(e.info.clone())
    }

    /// Uses an approval for execution. Succeeds once, only when granted, not
    /// expired, and `digest` equals the approved request's digest.
    pub fn consume(&mut self, id: &str, digest: &str, now: Timestamp) -> Result<ApprovalInfo, ApprovalError> {
        let e = self.items.get_mut(id).ok_or_else(|| ApprovalError::NotFound(id.to_string()))?;
        if e.info.status == ApprovalStatus::Consumed {
            return Err(ApprovalError::AlreadyConsumed);
        }
        if now >= e.expires {
            e.info.status = ApprovalStatus::Expired;
            return Err(ApprovalError::Expired);
        }
        if e.info.status != ApprovalStatus::Approved {
            return Err(ApprovalError::NotApproved);
        }
        if e.info.request_digest != digest {
            return Err(ApprovalError::DigestMismatch);
        }
        e.info.status = ApprovalStatus::Consumed;
        Ok(e.info.clone())
    }

    /// Drops decided approvals older than `keep`, to bound memory.
    pub fn prune(&mut self, now: Timestamp, keep: SignedDuration) {
        self.items.retain(|_, e| e.info.status == ApprovalStatus::Pending || now.duration_since(e.expires) < keep);
    }
}

fn quorum_status(e: &Entry, registry: &ReviewerRegistry) -> ApprovalStatus {
    let counted: Vec<&ApprovalVote> = e.info.votes.iter().filter(|v| v.counted).collect();
    if counted.iter().any(|v| v.decision == VoteDecision::Reject) {
        return ApprovalStatus::Rejected;
    }
    let approvals: Vec<&&ApprovalVote> = counted.iter().filter(|v| v.decision == VoteDecision::Approve).collect();
    let n = approvals.len();
    let granted = match e.strategy {
        StrategyKind::Single => n >= 1,
        StrategyKind::TwoIndependent => n >= 2,
        StrategyKind::Majority => {
            let humans = registry.humans().max(1);
            n * 2 > humans && n >= 1
        }
        StrategyKind::Role => {
            approvals.iter().any(|v| registry.get(&v.reviewer).is_some_and(|r| r.roles.iter().any(|role| e.roles.contains(role))))
        }
    };
    if granted { ApprovalStatus::Approved } else { ApprovalStatus::Pending }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_utc_with_milliseconds() {
        let t: Timestamp = "2026-12-15T21:22:06.697123Z".parse().unwrap();
        assert_eq!(ts(t), "2026-12-15T21:22:06.697Z");
        let whole: Timestamp = "2026-12-15T21:22:06Z".parse().unwrap();
        assert_eq!(ts(whole), "2026-12-15T21:22:06.000Z");
        assert_eq!(ts(whole).parse::<Timestamp>().unwrap(), whole);
    }
}
