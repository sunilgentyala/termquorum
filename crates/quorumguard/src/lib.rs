//! QuorumGuard: deterministic policy enforcement for agent execution.
//!
//! * [`policy`]: the TOML policy (environment decisions, risk lists, rules).
//! * [`shell`]: analysis of argument vectors and shell strings.
//! * [`paths`]: path normalization and patterns.
//! * [`engine`]: the evaluation pipeline that yields a decision, a risk
//!   level, reasons and the request digest approvals bind to.
//! * [`managed`]: the administrator's machine-wide policy, which can only
//!   make decisions stricter.
//! * [`approvals`]: reviewer keys, signed votes, quorum strategies, expiry and
//!   single use.
//!
//! No AI model takes part in a decision. The same policy and request always
//! produce the same decision.

pub mod approvals;
pub mod engine;
pub mod managed;
pub mod paths;
pub mod policy;
pub mod shell;

pub use approvals::{ApprovalBook, ApprovalError, RequestDetails, Reviewer, ReviewerKey, ReviewerKind, ReviewerRegistry};
pub use engine::{Evaluation, Subject, evaluate, exec_digest, stricter};
pub use managed::{ManagedPolicy, ManagedState};
pub use policy::{DEFAULT_POLICY, Policy, StrategyKind};
