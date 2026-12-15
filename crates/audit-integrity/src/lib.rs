//! Execution Integrity Engine: a tamper-evident audit log.
//!
//! Every event is a JSON object written as one line of a JSONL file. Each
//! event carries:
//!
//! * `prev_hash`: the `hash` of the event before it (64 zeros for the first);
//! * `hash`: SHA-256 over the canonical JSON of the event with `hash` and
//!   `signature` removed (keys sorted, no whitespace);
//! * `signature`: Ed25519 over `"termquorum-audit/1\n" + hash`.
//!
//! What this detects: any edit, insertion, deletion or reordering of events
//! inside the exported range, and any event not signed by the expected key.
//! What it does not detect by itself: removal of events from the end of the
//! log (compare the reported head hash with a copy kept elsewhere), and
//! forgery by anyone who holds the signing key, including malware running as
//! the same user. It is tamper-evident, not tamper-proof.

pub mod canonical;
pub mod event;
pub mod keys;
pub mod log;
pub mod verify;

pub use event::{AuditEvent, EventDraft};
pub use keys::AuditSigner;
pub use log::AuditLog;
pub use verify::{BUNDLE_FORMAT, Bundle, VerifyIssue, VerifyReport, verify_events, verify_path};

/// Domain separation prefix for signatures.
pub const SIGNATURE_CONTEXT: &str = "termquorum-audit/1\n";

/// `prev_hash` of the first event in a log.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
