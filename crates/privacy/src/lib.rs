//! Secret redaction and prompt-injection heuristics.
//!
//! Both are pattern based. They reduce the chance that a secret lands in an
//! audit log, a recording or an AI provider request, and they flag text that
//! looks like an attempt to steer an agent. Neither is complete: a secret in
//! an unknown format is not recognized, and injected instructions can be
//! phrased in ways no pattern matches. The policy engine never relies on these
//! heuristics to allow anything; they only add redaction and warnings.

pub mod injection;
pub mod redact;

pub use injection::{InjectionFinding, InjectionKind, scan_for_injection};
pub use redact::{REDACTED, Redaction, redact, redact_args};
