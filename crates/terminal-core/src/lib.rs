//! Terminal process core for TermQuorum.
//!
//! * [`pty`]: spawn a real process attached to a pseudoterminal. On Windows
//!   this is ConPTY (through `portable-pty`), elsewhere a Unix PTY.
//! * [`profiles`]: discover installed shells (PowerShell 7, Windows
//!   PowerShell, Command Prompt, WSL distributions, Git Bash, Unix shells).
//! * [`scrollback`]: a bounded byte buffer used to replay output on reattach.
//! * `windows_job` (Windows only): Job Objects so a session's whole process
//!   tree ends with the session.

pub mod profiles;
pub mod pty;
pub mod scrollback;
#[cfg(windows)]
pub mod windows_job;

pub use profiles::{Profile, discover_profiles};
pub use pty::{PtyProcess, SpawnSpec};
pub use scrollback::Scrollback;
