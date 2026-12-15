//! Agent runtime for TermQuorum.
//!
//! * [`registry`]: the agent registry (`agents.toml`). Each agent has an
//!   identity, a hashed access token, the environments it may act in,
//!   executable allow and deny lists, a workspace and a runtime limit. Agents
//!   never share tokens and never inherit another agent's permissions.
//! * [`executor`]: runs one structured command (an executable plus argument
//!   list) without a shell, with a scrubbed environment, a timeout, an output
//!   cap and a process group (Unix) or Job Object (Windows) so the whole
//!   process tree can be stopped.
//! * [`hooks`]: adapters for the pre-execution hooks of Claude Code, Codex
//!   and Gemini CLI. They turn a hook's JSON input into a command check and a
//!   TermQuorum decision back into the hook's expected output. When the
//!   daemon cannot be reached the adapters fail closed.

pub mod executor;
pub mod hooks;
pub mod registry;

pub use executor::{ExecLimits, ExecOutcome, resolve_executable, run};
pub use hooks::{HookInput, HookKind, HookOutput};
pub use registry::{AgentRecord, AgentRegistry, RegistryError};
