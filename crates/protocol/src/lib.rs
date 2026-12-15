//! Wire protocol shared by the TermQuorum daemon (`termquorumd`), the CLI and
//! the desktop application.
//!
//! Frames are a 4-byte big-endian length followed by a UTF-8 JSON document.
//! The first frame a client sends must be [`Request::Hello`] carrying the
//! per-user IPC token. See `docs/ARCHITECTURE.md` section 6.

pub mod client;
pub mod endpoint;
pub mod frame;
pub mod paths;
pub mod types;

pub use client::Client;
pub use frame::{FrameError, MAX_FRAME_BYTES, read_frame, write_frame};
pub use paths::Paths;
pub use types::*;

/// Protocol version. Bumped on any incompatible change to the message types.
pub const PROTOCOL_VERSION: u32 = 1;
