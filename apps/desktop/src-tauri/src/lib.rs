//! TermQuorum desktop application.
//!
//! The window is a client of the per-user daemon (`termquorumd`), which owns
//! every terminal session. Closing the window does not stop sessions; they
//! keep running and can be reattached from the app or the CLI.

pub mod bridge;

use std::sync::Arc;

use bridge::{Bridge, BridgeError, BridgeEvent};
use serde::Serialize;
use tauri::{Emitter, Manager, State};
use termquorum_protocol::{ApprovalInfo, DaemonStatus, Paths, Request, VoteDecision};

/// Event name the UI listens on.
pub const EVENT: &str = "tq-event";

type Shared = Arc<Bridge>;

#[tauri::command]
async fn connect(bridge: State<'_, Shared>) -> Result<DaemonStatus, BridgeError> {
    bridge.connect().await
}

#[tauri::command]
async fn connection_state(bridge: State<'_, Shared>) -> Result<bool, BridgeError> {
    Ok(bridge.is_connected().await)
}

#[tauri::command]
async fn call(bridge: State<'_, Shared>, request: Request) -> Result<serde_json::Value, BridgeError> {
    bridge.call(request).await
}

#[tauri::command]
async fn input(bridge: State<'_, Shared>, session_id: String, data: String) -> Result<(), BridgeError> {
    bridge.input(session_id, data).await
}

#[tauri::command]
async fn vote(bridge: State<'_, Shared>, approval_id: String, digest: String, approve: bool) -> Result<ApprovalInfo, BridgeError> {
    let decision = if approve { VoteDecision::Approve } else { VoteDecision::Reject };
    bridge.vote(approval_id, digest, decision).await
}

#[derive(Serialize)]
struct DataDirs {
    config: String,
    data: String,
    audit: String,
    recordings: String,
}

#[tauri::command]
fn data_dirs(bridge: State<'_, Shared>) -> DataDirs {
    let p = bridge.paths();
    DataDirs {
        config: p.config_dir.display().to_string(),
        data: p.data_dir.display().to_string(),
        audit: p.audit_dir().display().to_string(),
        recordings: p.recordings_dir().display().to_string(),
    }
}

pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_env("TERMQUORUM_LOG"))
        .with_writer(std::io::stderr)
        .init();

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let paths = Paths::resolve().map_err(|e| format!("cannot resolve TermQuorum directories: {e}"))?;
            let handle = app.handle().clone();
            let emit: bridge::Emit = Arc::new(move |ev: BridgeEvent| {
                if let Err(e) = handle.emit(EVENT, &ev) {
                    tracing::warn!("emit failed: {e}");
                }
            });
            let autostart = std::env::var_os("TERMQUORUM_NO_AUTOSTART").is_none();
            app.manage::<Shared>(Arc::new(Bridge::new(paths, autostart, emit)));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![connect, connection_state, call, input, vote, data_dirs])
        .run(tauri::generate_context!())
        .expect("error while running the TermQuorum desktop app");
}
