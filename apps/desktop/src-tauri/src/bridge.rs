//! Connection between the desktop UI and the per-user daemon.
//!
//! This module has no Tauri types so it can be tested against a real
//! in-process daemon. The Tauri commands in `lib.rs` are thin wrappers.
//!
//! The UI may only send the requests in [`allowed`]. Agent execution, hook
//! checks, raw vote submission and daemon shutdown are not reachable from the
//! webview. Votes go through [`Bridge::vote`], which signs with the local
//! reviewer key only after checking that the approval still has the digest
//! the user was shown.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use serde::Serialize;
use termquorum_protocol::client::ClientError;
use termquorum_protocol::{ApprovalInfo, ApprovalStatus, Client, DaemonStatus, Event, Paths, Request, VoteDecision};
use termquorum_quorumguard::ReviewerKey;
use tokio::sync::Mutex;

/// Reviewer name the daemon registers for the local user's key.
pub const LOCAL_REVIEWER: &str = "local-user";

/// Something the UI should hear about.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BridgeEvent {
    Daemon { event: Event },
    Connection { connected: bool, error: Option<String> },
}

/// Error shape returned to the UI.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BridgeError {
    pub code: String,
    pub message: String,
}

impl BridgeError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self { code: code.to_string(), message: message.into() }
    }
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl From<ClientError> for BridgeError {
    fn from(e: ClientError) -> Self {
        let code = match &e {
            ClientError::Remote(b) => serde_json::to_value(b.code).ok().and_then(|v| v.as_str().map(str::to_string)),
            ClientError::Connect(_) | ClientError::Token(_) | ClientError::Closed => Some("daemon_unavailable".to_string()),
            _ => None,
        };
        let message = match &e {
            ClientError::Remote(b) => b.message.clone(),
            other => other.to_string(),
        };
        BridgeError { code: code.unwrap_or_else(|| "internal".to_string()), message }
    }
}

pub type Emit = Arc<dyn Fn(BridgeEvent) + Send + Sync>;

pub struct Bridge {
    paths: Paths,
    autostart: bool,
    client: Arc<Mutex<Option<(u64, Client)>>>,
    generation: std::sync::atomic::AtomicU64,
    emit: Emit,
}

/// Requests the webview may send through [`Bridge::call`].
pub fn allowed(req: &Request) -> bool {
    use Request::*;
    match req {
        Status
        | ListProfiles
        | ListSessions
        | CreateSession(_)
        | Attach { .. }
        | Detach { .. }
        | DetachAll { .. }
        | Input { .. }
        | Resize { .. }
        | Stop { .. }
        | Rename { .. }
        | Remove { .. }
        | ListHosts
        | AddHost { .. }
        | RemoveHost { .. }
        | ScanHostKey { .. }
        | TrustHostKey { .. }
        | ConnectHost { .. }
        | ListRestorable
        | Restore { .. }
        | Forget { .. }
        | ListAgents
        | ListJobs
        | JobStatus { .. }
        | CancelJob { .. }
        | PolicyCheck { .. }
        | ListApprovals
        | GetApproval { .. }
        | AuditTail { .. }
        | AuditExport { .. }
        | AuditVerify => true,
        Hello { .. } | AgentRun { .. } | HookCheck(_) | SubmitVote(_) | Shutdown => false,
    }
}

impl Bridge {
    pub fn new(paths: Paths, autostart: bool, emit: Emit) -> Self {
        Self { paths, autostart, client: Arc::new(Mutex::new(None)), generation: Default::default(), emit }
    }

    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    /// Connect if needed, starting the daemon when allowed. Returns its status.
    pub async fn connect(&self) -> Result<DaemonStatus, BridgeError> {
        let client = self.ensure().await?;
        Ok(client.call(Request::Status).await?)
    }

    pub async fn is_connected(&self) -> bool {
        self.client.lock().await.is_some()
    }

    async fn ensure(&self) -> Result<Client, BridgeError> {
        let mut slot = self.client.lock().await;
        if let Some((_, c)) = slot.as_ref() {
            return Ok(c.clone());
        }
        let (client, mut events) = match Client::connect(&self.paths, "desktop").await {
            Ok(v) => v,
            Err(ClientError::Connect(_)) | Err(ClientError::Token(_)) if self.autostart => {
                start_daemon(&self.paths).map_err(|e| BridgeError::new("daemon_unavailable", e))?;
                let mut last = None;
                let mut connected = None;
                for _ in 0..50 {
                    match Client::connect(&self.paths, "desktop").await {
                        Ok(v) => {
                            connected = Some(v);
                            break;
                        }
                        Err(e) => last = Some(e),
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                match connected {
                    Some(v) => v,
                    None => {
                        let why = last.map(|e| e.to_string()).unwrap_or_default();
                        return Err(BridgeError::new("daemon_unavailable", format!("started termquorumd but could not connect: {why}")));
                    }
                }
            }
            Err(e) => return Err(e.into()),
        };
        let generation = self.generation.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *slot = Some((generation, client.clone()));
        drop(slot);

        let emit = self.emit.clone();
        emit(BridgeEvent::Connection { connected: true, error: None });
        // Forward pushed events until the daemon closes the connection, then
        // forget this client so the next call reconnects.
        let slot = self.client.clone();
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                emit(BridgeEvent::Daemon { event });
            }
            let mut s = slot.lock().await;
            if s.as_ref().is_some_and(|(g, _)| *g == generation) {
                *s = None;
            }
            drop(s);
            emit(BridgeEvent::Connection { connected: false, error: Some("the connection to the daemon closed".into()) });
        });
        Ok(client)
    }

    /// Forget a client whose connection failed so the next call reconnects.
    async fn reset_if_closed(&self, err: &BridgeError) {
        if err.code == "daemon_unavailable" {
            *self.client.lock().await = None;
        }
    }

    /// Send one allowed request and return its JSON result.
    pub async fn call(&self, req: Request) -> Result<serde_json::Value, BridgeError> {
        if !allowed(&req) {
            return Err(BridgeError::new("invalid_request", "this request is not available from the desktop app"));
        }
        if let Request::AuditExport { path } = &req
            && !Path::new(path).is_absolute()
        {
            return Err(BridgeError::new("invalid_request", "export path must be absolute"));
        }
        let client = self.ensure().await?;
        match client.call_raw(req).await {
            Ok(v) => Ok(v),
            Err(e) => {
                let e: BridgeError = e.into();
                self.reset_if_closed(&e).await;
                Err(e)
            }
        }
    }

    /// Send keyboard input. `data` is the UTF-8 string xterm.js produced.
    pub async fn input(&self, session_id: String, data: String) -> Result<(), BridgeError> {
        let data_b64 = base64::engine::general_purpose::STANDARD.encode(data.as_bytes());
        self.call(Request::Input { session_id, data_b64 }).await.map(|_| ())
    }

    /// Sign and submit the local user's vote on an approval.
    ///
    /// `shown_digest` is the request digest the UI displayed. The vote is
    /// refused if the approval now carries a different digest, is no longer
    /// pending, or has expired, so a vote can only apply to what was shown.
    pub async fn vote(&self, approval_id: String, shown_digest: String, decision: VoteDecision) -> Result<ApprovalInfo, BridgeError> {
        let client = self.ensure().await?;
        let a: ApprovalInfo = client.call(Request::GetApproval { approval_id: approval_id.clone() }).await?;
        if a.request_digest != shown_digest {
            return Err(BridgeError::new("denied", "the request changed after it was shown; review it again"));
        }
        if a.status != ApprovalStatus::Pending {
            return Err(BridgeError::new("denied", format!("this approval is no longer pending ({:?})", a.status).to_lowercase()));
        }
        let key_path = self.paths.reviewer_key_file();
        let key =
            ReviewerKey::load(&key_path).map_err(|e| BridgeError::new("internal", format!("reviewer key {}: {e}", key_path.display())))?;
        let signed = key.sign_vote(&a.id, &a.request_digest, decision, LOCAL_REVIEWER, jiff::Timestamp::now());
        Ok(client.call(Request::SubmitVote(signed)).await?)
    }
}

fn daemon_binary() -> Result<PathBuf, String> {
    let name = format!("termquorumd{}", std::env::consts::EXE_SUFFIX);
    if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)) {
        let p = dir.join(&name);
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let p = dir.join(&name);
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    Err(format!("cannot find {name} next to the app or on PATH"))
}

fn start_daemon(paths: &Paths) -> Result<(), String> {
    let bin = daemon_binary()?;
    paths.ensure().map_err(|e| e.to_string())?;
    let log =
        std::fs::OpenOptions::new().create(true).append(true).open(paths.log_dir().join("termquorumd.log")).map_err(|e| e.to_string())?;
    let mut cmd = std::process::Command::new(bin);
    if let Ok(home) = std::env::var("TERMQUORUM_HOME") {
        cmd.arg("--home").arg(home);
    }
    cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(log);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        // No CREATE_NEW_PROCESS_GROUP: it turns off Ctrl+C handling in the new
        // process, every shell the daemon starts inherits that, and Ctrl+C then
        // could not stop a command such as `ping -t`. DETACHED_PROCESS already
        // keeps the daemon away from this console's Ctrl+C.
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }
    cmd.spawn().map_err(|e| format!("start termquorumd: {e}"))?;
    Ok(())
}
