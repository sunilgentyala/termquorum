//! Persistent terminal sessions owned by the daemon.
//!
//! A session keeps running when every client detaches or disconnects. A
//! client that attaches later receives the buffered scrollback, then live
//! output. This is reattachment to a live process. It is not a restart, and
//! sessions do not survive a daemon exit or a reboot.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use parking_lot::Mutex;
use termquorum_protocol::types::{EnvironmentClass, SessionInfo, SessionKind, SessionState};
use termquorum_ssh::SshWriter;
use termquorum_terminal_core::{PtyProcess, Scrollback};
use tokio::sync::broadcast;

use crate::recording::Recorder;

/// Output chunks fanned out to attached clients.
pub const OUTPUT_CHANNEL: usize = 4096;
/// A session with no output for this long reads as Idle.
pub const IDLE_AFTER: Duration = Duration::from_secs(30);

pub enum Backend {
    Pty(Mutex<PtyProcess>),
    Ssh(SshWriter),
}

pub struct Session {
    info: Mutex<SessionInfo>,
    scrollback: Mutex<Scrollback>,
    output: broadcast::Sender<Vec<u8>>,
    pub backend: Backend,
    recorder: Mutex<Option<Recorder>>,
    last_output: Mutex<Instant>,
    attached: AtomicUsize,
    stop_requested: AtomicBool,
    /// Approvals this session's agents are waiting on.
    waiting_approvals: Mutex<Vec<String>>,
    /// Signals every attached view to detach.
    kick: tokio::sync::Notify,
}

pub enum Change {
    State(SessionState, Option<i32>),
    None,
}

impl Session {
    pub fn new(info: SessionInfo, backend: Backend, scrollback_bytes: usize, recorder: Option<Recorder>) -> Arc<Self> {
        let (tx, _) = broadcast::channel(OUTPUT_CHANNEL);
        Arc::new(Self {
            info: Mutex::new(info),
            scrollback: Mutex::new(Scrollback::new(scrollback_bytes)),
            output: tx,
            backend,
            recorder: Mutex::new(recorder),
            last_output: Mutex::new(Instant::now()),
            attached: AtomicUsize::new(0),
            stop_requested: AtomicBool::new(false),
            waiting_approvals: Mutex::new(Vec::new()),
            kick: tokio::sync::Notify::new(),
        })
    }

    pub fn id(&self) -> String {
        self.info.lock().id.clone()
    }

    pub fn info(&self) -> SessionInfo {
        let mut i = self.info.lock().clone();
        i.attached_clients = self.attached.load(Ordering::Relaxed);
        i.scrollback_bytes = self.scrollback.lock().len();
        i.recording = self.recorder.lock().is_some();
        i
    }

    pub fn environment(&self) -> EnvironmentClass {
        self.info.lock().environment
    }

    pub fn kind(&self) -> SessionKind {
        self.info.lock().kind.clone()
    }

    pub fn state(&self) -> SessionState {
        self.info.lock().state
    }

    /// Record output, fan it out and update the activity state.
    pub fn push_output(&self, data: &[u8]) -> Change {
        self.scrollback.lock().push(data);
        if let Some(r) = self.recorder.lock().as_mut() {
            r.output(data);
        }
        *self.last_output.lock() = Instant::now();
        let _ = self.output.send(data.to_vec());
        let mut info = self.info.lock();
        if info.state == SessionState::Idle {
            info.state = SessionState::Running;
            return Change::State(SessionState::Running, None);
        }
        Change::None
    }

    /// Subscribe to live output and get the scrollback, atomically, so no
    /// chunk is lost or repeated between the two.
    pub fn attach(&self) -> (Vec<u8>, broadcast::Receiver<Vec<u8>>) {
        let sb = self.scrollback.lock();
        let rx = self.output.subscribe();
        let snapshot = sb.snapshot();
        drop(sb);
        self.attached.fetch_add(1, Ordering::Relaxed);
        (snapshot, rx)
    }

    /// Ask every attached client to detach. The session keeps running.
    pub fn detach_all(&self) {
        self.kick.notify_waiters();
    }

    /// Resolves when [`Session::detach_all`] is called.
    pub async fn kicked(&self) {
        self.kick.notified().await
    }

    pub fn detach(&self) {
        let _ = self.attached.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| Some(n.saturating_sub(1)));
    }

    pub fn set_state(&self, state: SessionState, exit_code: Option<i32>) -> Change {
        let mut info = self.info.lock();
        if info.state.is_finished() {
            return Change::None;
        }
        if info.state == state && exit_code.is_none() {
            return Change::None;
        }
        info.state = state;
        if exit_code.is_some() {
            info.exit_code = exit_code;
        }
        if state.is_finished() {
            info.pid = None;
            if let Some(r) = self.recorder.lock().as_mut() {
                r.flush();
            }
        }
        Change::State(state, info.exit_code)
    }

    /// Process ended on its own, or because a stop was requested.
    pub fn finish(&self, exit_code: Option<i32>, disconnected: bool) -> Change {
        let state = if self.stop_requested.load(Ordering::Relaxed) {
            SessionState::Terminated
        } else if disconnected {
            SessionState::Disconnected
        } else if exit_code == Some(0) {
            SessionState::Completed
        } else {
            SessionState::Failed
        };
        if state == SessionState::Disconnected {
            // Disconnected is not final in the enum, but nothing can resume
            // an SSH channel in 0.1.1; keep the exit code empty and mark it.
            let mut info = self.info.lock();
            info.state = state;
            info.pid = None;
            return Change::State(state, None);
        }
        self.set_state(state, exit_code)
    }

    /// Mark Idle when quiet for a while.
    pub fn tick(&self) -> Change {
        let quiet = self.last_output.lock().elapsed() >= IDLE_AFTER;
        let mut info = self.info.lock();
        if quiet && info.state == SessionState::Running {
            info.state = SessionState::Idle;
            return Change::State(SessionState::Idle, None);
        }
        Change::None
    }

    pub fn waiting_for(&self, approval_id: &str) -> Change {
        self.waiting_approvals.lock().push(approval_id.to_string());
        self.set_state(SessionState::WaitingForApproval, None)
    }

    pub fn approval_settled(&self, approval_id: &str) -> Change {
        let mut w = self.waiting_approvals.lock();
        w.retain(|a| a != approval_id);
        if w.is_empty() && self.state() == SessionState::WaitingForApproval {
            drop(w);
            return self.set_state(SessionState::Running, None);
        }
        Change::None
    }

    pub fn rename(&self, name: &str) {
        self.info.lock().name = name.to_string();
    }

    pub async fn write(&self, data: Vec<u8>) -> Result<()> {
        if self.state().is_finished() || self.state() == SessionState::Disconnected {
            return Err(anyhow!("session has ended"));
        }
        match &self.backend {
            // Input is small and the PTY buffers it.
            Backend::Pty(p) => p.lock().write_all(&data),
            Backend::Ssh(w) => w.write(&data).await.map_err(|e| anyhow!(e.to_string())),
        }
    }

    pub async fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        if cols == 0 || rows == 0 || cols > 1000 || rows > 1000 {
            return Err(anyhow!("terminal size {cols}x{rows} is out of range"));
        }
        match &self.backend {
            Backend::Pty(p) => p.lock().resize(cols, rows)?,
            Backend::Ssh(w) => w.resize(cols, rows).await.map_err(|e| anyhow!(e.to_string()))?,
        }
        {
            let mut info = self.info.lock();
            info.cols = cols;
            info.rows = rows;
        }
        if let Some(r) = self.recorder.lock().as_mut() {
            r.resize(cols, rows);
        }
        Ok(())
    }

    pub async fn stop(&self) {
        self.stop_requested.store(true, Ordering::Relaxed);
        match &self.backend {
            Backend::Pty(p) => {
                let _ = p.lock().kill();
            }
            Backend::Ssh(w) => w.close().await,
        }
    }
}
