//! The TermQuorum daemon (`termquorumd`).
//!
//! One daemon runs per user. It owns every terminal session, so sessions
//! keep running when the desktop app or the CLI disconnects. It is also the
//! single place where agent commands are checked (QuorumGuard), approved
//! (signed quorum votes), run (structured executor) and recorded (signed,
//! hash-chained audit log).
//!
//! Clients connect over a local endpoint that only the same user can open
//! (a named pipe with an owner-only DACL on Windows, a socket in a `0700`
//! directory with a peer UID check on Unix) and must present the IPC token
//! from the config directory before any other request.

pub mod config;
pub mod recording;
pub mod server;
pub mod sessions;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use jiff::Timestamp;
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};
use termquorum_agents::registry::{AgentRegistry, unregistered_hook_agent};
use termquorum_audit::{AuditLog, AuditSigner, EventDraft};
use termquorum_credentials::{OsStore, SecretStore};
use termquorum_protocol::Paths;
use termquorum_protocol::types::*;
use termquorum_quorumguard::{
    ApprovalBook, ApprovalError, Evaluation, Policy, RequestDetails, ReviewerKey, ReviewerKind, ReviewerRegistry, Subject, evaluate,
};
use termquorum_terminal_core::{PtyProcess, SpawnSpec, discover_profiles};
use tokio::sync::{Notify, broadcast};

use crate::config::Settings;
use crate::sessions::{Backend, Change, Session};

pub const LOCAL_REVIEWER: &str = "local-user";

pub fn err(code: ErrorCode, message: impl Into<String>) -> ErrorBody {
    ErrorBody { code, message: message.into() }
}

struct JobEntry {
    info: JobInfo,
    cancel: Arc<Notify>,
}

pub struct Daemon {
    pub paths: Paths,
    pub settings: Settings,
    pub token: String,
    pub user: String,
    pub started_at: String,
    policy: RwLock<Arc<Policy>>,
    agents: Mutex<AgentRegistry>,
    reviewers: Mutex<ReviewerRegistry>,
    approvals: Mutex<ApprovalBook>,
    /// Approval id to (binding of the hook command, session id).
    hook_bindings: Mutex<HashMap<String, (String, Option<String>)>>,
    audit: Mutex<AuditLog>,
    sessions: Mutex<HashMap<String, Arc<Session>>>,
    jobs: Mutex<HashMap<String, JobEntry>>,
    /// Unredacted specs of jobs that wait for approval. Memory only.
    pending_specs: Mutex<HashMap<String, ExecSpec>>,
    hosts: Mutex<Vec<HostProfile>>,
    /// Saved restorable sessions, by name, and live session id to that name.
    restorable: Mutex<Vec<RestorableSession>>,
    restorable_ids: Mutex<HashMap<String, String>>,
    pub events: broadcast::Sender<Event>,
    secrets: Arc<dyn SecretStore>,
    pub shutdown: Notify,
}

fn now() -> String {
    format!("{:.3}", Timestamp::now())
}

fn load_restorable(path: &Path) -> Vec<RestorableSession> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
            tracing::warn!(error = %e, path = %path.display(), "ignoring unreadable restorable sessions file");
            Vec::new()
        }),
        Err(_) => Vec::new(),
    }
}

/// The profile a session was started from, so a restore uses the same one
/// even if the default shell changes.
fn profile_id_for_restore(req: &CreateSession, session: &Session) -> String {
    match (&req.profile_id, &session.info().kind) {
        (Some(p), _) => p.clone(),
        (None, SessionKind::Local { profile_id }) => profile_id.clone(),
        (None, _) => String::new(),
    }
}

fn current_user() -> String {
    std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_else(|_| "unknown".into())
}

impl Daemon {
    /// Load configuration, keys and the audit log. Fails if the audit log
    /// does not verify at its head, so nothing is chained onto a damaged log.
    pub fn open(paths: Paths, secrets: Option<Arc<dyn SecretStore>>) -> Result<Arc<Self>> {
        paths.ensure().context("create TermQuorum directories")?;
        let settings = Settings::load(&paths.config_file())?;
        let token = termquorum_protocol::paths::load_or_create_token(&paths).context("IPC token")?;
        let user = current_user();

        let policy_path = paths.policy_file();
        let policy = if policy_path.exists() {
            Policy::load(&policy_path).with_context(|| format!("policy {}", policy_path.display()))?
        } else {
            Policy::default_policy()
        };
        // The administrator's machine-wide policy sits above the user's.
        let managed = termquorum_quorumguard::ManagedPolicy::load_system();
        if let Some(m) = &managed {
            match m.lockdown_reason() {
                Some(r) => tracing::warn!("{r}"),
                None => tracing::info!(path = %m.path.display(), managed_by = %m.managed_by, "managed policy in force"),
            }
        }
        let policy = policy.with_managed(managed);
        let agents = AgentRegistry::load(&paths.agents_file()).map_err(|e| anyhow::anyhow!(e.to_string()))?;

        let reviewers_path = paths.config_dir.join("reviewers.toml");
        let mut reviewers = if reviewers_path.exists() { ReviewerRegistry::load(&reviewers_path)? } else { ReviewerRegistry::default() };
        let local_key = ReviewerKey::load_or_create(&paths.reviewer_key_file()).context("reviewer key")?;
        let local_pub = local_key.public_key_hex();
        if !reviewers.all().iter().any(|r| r.public_key_hex == local_pub) {
            reviewers.add(LOCAL_REVIEWER, &local_pub, ReviewerKind::Human, vec!["owner".into()])?;
            termquorum_protocol::paths::write_private_file(&reviewers_path, reviewers.to_toml().as_bytes())?;
        }

        let signer = AuditSigner::load_or_create(&paths.config_dir.join("audit.key")).context("audit signing key")?;
        let audit = AuditLog::open(&paths.audit_dir(), signer, user.clone()).context("open audit log")?;
        let hosts = config::load_hosts(&paths.hosts_file())?;
        let restorable = load_restorable(&paths.restorable_file());
        let (events, _) = broadcast::channel(1024);

        let daemon = Arc::new(Self {
            settings,
            token,
            user,
            started_at: now(),
            policy: RwLock::new(Arc::new(policy)),
            agents: Mutex::new(agents),
            reviewers: Mutex::new(reviewers),
            approvals: Mutex::new(ApprovalBook::default()),
            hook_bindings: Mutex::new(HashMap::new()),
            audit: Mutex::new(audit),
            sessions: Mutex::new(HashMap::new()),
            jobs: Mutex::new(HashMap::new()),
            pending_specs: Mutex::new(HashMap::new()),
            hosts: Mutex::new(hosts),
            restorable: Mutex::new(restorable),
            restorable_ids: Mutex::new(HashMap::new()),
            events,
            secrets: secrets.unwrap_or_else(|| Arc::new(OsStore)),
            shutdown: Notify::new(),
            paths,
        });
        let pv = daemon.policy().version.clone();
        daemon.audit(
            EventDraft::new("daemon.started")
                .policy_version(pv)
                .evidence("version", env!("CARGO_PKG_VERSION"))
                .evidence("pid", std::process::id())
                .evidence("platform", std::env::consts::OS)
                .evidence("managed_policy", daemon.managed_summary()),
        )?;
        Ok(daemon)
    }

    pub fn policy(&self) -> Arc<Policy> {
        self.policy.read().clone()
    }

    /// One line on the managed policy, for the audit log.
    fn managed_summary(&self) -> String {
        match &self.policy().managed {
            None => "none".into(),
            Some(m) => match m.lockdown_reason() {
                Some(r) => format!("lockdown: {r}"),
                None => format!("{} ({}, {})", m.path.display(), m.managed_by, m.fingerprint),
            },
        }
    }

    /// Append an audit record. Errors are returned so that callers on the
    /// agent path can fail closed.
    pub fn audit(&self, draft: EventDraft) -> Result<u64> {
        let ev = self.audit.lock().append(draft)?;
        let _ = self.events.send(Event::AuditAppended { seq: ev.seq });
        Ok(ev.seq)
    }

    fn audit_quiet(&self, draft: EventDraft) {
        if let Err(e) = self.audit(draft) {
            tracing::error!(error = %e, "audit append failed");
        }
    }

    fn emit(&self, e: Event) {
        let _ = self.events.send(e);
    }

    fn apply(&self, session_id: &str, change: Change) {
        if let Change::State(state, exit_code) = change {
            self.emit(Event::SessionState { session_id: session_id.to_string(), state, exit_code });
            self.emit(Event::SessionsChanged);
        }
    }

    pub fn status(&self) -> DaemonStatus {
        let (seq, _) = self.audit.lock().head();
        DaemonStatus {
            version: env!("CARGO_PKG_VERSION").into(),
            protocol: termquorum_protocol::PROTOCOL_VERSION,
            pid: std::process::id(),
            started_at: self.started_at.clone(),
            sessions: self.sessions.lock().len(),
            pending_approvals: self.approvals.lock().pending_count(),
            audit_events: seq,
            audit_public_key: self.audit.lock().public_key_hex(),
            policy_version: self.policy().version.clone(),
            user: self.user.clone(),
            platform: format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
        }
    }

    // ----- sessions -------------------------------------------------------

    pub fn list_sessions(&self) -> Vec<SessionInfo> {
        let mut v: Vec<SessionInfo> = self.sessions.lock().values().map(|s| s.info()).collect();
        v.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        v
    }

    pub fn session(&self, id: &str) -> Result<Arc<Session>, ErrorBody> {
        self.sessions.lock().get(id).cloned().ok_or_else(|| err(ErrorCode::NotFound, format!("no session {id}")))
    }

    fn check_capacity(&self) -> Result<(), ErrorBody> {
        let live = self.sessions.lock().values().filter(|s| !s.state().is_finished()).count();
        if live >= self.settings.max_sessions {
            return Err(err(ErrorCode::Limit, format!("{live} sessions are running; the limit is {}", self.settings.max_sessions)));
        }
        Ok(())
    }

    fn new_info(&self, id: &str, name: String, kind: SessionKind, env: EnvironmentClass, cols: u16, rows: u16) -> SessionInfo {
        SessionInfo {
            id: id.to_string(),
            name,
            kind,
            state: SessionState::Running,
            environment: env,
            owner: self.user.clone(),
            created_at: now(),
            cols,
            rows,
            exit_code: None,
            attached_clients: 0,
            pid: None,
            scrollback_bytes: 0,
            recording: false,
            restorable: false,
        }
    }

    fn recorder(&self, record: bool, id: &str, cols: u16, rows: u16, title: &str) -> Option<recording::Recorder> {
        let forced = self.policy().managed.as_ref().is_some_and(|m| m.record_sessions);
        if !(record || forced || self.settings.record_by_default) {
            return None;
        }
        match recording::Recorder::create(&self.paths.recordings_dir(), id, cols, rows, title) {
            Ok(r) => Some(r),
            Err(e) => {
                tracing::warn!(error = %e, "recording could not be started");
                None
            }
        }
    }

    pub fn create_local_session(self: &Arc<Self>, req: CreateSession) -> Result<SessionInfo, ErrorBody> {
        self.check_capacity()?;
        let (program, args, profile_id, label) = match (&req.command, &req.profile_id) {
            (Some(cmd), _) if !cmd.is_empty() => (cmd[0].clone(), cmd[1..].to_vec(), "custom".to_string(), cmd[0].clone()),
            (Some(_), _) => return Err(err(ErrorCode::InvalidRequest, "command is empty")),
            (None, pid) => {
                let profiles = discover_profiles();
                let p = match pid {
                    Some(id) => profiles.iter().find(|p| &p.id == id).cloned(),
                    None => termquorum_terminal_core::profiles::default_profile(&profiles).cloned(),
                }
                .ok_or_else(|| err(ErrorCode::NotFound, format!("no shell profile {:?}", pid.as_deref().unwrap_or("default"))))?;
                (p.program.clone(), p.args.clone(), p.id.clone(), p.name.clone())
            }
        };
        let cwd = match &req.cwd {
            Some(c) => {
                let p = PathBuf::from(c);
                if !p.is_dir() {
                    return Err(err(ErrorCode::InvalidRequest, format!("working directory {c} does not exist")));
                }
                Some(p)
            }
            None => std::env::home_dir(),
        };
        let id = uuid::Uuid::new_v4().to_string();
        let spec = SpawnSpec {
            program: program.clone(),
            args: args.clone(),
            cwd: cwd.clone(),
            env: vec![("TERMQUORUM_SESSION_ID".into(), id.clone()), ("TERMQUORUM_ENVIRONMENT".into(), req.environment.as_str().into())],
            cols: req.cols.max(1),
            rows: req.rows.max(1),
        };
        let mut pty = PtyProcess::spawn(&spec).map_err(|e| err(ErrorCode::InvalidRequest, format!("could not start {program}: {e:#}")))?;
        let reader = pty.take_reader().ok_or_else(|| err(ErrorCode::Internal, "PTY has no reader"))?;
        let name = req.name.clone().unwrap_or_else(|| label.clone());
        let mut info =
            self.new_info(&id, name, SessionKind::Local { profile_id: profile_id.clone() }, req.environment, spec.cols, spec.rows);
        info.pid = pty.pid();
        info.restorable = req.restorable;
        let recorder = self.recorder(req.record, &id, spec.cols, spec.rows, &label);
        let session = Session::new(info.clone(), Backend::Pty(Mutex::new(pty)), self.settings.scrollback_bytes, recorder);
        self.sessions.lock().insert(id.clone(), session.clone());
        self.spawn_pty_threads(session.clone(), reader);
        self.audit_quiet(
            EventDraft::new("session.created")
                .session(&id)
                .cwd(cwd.map(|c| c.display().to_string()).unwrap_or_default())
                .evidence("profile", profile_id)
                .evidence("program", program)
                .evidence("environment", req.environment.as_str())
                .evidence("recording", session.info().recording)
                .evidence("restorable", req.restorable),
        );
        if req.restorable {
            let r = RestorableSession {
                name: session.info().name,
                profile_id: if req.command.is_some() { None } else { Some(profile_id_for_restore(&req, &session)) },
                command: req.command.clone(),
                cwd: req.cwd.clone(),
                environment: req.environment,
                record: req.record,
                host: None,
                saved_at: now(),
            };
            self.save_restorable(&id, r);
        }
        self.emit(Event::SessionsChanged);
        Ok(session.info())
    }

    fn spawn_pty_threads(self: &Arc<Self>, session: Arc<Session>, mut reader: Box<dyn std::io::Read + Send>) {
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (d1, s1, me1) = (done.clone(), session.clone(), self.clone());
        std::thread::Builder::new()
            .name("tq-pty-read".into())
            .spawn(move || {
                let id = s1.id();
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let change = s1.push_output(&buf[..n]);
                            me1.apply(&id, change);
                        }
                    }
                }
                d1.store(true, std::sync::atomic::Ordering::SeqCst);
            })
            .expect("spawn reader thread");
        let me = self.clone();
        std::thread::Builder::new()
            .name("tq-pty-wait".into())
            .spawn(move || {
                let id = session.id();
                loop {
                    std::thread::sleep(Duration::from_millis(100));
                    let exited = match &session.backend {
                        Backend::Pty(p) => p.lock().try_wait(),
                        Backend::Ssh(_) => return,
                    };
                    match exited {
                        Ok(Some(exit)) => {
                            // Let the reader drain the last output.
                            for _ in 0..20 {
                                if done.load(std::sync::atomic::Ordering::SeqCst) {
                                    break;
                                }
                                std::thread::sleep(Duration::from_millis(50));
                            }
                            let code = exit.code as i32;
                            let change = session.finish(Some(code), false);
                            me.apply(&id, change);
                            me.audit_quiet(
                                EventDraft::new("session.ended")
                                    .session(&id)
                                    .exit_status(code as i64)
                                    .evidence("state", format!("{:?}", session.state())),
                            );
                            return;
                        }
                        Ok(None) => {}
                        Err(e) => {
                            tracing::warn!(error = %e, "session wait failed");
                            return;
                        }
                    }
                    if !me.sessions.lock().contains_key(&id) {
                        return;
                    }
                }
            })
            .expect("spawn wait thread");
    }

    pub async fn connect_host(self: &Arc<Self>, name: &str, cols: u16, rows: u16, restorable: bool) -> Result<SessionInfo, ErrorBody> {
        if let Some(r) = self.policy().managed.as_ref().and_then(|m| m.ssh_refusal()) {
            return Err(err(ErrorCode::Denied, r));
        }
        self.check_capacity()?;
        let host = self.find_host(name)?;
        let openssh =
            if self.settings.use_openssh_known_hosts { std::env::home_dir().map(|h| h.join(".ssh").join("known_hosts")) } else { None };
        let secrets = self.secrets.clone();
        let opts = termquorum_ssh::ConnectOptions {
            known_hosts: self.paths.known_hosts_file(),
            openssh_known_hosts: openssh,
            secrets: secrets.as_ref(),
            connect_timeout: Duration::from_secs(20),
        };
        let result = termquorum_ssh::connect_shell(&host, &opts, cols.max(1), rows.max(1)).await;
        let shell = match result {
            Ok(s) => s,
            Err(e) => {
                let code = match &e {
                    termquorum_ssh::SshError::HostKeyUnknown(_) => ErrorCode::HostKeyUnknown,
                    termquorum_ssh::SshError::HostKeyMismatch { .. } => ErrorCode::HostKeyMismatch,
                    termquorum_ssh::SshError::AuthFailed { .. } | termquorum_ssh::SshError::MissingSecret(_) => ErrorCode::Denied,
                    _ => ErrorCode::Internal,
                };
                self.audit_quiet(EventDraft::new("ssh.connect_failed").host(&host.name).evidence("error", e.to_string()));
                return Err(err(code, e.to_string()));
            }
        };
        let id = uuid::Uuid::new_v4().to_string();
        let host_key = shell.host_key.clone();
        let (mut events, writer) = shell.into_parts();
        let title = format!("{}@{}", host.user, host.name);
        let mut info =
            self.new_info(&id, title.clone(), SessionKind::Ssh { host: host.name.clone() }, host.environment, cols.max(1), rows.max(1));
        info.restorable = restorable;
        let recorder = self.recorder(false, &id, cols, rows, &title);
        let session = Session::new(info, Backend::Ssh(writer), self.settings.scrollback_bytes, recorder);
        self.sessions.lock().insert(id.clone(), session.clone());
        self.audit_quiet(
            EventDraft::new("ssh.connected")
                .session(&id)
                .host(&host.name)
                .evidence("hostname", host.hostname.clone())
                .evidence("port", host.port)
                .evidence("user", host.user.clone())
                .evidence("host_key_sha256", host_key),
        );
        let result = session.info();
        if restorable {
            let r = RestorableSession {
                name: result.name.clone(),
                profile_id: None,
                command: None,
                cwd: None,
                environment: host.environment,
                record: false,
                host: Some(host.name.clone()),
                saved_at: now(),
            };
            self.save_restorable(&id, r);
        }
        let me = self.clone();
        tokio::spawn(async move {
            let mut exit: Option<u32> = None;
            while let Some(ev) = events.recv().await {
                match ev {
                    termquorum_ssh::SshEvent::Data(d) => {
                        let ch = session.push_output(&d);
                        me.apply(&id, ch);
                    }
                    termquorum_ssh::SshEvent::Exit(c) => exit = Some(c),
                    termquorum_ssh::SshEvent::Closed => break,
                }
            }
            let ch = session.finish(exit.map(|c| c as i32), exit.is_none());
            me.apply(&id, ch);
            me.audit_quiet(
                EventDraft::new("session.ended")
                    .session(&id)
                    .exit_status(exit.map(|c| c as i64).unwrap_or(-1))
                    .evidence("state", format!("{:?}", session.state())),
            );
        });
        self.emit(Event::SessionsChanged);
        Ok(result)
    }

    pub async fn stop_session(&self, id: &str) -> Result<(), ErrorBody> {
        let s = self.session(id)?;
        // A session the user stops on purpose is not brought back.
        self.forget_restorable_id(id);
        s.stop().await;
        self.audit_quiet(EventDraft::new("session.stop_requested").session(id));
        Ok(())
    }

    pub fn remove_session(&self, id: &str) -> Result<(), ErrorBody> {
        let s = self.session(id)?;
        if !s.state().is_finished() && s.state() != SessionState::Disconnected {
            return Err(err(ErrorCode::InvalidRequest, "stop the session before removing it"));
        }
        self.sessions.lock().remove(id);
        self.forget_restorable_id(id);
        self.emit(Event::SessionsChanged);
        Ok(())
    }

    pub fn rename_session(&self, id: &str, name: &str) -> Result<(), ErrorBody> {
        let s = self.session(id)?;
        let old = s.info().name;
        s.rename(name);
        if let Some(saved) = self.restorable_ids.lock().get_mut(id) {
            let mut list = self.restorable.lock();
            list.retain(|r| r.name != name || r.name == old);
            if let Some(r) = list.iter_mut().find(|r| r.name == *saved) {
                r.name = name.to_string();
            }
            *saved = name.to_string();
            drop(list);
            self.write_restorable();
        }
        Ok(())
    }

    // ----- restorable sessions ---------------------------------------------

    fn write_restorable(&self) {
        let list = self.restorable.lock().clone();
        let path = self.paths.restorable_file();
        let result = if list.is_empty() {
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            }
        } else {
            serde_json::to_vec_pretty(&list)
                .map_err(std::io::Error::other)
                .and_then(|b| termquorum_protocol::paths::write_private_file(&path, &b))
        };
        if let Err(e) = result {
            tracing::warn!(error = %e, "could not save restorable sessions");
        }
    }

    fn save_restorable(&self, id: &str, r: RestorableSession) {
        let name = r.name.clone();
        {
            let mut list = self.restorable.lock();
            list.retain(|x| x.name != name);
            list.push(r);
        }
        self.restorable_ids.lock().insert(id.to_string(), name);
        self.write_restorable();
    }

    fn forget_restorable_id(&self, id: &str) {
        if let Some(name) = self.restorable_ids.lock().remove(id) {
            self.restorable.lock().retain(|x| x.name != name);
            self.write_restorable();
        }
    }

    pub fn list_restorable(&self) -> Vec<RestorableSession> {
        self.restorable.lock().clone()
    }

    pub fn forget_restorable(&self, name: &str) -> Result<(), ErrorBody> {
        let before = self.restorable.lock().len();
        self.restorable.lock().retain(|x| x.name != name);
        if self.restorable.lock().len() == before {
            return Err(err(ErrorCode::NotFound, format!("no restorable session named {name}")));
        }
        self.restorable_ids.lock().retain(|_, n| n != name);
        self.write_restorable();
        self.audit_quiet(EventDraft::new("session.restore_forgotten").evidence("name", name));
        Ok(())
    }

    /// Start saved sessions again. Each restore is a new process; nothing of
    /// the old process survives except the saved start command.
    pub async fn restore(self: &Arc<Self>, names: &[String]) -> Result<RestoreResult, ErrorBody> {
        let saved = self.list_restorable();
        for n in names {
            if !saved.iter().any(|r| &r.name == n) {
                return Err(err(ErrorCode::NotFound, format!("no restorable session named {n}")));
            }
        }
        let mut out = RestoreResult::default();
        for r in saved.into_iter().filter(|r| names.is_empty() || names.contains(&r.name)) {
            let running = self.sessions.lock().values().any(|s| {
                let i = s.info();
                i.name == r.name && !i.state.is_finished() && i.state != SessionState::Disconnected
            });
            if running {
                out.skipped.push(r.name.clone());
                continue;
            }
            let result = match &r.host {
                Some(host) => self.connect_host(host, 120, 32, true).await,
                None => self.create_local_session(CreateSession {
                    profile_id: r.profile_id.clone(),
                    command: r.command.clone(),
                    name: Some(r.name.clone()),
                    cwd: r.cwd.clone(),
                    cols: 120,
                    rows: 32,
                    environment: r.environment,
                    record: r.record,
                    restorable: true,
                }),
            };
            match result {
                Ok(info) => {
                    self.audit_quiet(
                        EventDraft::new("session.restored")
                            .session(&info.id)
                            .evidence("name", r.name.clone())
                            .evidence("saved_at", r.saved_at.clone()),
                    );
                    out.restored.push(info);
                }
                Err(e) => out.failed.push((r.name.clone(), e.message)),
            }
        }
        Ok(out)
    }

    // ----- hosts ----------------------------------------------------------

    pub fn list_hosts(&self) -> Vec<HostProfile> {
        self.hosts.lock().clone()
    }

    fn find_host(&self, name: &str) -> Result<HostProfile, ErrorBody> {
        self.hosts.lock().iter().find(|h| h.name == name).cloned().ok_or_else(|| err(ErrorCode::NotFound, format!("no host named {name}")))
    }

    pub fn add_host(&self, host: HostProfile) -> Result<(), ErrorBody> {
        config::validate_host(&host).map_err(|e| err(ErrorCode::InvalidRequest, e.to_string()))?;
        let mut hosts = self.hosts.lock();
        if hosts.iter().any(|h| h.name == host.name) {
            return Err(err(ErrorCode::InvalidRequest, format!("host {} already exists", host.name)));
        }
        hosts.push(host.clone());
        config::save_hosts(&self.paths.hosts_file(), &hosts).map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
        drop(hosts);
        self.audit_quiet(
            EventDraft::new("host.added")
                .host(&host.name)
                .evidence("hostname", host.hostname)
                .evidence("environment", host.environment.as_str()),
        );
        Ok(())
    }

    pub fn remove_host(&self, name: &str) -> Result<(), ErrorBody> {
        let mut hosts = self.hosts.lock();
        let before = hosts.len();
        hosts.retain(|h| h.name != name);
        if hosts.len() == before {
            return Err(err(ErrorCode::NotFound, format!("no host named {name}")));
        }
        config::save_hosts(&self.paths.hosts_file(), &hosts).map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
        drop(hosts);
        self.audit_quiet(EventDraft::new("host.removed").host(name));
        Ok(())
    }

    pub async fn scan_host_key(&self, name: &str) -> Result<HostKeyInfo, ErrorBody> {
        let host = self.find_host(name)?;
        termquorum_ssh::scan_host_key(&host, Duration::from_secs(20)).await.map_err(|e| err(ErrorCode::Internal, e.to_string()))
    }

    /// Trust a host key only if the server presents exactly the fingerprint
    /// the user confirmed.
    pub async fn trust_host_key(&self, name: &str, fingerprint: &str) -> Result<HostKeyInfo, ErrorBody> {
        let info = self.scan_host_key(name).await?;
        if info.fingerprint_sha256 != fingerprint.trim() {
            return Err(err(
                ErrorCode::HostKeyMismatch,
                format!("the server now presents {}, not the fingerprint you confirmed; nothing was trusted", info.fingerprint_sha256),
            ));
        }
        let mut kh =
            termquorum_ssh::KnownHosts::load(&self.paths.known_hosts_file()).map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
        kh.trust(termquorum_ssh::TrustedKey {
            host: info.host.clone(),
            algorithm: info.algorithm.clone(),
            fingerprint_sha256: info.fingerprint_sha256.clone(),
        })
        .map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
        self.audit_quiet(
            EventDraft::new("ssh.host_key_trusted")
                .host(name)
                .evidence("algorithm", info.algorithm.clone())
                .evidence("fingerprint_sha256", info.fingerprint_sha256.clone()),
        );
        Ok(info)
    }

    // ----- agents, policy, approvals ---------------------------------------

    pub fn list_agents(&self) -> Vec<AgentInfo> {
        self.agents.lock().list().iter().map(|a| a.info()).collect()
    }

    /// Re-read `agents.toml` (the CLI edits it directly when adding agents).
    pub fn reload_agents(&self) -> Result<(), ErrorBody> {
        let reg = AgentRegistry::load(&self.paths.agents_file()).map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
        *self.agents.lock() = reg;
        Ok(())
    }

    pub fn policy_check(&self, agent_id: Option<&str>, spec: &ExecSpec) -> Result<PolicyEvaluation, ErrorBody> {
        let _ = self.reload_agents();
        let agent = match agent_id {
            Some(id) => self.agents.lock().get(id).map(|a| a.info()).ok_or_else(|| err(ErrorCode::NotFound, format!("no agent {id}")))?,
            None => {
                let mut a = termquorum_agents::registry::AgentRecord::new("policy-check", "custom");
                a.environments = EnvironmentClass::ALL.to_vec();
                a.info()
            }
        };
        Ok(evaluate(&self.policy(), &agent, Subject::Exec(spec)).result)
    }

    fn details(spec: &ExecSpec, eval: &Evaluation, source: &str) -> RequestDetails {
        RequestDetails {
            target: spec.target.clone(),
            executable: spec.executable.clone(),
            args: termquorum_privacy::redact_args(&spec.args).0,
            cwd: eval.resolved_cwd.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
            source: source.to_string(),
        }
    }

    pub fn agent_run(self: &Arc<Self>, agent_id: &str, token: &str, spec: ExecSpec) -> Result<JobInfo, ErrorBody> {
        let _ = self.reload_agents();
        let agent = match self.agents.lock().authenticate(agent_id, token) {
            Ok(a) => a.info(),
            Err(e) => {
                self.audit_quiet(EventDraft::new("agent.auth_failed").agent(agent_id).evidence("reason", e.to_string()));
                return Err(err(ErrorCode::Unauthorized, "agent id or token not accepted"));
            }
        };
        if spec.target != "local" {
            return Err(err(ErrorCode::Denied, "TermQuorum 0.1.1 runs agent commands on the local machine only"));
        }
        let eval = evaluate(&self.policy(), &agent, Subject::Exec(&spec));
        let r = eval.result.clone();
        let job_id = uuid::Uuid::new_v4().to_string();
        let mut info = JobInfo {
            id: job_id.clone(),
            agent_id: agent.id.clone(),
            spec: redact_spec(&spec),
            status: JobStatus::Pending,
            evaluation: r.clone(),
            approval_id: None,
            created_at: now(),
            finished_at: None,
            exit_code: None,
            output: String::new(),
            output_truncated: false,
        };
        match r.decision {
            Decision::Allow => info.status = JobStatus::Running,
            Decision::RequireApproval | Decision::RequireIndependentReview => {
                let ap = self.approvals.lock().create(&eval, Self::details(&spec, &eval, "job"), &self.policy().approval, Timestamp::now());
                info.approval_id = Some(ap.id.clone());
                info.status = JobStatus::WaitingForApproval;
            }
            Decision::Deny | Decision::RequireSandboxExecution => {
                info.status = JobStatus::Denied;
                info.finished_at = Some(now());
            }
        }
        // The decision is recorded before anything runs; if the audit log
        // cannot be written, nothing runs.
        self.audit(
            EventDraft::new("agent.exec_requested")
                .agent(&agent.id)
                .command(&r.normalized)
                .cwd(eval.resolved_cwd.as_ref().map(|p| p.display().to_string()).unwrap_or_default())
                .decision(r.decision.as_str())
                .risk(r.risk.as_str())
                .policy_version(&r.policy_version)
                .evidence("job_id", job_id.clone())
                .evidence("request_id", r.request_id.clone())
                .evidence("request_digest", r.request_digest.clone())
                .evidence("reasons", r.reasons.clone())
                .evidence("ambiguous", r.ambiguous)
                .evidence("approval_id", info.approval_id.clone()),
        )
        .map_err(|e| err(ErrorCode::Internal, format!("audit log unavailable, command refused: {e}")))?;
        if let Some(a) = &info.approval_id {
            self.audit_quiet(
                EventDraft::new("approval.created").agent(&agent.id).evidence("approval_id", a.clone()).evidence("job_id", job_id.clone()),
            );
            self.emit(Event::ApprovalsChanged);
        }
        let start = info.status == JobStatus::Running;
        let resolved_cwd = eval.resolved_cwd.clone();
        self.jobs.lock().insert(job_id.clone(), JobEntry { info: info.clone(), cancel: Arc::new(Notify::new()) });
        self.emit(Event::JobsChanged);
        if start {
            self.start_job(&job_id, spec, resolved_cwd, agent.max_runtime_secs);
        } else if info.status == JobStatus::WaitingForApproval {
            self.pending_specs.lock().insert(job_id.clone(), spec);
        }
        Ok(info)
    }

    fn start_job(self: &Arc<Self>, job_id: &str, spec: ExecSpec, cwd: Option<PathBuf>, max_runtime: u64) {
        let cancel = {
            let mut jobs = self.jobs.lock();
            let Some(j) = jobs.get_mut(job_id) else { return };
            j.info.status = JobStatus::Running;
            j.cancel.clone()
        };
        self.emit(Event::JobsChanged);
        let me = self.clone();
        let job_id = job_id.to_string();
        tokio::spawn(async move {
            let timeout = spec.timeout_secs.unwrap_or(max_runtime).min(max_runtime).max(1);
            let limits =
                termquorum_agents::ExecLimits { timeout: Duration::from_secs(timeout), max_output_bytes: me.settings.job_output_bytes };
            let cwd = cwd.unwrap_or_else(std::env::temp_dir);
            let result = termquorum_agents::run(&spec.executable, &spec.args, &cwd, &spec.env, &limits, cancel).await;
            let (status, exit, output, truncated, evidence) = match result {
                Ok(o) => {
                    let st = if o.cancelled {
                        JobStatus::Cancelled
                    } else if o.timed_out {
                        JobStatus::TimedOut
                    } else if o.success {
                        JobStatus::Completed
                    } else {
                        JobStatus::Failed
                    };
                    let ev = serde_json::json!({
                        "resolved_path": o.resolved_path.display().to_string(),
                        "duration_ms": o.duration_ms as u64,
                        "output_sha256": hex::encode(Sha256::digest(o.output.as_bytes())),
                        "output_truncated": o.output_truncated,
                    });
                    (st, o.exit_code, o.output, o.output_truncated, ev)
                }
                Err(e) => (JobStatus::Failed, None, e.to_string(), false, serde_json::json!({ "error": e.to_string() })),
            };
            let agent_id = {
                let mut jobs = me.jobs.lock();
                let Some(j) = jobs.get_mut(&job_id) else { return };
                j.info.status = status;
                j.info.exit_code = exit;
                j.info.output = output;
                j.info.output_truncated = truncated;
                j.info.finished_at = Some(now());
                j.info.agent_id.clone()
            };
            let mut d = EventDraft::new("agent.exec_finished")
                .agent(&agent_id)
                .exit_status(exit.map(i64::from).unwrap_or(-1))
                .evidence("job_id", job_id.clone())
                .evidence("status", format!("{status:?}"));
            if let serde_json::Value::Object(m) = evidence {
                for (k, v) in m {
                    d = d.evidence(&k, v);
                }
            }
            me.audit_quiet(d);
            me.emit(Event::JobsChanged);
        });
    }

    pub fn list_jobs(&self) -> Vec<JobInfo> {
        let mut v: Vec<JobInfo> = self.jobs.lock().values().map(|j| j.info.clone()).collect();
        v.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        v
    }

    pub fn job(&self, id: &str) -> Result<JobInfo, ErrorBody> {
        self.jobs.lock().get(id).map(|j| j.info.clone()).ok_or_else(|| err(ErrorCode::NotFound, format!("no job {id}")))
    }

    pub fn cancel_job(&self, id: &str) -> Result<JobInfo, ErrorBody> {
        let mut jobs = self.jobs.lock();
        let j = jobs.get_mut(id).ok_or_else(|| err(ErrorCode::NotFound, format!("no job {id}")))?;
        match j.info.status {
            JobStatus::Running => j.cancel.notify_one(),
            JobStatus::Pending | JobStatus::WaitingForApproval => {
                j.info.status = JobStatus::Cancelled;
                j.info.finished_at = Some(now());
            }
            _ => return Err(err(ErrorCode::InvalidRequest, "job has already finished")),
        }
        let info = j.info.clone();
        drop(jobs);
        self.audit_quiet(EventDraft::new("agent.exec_cancel_requested").agent(&info.agent_id).evidence("job_id", id));
        self.emit(Event::JobsChanged);
        Ok(info)
    }

    fn hook_binding(agent_id: &str, env: EnvironmentClass, cwd: &str, policy_version: &str, command: &str) -> String {
        let mut h = Sha256::new();
        for part in [agent_id, env.as_str(), cwd, policy_version, command] {
            h.update(part.as_bytes());
            h.update([0u8]);
        }
        hex::encode(h.finalize())
    }

    pub fn hook_check(&self, check: HookCheck) -> Result<HookVerdict, ErrorBody> {
        let _ = self.reload_agents();
        let agent = match &check.agent_token {
            Some(t) => match self.agents.lock().authenticate_hook(&check.agent_kind, t) {
                Ok(a) => a.info(),
                Err(e) => {
                    self.audit_quiet(
                        EventDraft::new("agent.auth_failed")
                            .evidence("agent_kind", check.agent_kind.clone())
                            .evidence("reason", e.to_string()),
                    );
                    return Err(err(ErrorCode::Unauthorized, "agent token not accepted"));
                }
            },
            None => unregistered_hook_agent(&check.agent_kind),
        };
        let eval = evaluate(
            &self.policy(),
            &agent,
            Subject::Shell { command: &check.command, cwd: check.cwd.as_deref(), environment: check.environment },
        );
        let mut r = eval.result.clone();
        let cwd = eval.resolved_cwd.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
        let binding = Self::hook_binding(&agent.id, check.environment, &cwd, &r.policy_version, &check.command);
        let mut approval_id = None;
        let mut used_approval = None;
        if r.decision.needs_approval() {
            let candidates: Vec<String> =
                self.hook_bindings.lock().iter().filter(|(_, (b, _))| *b == binding).map(|(id, _)| id.clone()).collect();
            let mut book = self.approvals.lock();
            for id in candidates {
                let Some(a) = book.get(&id).cloned() else { continue };
                match a.status {
                    ApprovalStatus::Approved => {
                        if book.consume(&id, &a.request_digest, Timestamp::now()).is_ok() {
                            used_approval = Some(id);
                            break;
                        }
                    }
                    ApprovalStatus::Pending => approval_id = Some(id),
                    _ => {}
                }
            }
            drop(book);
            if let Some(id) = &used_approval {
                r.decision = Decision::Allow;
                r.reasons.push(format!("approved in approval {id}"));
                approval_id = None;
                self.hook_bindings.lock().remove(id);
            } else if approval_id.is_none() {
                let details = RequestDetails {
                    target: "local".into(),
                    executable: eval.analysis.segments.first().map(|s| s.executable.clone()).unwrap_or_default(),
                    args: Vec::new(),
                    cwd: cwd.clone(),
                    source: "hook".into(),
                };
                let ap = self.approvals.lock().create(&eval, details, &self.policy().approval, Timestamp::now());
                self.hook_bindings.lock().insert(ap.id.clone(), (binding, check.session_id.clone()));
                if let Some(sid) = &check.session_id
                    && let Ok(s) = self.session(sid)
                {
                    let ch = s.waiting_for(&ap.id);
                    self.apply(sid, ch);
                }
                approval_id = Some(ap.id);
                self.emit(Event::ApprovalsChanged);
            }
        }
        self.audit(
            EventDraft::new("hook.check")
                .agent(&agent.id)
                .command(&r.normalized)
                .cwd(cwd)
                .decision(r.decision.as_str())
                .risk(r.risk.as_str())
                .policy_version(&r.policy_version)
                .evidence("agent_kind", check.agent_kind.clone())
                .evidence("environment", check.environment.as_str())
                .evidence("session_id", check.session_id.clone())
                .evidence("request_digest", r.request_digest.clone())
                .evidence("reasons", r.reasons.clone())
                .evidence("approval_id", approval_id.clone())
                .evidence("used_approval", used_approval.clone()),
        )
        .map_err(|e| err(ErrorCode::Internal, format!("audit log unavailable, command blocked: {e}")))?;
        if used_approval.is_some() {
            self.emit(Event::ApprovalsChanged);
        }
        Ok(HookVerdict { evaluation: r, approval_id })
    }

    pub fn list_approvals(&self) -> Vec<ApprovalInfo> {
        self.approvals.lock().list()
    }

    pub fn approval(&self, id: &str) -> Result<ApprovalInfo, ErrorBody> {
        self.approvals.lock().get(id).cloned().ok_or_else(|| err(ErrorCode::NotFound, format!("no approval {id}")))
    }

    pub fn submit_vote(self: &Arc<Self>, vote: SignedVote) -> Result<ApprovalInfo, ErrorBody> {
        // Pick up reviewers added with the CLI since the daemon started.
        let path = self.paths.config_dir.join("reviewers.toml");
        if let Ok(r) = ReviewerRegistry::load(&path) {
            *self.reviewers.lock() = r;
        }
        let reviewers = self.reviewers.lock().clone();
        let result = self.approvals.lock().vote(&vote, &reviewers, Timestamp::now());
        let info = match result {
            Ok(i) => i,
            Err(e) => {
                self.audit_quiet(
                    EventDraft::new("approval.vote_rejected")
                        .evidence("approval_id", vote.approval_id.clone())
                        .evidence("reviewer", vote.reviewer.clone())
                        .evidence("reason", e.to_string()),
                );
                let code = match e {
                    ApprovalError::NotFound(_) => ErrorCode::NotFound,
                    ApprovalError::UnknownReviewer(_) | ApprovalError::BadSignature(_) => ErrorCode::Unauthorized,
                    _ => ErrorCode::InvalidRequest,
                };
                return Err(err(code, e.to_string()));
            }
        };
        let counted = info.votes.iter().find(|v| v.reviewer == vote.reviewer).map(|v| v.counted).unwrap_or(false);
        self.audit_quiet(
            EventDraft::new("approval.vote")
                .agent(&info.agent_id)
                .command(&info.command_display)
                .decision(info.decision.as_str())
                .policy_version(&info.policy_version)
                .evidence("approval_id", info.id.clone())
                .evidence("reviewer", vote.reviewer.clone())
                .evidence("vote", vote.decision.as_str())
                .evidence("counted", counted)
                .evidence("signature", vote.signature_hex.clone())
                .evidence("status_after", format!("{:?}", info.status)),
        );
        self.emit(Event::ApprovalsChanged);
        self.settle(&info);
        Ok(info)
    }

    /// Act on an approval that reached a final state.
    fn settle(self: &Arc<Self>, info: &ApprovalInfo) {
        if info.status == ApprovalStatus::Pending {
            return;
        }
        if let Some((_, Some(sid))) = self.hook_bindings.lock().get(&info.id).cloned()
            && let Ok(s) = self.session(&sid)
        {
            let ch = s.approval_settled(&info.id);
            self.apply(&sid, ch);
        }
        if info.source != "job" {
            if info.status != ApprovalStatus::Approved {
                self.hook_bindings.lock().remove(&info.id);
            }
            return;
        }
        let job = self.jobs.lock().values().find(|j| j.info.approval_id.as_deref() == Some(&info.id)).map(|j| j.info.clone());
        let Some(job) = job else { return };
        if job.status != JobStatus::WaitingForApproval {
            return;
        }
        match info.status {
            ApprovalStatus::Approved => {
                // Bind to the exact request and policy that were approved.
                if info.policy_version != self.policy().version {
                    self.finish_job_unrun(&job.id, JobStatus::Expired, "policy changed after approval");
                    return;
                }
                match self.approvals.lock().consume(&info.id, &job.evaluation.request_digest, Timestamp::now()) {
                    Ok(_) => {}
                    Err(e) => {
                        self.finish_job_unrun(&job.id, JobStatus::Denied, &e.to_string());
                        return;
                    }
                }
                self.audit_quiet(
                    EventDraft::new("approval.consumed")
                        .agent(&job.agent_id)
                        .evidence("approval_id", info.id.clone())
                        .evidence("job_id", job.id.clone()),
                );
                let agent_max = self.agents.lock().get(&job.agent_id).map(|a| a.max_runtime_secs).unwrap_or(60);
                let Some(spec) = self.unredacted_spec(&job.id) else { return };
                let cwd = if info.cwd.is_empty() { None } else { Some(PathBuf::from(&info.cwd)) };
                self.start_job(&job.id, spec, cwd, agent_max);
            }
            ApprovalStatus::Rejected => self.finish_job_unrun(&job.id, JobStatus::Denied, "rejected by a reviewer"),
            ApprovalStatus::Expired => self.finish_job_unrun(&job.id, JobStatus::Expired, "approval expired"),
            _ => {}
        }
    }

    fn finish_job_unrun(&self, job_id: &str, status: JobStatus, why: &str) {
        self.pending_specs.lock().remove(job_id);
        if let Some(j) = self.jobs.lock().get_mut(job_id) {
            j.info.status = status;
            j.info.finished_at = Some(now());
            j.info.output = why.to_string();
        }
        self.audit_quiet(
            EventDraft::new("agent.exec_not_run")
                .evidence("job_id", job_id)
                .evidence("status", format!("{status:?}"))
                .evidence("reason", why),
        );
        self.emit(Event::JobsChanged);
    }

    /// Periodic housekeeping: idle detection and approval expiry.
    pub fn tick(self: &Arc<Self>) {
        let sessions: Vec<Arc<Session>> = self.sessions.lock().values().cloned().collect();
        for s in sessions {
            let ch = s.tick();
            self.apply(&s.id(), ch);
        }
        let expired = self.approvals.lock().expire(Timestamp::now());
        for id in expired {
            self.audit_quiet(EventDraft::new("approval.expired").evidence("approval_id", id.clone()));
            if let Ok(info) = self.approval(&id) {
                self.settle(&info);
            }
            self.emit(Event::ApprovalsChanged);
        }
        self.approvals.lock().prune(Timestamp::now(), jiff::SignedDuration::from_hours(24));
    }

    // ----- audit ----------------------------------------------------------

    pub fn audit_tail(&self, limit: usize) -> Result<Vec<termquorum_audit::AuditEvent>, ErrorBody> {
        self.audit.lock().tail(limit.clamp(1, 10_000)).map_err(|e| err(ErrorCode::Internal, e.to_string()))
    }

    pub fn audit_export(&self, path: &str) -> Result<termquorum_audit::Bundle, ErrorBody> {
        let p = Path::new(path);
        if !p.is_absolute() {
            return Err(err(ErrorCode::InvalidRequest, "export path must be absolute"));
        }
        let bundle = self.audit.lock().export(p).map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
        self.audit_quiet(
            EventDraft::new("audit.exported")
                .evidence("path", path)
                .evidence("head_hash", bundle.head_hash.clone())
                .evidence("events", bundle.event_count),
        );
        Ok(bundle)
    }

    pub fn audit_verify(&self) -> Result<termquorum_audit::VerifyReport, ErrorBody> {
        let (path, key) = {
            let a = self.audit.lock();
            (a.path().to_path_buf(), a.public_key_hex())
        };
        termquorum_audit::verify_path(&path, Some(&key)).map_err(|e| err(ErrorCode::Internal, e.to_string()))
    }

    /// The original (unredacted) spec of a waiting job. Kept only in memory.
    fn unredacted_spec(&self, job_id: &str) -> Option<ExecSpec> {
        self.pending_specs.lock().remove(job_id)
    }
}

fn redact_spec(spec: &ExecSpec) -> ExecSpec {
    let mut s = spec.clone();
    s.args = termquorum_privacy::redact_args(&s.args).0;
    s.env = s.env.iter().map(|(k, _)| (k.clone(), termquorum_privacy::REDACTED.to_string())).collect();
    s
}
