//! Structured command execution.
//!
//! A command is one executable and an argument list. It never goes through a
//! shell, so arguments are data and cannot add commands, redirections or
//! substitutions. The child gets a small environment built here (not the
//! daemon's or the agent's), plus the variables the request named, which
//! QuorumGuard has already evaluated.
//!
//! On Unix the child leads its own process group, so a timeout or cancel
//! ends the whole group. On Windows the child is placed in a Job Object with
//! `KILL_ON_JOB_CLOSE`; there is a short window between process creation and
//! job assignment in which a child could start a grandchild outside the job.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex, Notify};

/// Variables copied from the daemon's own environment when present. Anything
/// else must be named in the request.
#[cfg(unix)]
const PASS_VARS: &[&str] = &["HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "TZ"];
#[cfg(windows)]
const PASS_VARS: &[&str] = &[
    "SystemRoot",
    "SystemDrive",
    "windir",
    "USERPROFILE",
    "USERNAME",
    "USERDOMAIN",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "APPDATA",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "CommonProgramFiles",
    "TEMP",
    "TMP",
    "PATHEXT",
    "COMSPEC",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
];

#[derive(Debug, Clone)]
pub struct ExecLimits {
    pub timeout: Duration,
    /// Maximum bytes of combined stdout and stderr kept.
    pub max_output_bytes: usize,
}

impl Default for ExecLimits {
    fn default() -> Self {
        Self { timeout: Duration::from_secs(600), max_output_bytes: 256 * 1024 }
    }
}

#[derive(Debug, Clone)]
pub struct ExecOutcome {
    pub resolved_path: PathBuf,
    pub exit_code: Option<i32>,
    pub success: bool,
    pub timed_out: bool,
    pub cancelled: bool,
    /// Combined output with secrets redacted.
    pub output: String,
    pub output_truncated: bool,
    pub duration_ms: u128,
}

#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error("executable {0:?} was not found on the daemon's PATH")]
    NotFound(String),
    #[error("{0:?} is a script; run its interpreter explicitly so the policy can see it")]
    Script(String),
    #[error("working directory {0:?} does not exist")]
    BadCwd(String),
    #[error("could not start {0}: {1}")]
    Spawn(String, std::io::Error),
}

/// Find `exe` the way the daemon will run it. Names with a path separator
/// are taken as paths (relative to `cwd`); bare names are looked up on the
/// daemon's PATH, never on a PATH supplied by the agent.
pub fn resolve_executable(exe: &str, cwd: &Path, path_var: Option<&std::ffi::OsStr>) -> Result<PathBuf, ExecError> {
    let has_sep = exe.contains('/') || (cfg!(windows) && exe.contains('\\'));
    let candidates: Vec<PathBuf> = if has_sep {
        let p = Path::new(exe);
        vec![if p.is_absolute() { p.to_path_buf() } else { cwd.join(p) }]
    } else {
        let Some(path_var) = path_var else { return Err(ExecError::NotFound(exe.to_string())) };
        std::env::split_paths(path_var).filter(|d| d.is_absolute()).map(|d| d.join(exe)).collect()
    };
    for c in candidates {
        if let Some(found) = executable_file(&c) {
            #[cfg(windows)]
            {
                let ext = found.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
                if ext != "exe" && ext != "com" {
                    return Err(ExecError::Script(exe.to_string()));
                }
            }
            return Ok(found);
        }
    }
    Err(ExecError::NotFound(exe.to_string()))
}

#[cfg(unix)]
fn executable_file(p: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let md = std::fs::metadata(p).ok()?;
    (md.is_file() && md.permissions().mode() & 0o111 != 0).then(|| p.to_path_buf())
}

#[cfg(windows)]
fn executable_file(p: &Path) -> Option<PathBuf> {
    if p.extension().is_some() {
        return p.is_file().then(|| p.to_path_buf());
    }
    for ext in ["exe", "com", "cmd", "bat"] {
        let c = p.with_extension(ext);
        if c.is_file() {
            return Some(c);
        }
    }
    None
}

/// Run a structured command. `cancel` ends it early when notified.
pub async fn run(
    exe: &str,
    args: &[String],
    cwd: &Path,
    extra_env: &[(String, String)],
    limits: &ExecLimits,
    cancel: Arc<Notify>,
) -> Result<ExecOutcome, ExecError> {
    if !cwd.is_dir() {
        return Err(ExecError::BadCwd(cwd.display().to_string()));
    }
    let daemon_path = std::env::var_os("PATH");
    let resolved = resolve_executable(exe, cwd, daemon_path.as_deref())?;

    let mut cmd = tokio::process::Command::new(&resolved);
    cmd.args(args).current_dir(cwd).env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    if let Some(p) = &daemon_path {
        cmd.env("PATH", p);
    }
    for name in PASS_VARS {
        if let Some(v) = std::env::var_os(name) {
            cmd.env(name, v);
        }
    }
    cmd.env("TERMQUORUM", "1");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let started = Instant::now();
    let mut child = cmd.spawn().map_err(|e| ExecError::Spawn(resolved.display().to_string(), e))?;
    let pid = child.id();

    #[cfg(windows)]
    let _job = {
        let job = termquorum_terminal_core::windows_job::Job::create_kill_on_close().ok();
        if let (Some(j), Some(pid)) = (&job, pid) {
            if let Err(e) = j.assign_pid(pid) {
                tracing::warn!(error = %e, "could not place job process in a Job Object");
            }
        }
        job
    };

    let buf = Arc::new(Mutex::new(Captured { bytes: Vec::new(), truncated: false, cap: limits.max_output_bytes }));
    let out_task = child.stdout.take().map(|s| tokio::spawn(pump(s, buf.clone())));
    let err_task = child.stderr.take().map(|s| tokio::spawn(pump(s, buf.clone())));

    let mut timed_out = false;
    let mut cancelled = false;
    let status = tokio::select! {
        s = child.wait() => s.ok(),
        _ = tokio::time::sleep(limits.timeout) => { timed_out = true; None }
        _ = cancel.notified() => { cancelled = true; None }
    };
    let status = match status {
        Some(s) => Some(s),
        None => {
            kill_tree(&mut child, pid).await;
            child.wait().await.ok()
        }
    };
    // Output readers end when every holder of the pipes has exited. A
    // detached grandchild could keep them open, so do not wait forever.
    for t in [out_task, err_task].into_iter().flatten() {
        let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
    }
    let captured = buf.lock().await;
    let text = String::from_utf8_lossy(&captured.bytes);
    let redacted = termquorum_privacy::redact(&text).text;
    let exit_code = status.and_then(|s| s.code());
    Ok(ExecOutcome {
        resolved_path: resolved,
        exit_code,
        success: !timed_out && !cancelled && status.map(|s| s.success()).unwrap_or(false),
        timed_out,
        cancelled,
        output: redacted,
        output_truncated: captured.truncated,
        duration_ms: started.elapsed().as_millis(),
    })
}

struct Captured {
    bytes: Vec<u8>,
    truncated: bool,
    cap: usize,
}

async fn pump<R: tokio::io::AsyncRead + Unpin>(mut r: R, buf: Arc<Mutex<Captured>>) {
    let mut chunk = [0u8; 8192];
    loop {
        match r.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut b = buf.lock().await;
                let room = b.cap.saturating_sub(b.bytes.len());
                if n > room {
                    b.truncated = true;
                }
                let take = n.min(room);
                b.bytes.extend_from_slice(&chunk[..take]);
                // Keep reading so the child never blocks on a full pipe.
            }
        }
    }
}

async fn kill_tree(child: &mut tokio::process::Child, pid: Option<u32>) {
    #[cfg(unix)]
    if let Some(pid) = pid {
        // SAFETY: killpg with a pid we created as a group leader; a stale id
        // simply fails with ESRCH.
        unsafe {
            libc::killpg(pid as libc::pid_t, libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    let _ = pid;
    let _ = child.start_kill();
}
