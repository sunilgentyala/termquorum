//! `termquorum`: the TermQuorum command line client.
//!
//! Most commands talk to the per-user daemon (`termquorumd`). A few work
//! offline: `audit verify <bundle>`, `policy check`, `policy validate`,
//! `replay`, `version` and the parts of `doctor` that do not need the daemon.
//!
//! Exit codes are listed in [`exit`] and in `docs/CLI.md`.

mod attach;
mod hook;
mod output;
mod replay;
mod script;
mod workflow;

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, anyhow};
use clap::{Args, Parser, Subcommand};
use termquorum_protocol::client::ClientError;
use termquorum_protocol::*;

use output::{Out, print_json, short, table};

/// Process exit codes.
pub mod exit {
    pub const OK: i32 = 0;
    pub const ERROR: i32 = 1;
    /// Command line usage error (clap uses 2).
    pub const USAGE: i32 = 2;
    pub const DAEMON_UNAVAILABLE: i32 = 3;
    /// Refused by policy, by a reviewer, or authentication failed.
    pub const DENIED: i32 = 4;
    pub const APPROVAL_REQUIRED: i32 = 5;
    pub const NOT_FOUND: i32 = 6;
    pub const VERIFY_FAILED: i32 = 7;
    pub const HOST_KEY: i32 = 8;
    /// `session wait` ran out of time.
    pub const TIMEOUT: i32 = 9;
}

/// An error that carries its exit code.
#[derive(Debug)]
pub struct CliError {
    pub code: i32,
    pub message: String,
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

pub fn fail(code: i32, message: impl Into<String>) -> anyhow::Error {
    CliError { code, message: message.into() }.into()
}

/// Convert a client error into a CLI error with the right exit code.
pub fn rpc_err(e: ClientError) -> anyhow::Error {
    let code = match &e {
        ClientError::Connect(_) | ClientError::Token(_) | ClientError::Closed => exit::DAEMON_UNAVAILABLE,
        ClientError::Remote(b) => match b.code {
            ErrorCode::Unauthorized | ErrorCode::Denied => exit::DENIED,
            ErrorCode::NotFound => exit::NOT_FOUND,
            ErrorCode::HostKeyUnknown | ErrorCode::HostKeyMismatch => exit::HOST_KEY,
            ErrorCode::InvalidRequest | ErrorCode::Limit => exit::USAGE,
            ErrorCode::Internal => exit::ERROR,
        },
        _ => exit::ERROR,
    };
    fail(code, e.to_string())
}

pub type Result<T> = anyhow::Result<T>;

#[derive(Parser)]
#[command(name = "termquorum", version, about = "TermQuorum: one terminal, many agents, trusted execution", propagate_version = true)]
struct Cli {
    /// Print machine-readable JSON instead of text.
    #[arg(long, global = true)]
    json: bool,
    /// Use this directory instead of the platform default (same as TERMQUORUM_HOME).
    #[arg(long, global = true, env = "TERMQUORUM_HOME")]
    home: Option<PathBuf>,
    /// Do not start the daemon automatically.
    #[arg(long, global = true)]
    no_autostart: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print version information.
    Version,
    /// Check the installation and print paths, daemon state and what was found.
    Doctor,
    /// Start, stop or check the daemon.
    #[command(subcommand)]
    Daemon(DaemonCmd),
    /// List the shell profiles found on this machine.
    Profiles,
    /// Terminal sessions.
    #[command(subcommand)]
    Session(SessionCmd),
    /// SSH host profiles and connections.
    #[command(subcommand)]
    Host(HostCmd),
    /// Registered agents and agent jobs.
    #[command(subcommand)]
    Agent(AgentCmd),
    /// Multi-step agent workflows (a dependency graph of agent jobs).
    #[command(subcommand)]
    Workflow(WorkflowCmd),
    /// QuorumGuard policy.
    #[command(subcommand)]
    Policy(PolicyCmd),
    /// Pending and past approvals; approve or reject with your reviewer key.
    #[command(subcommand)]
    Approval(ApprovalCmd),
    /// Reviewer keys and the reviewer registry.
    #[command(subcommand)]
    Reviewer(ReviewerCmd),
    /// The signed, hash-chained audit log.
    #[command(subcommand)]
    Audit(AuditCmd),
    /// Pre-execution hook for an AI coding agent (reads the hook JSON on stdin).
    Hook {
        /// claude-code, codex or gemini-cli
        kind: String,
    },
    /// Replay a session recording (asciicast v2) in this terminal.
    Replay(replay::ReplayArgs),
    /// Print daemon events (session state, approvals, jobs, audit) as they happen.
    Events {
        /// Stop after this many events.
        #[arg(long)]
        count: Option<usize>,
    },
}

#[derive(Subcommand)]
enum DaemonCmd {
    /// Start the daemon in the background.
    Start {
        /// Then start every session saved as restorable.
        #[arg(long)]
        restore: bool,
    },
    /// Ask the daemon to stop. Running sessions end with it.
    Stop,
    /// Print the daemon's status.
    Status,
}

#[derive(Subcommand)]
enum SessionCmd {
    /// List sessions.
    List,
    /// Create a session from a shell profile or a command.
    Create(CreateArgs),
    /// Attach this terminal to a session. Press Ctrl+] to detach.
    Attach { id: String },
    /// Detach every client from a session. The session keeps running.
    Detach { id: String },
    /// Stop a session's process.
    Stop { id: String },
    /// Rename a session.
    Rename { id: String, name: String },
    /// Remove a finished session from the list.
    Remove { id: String },
    /// List session recordings.
    Recordings,
    /// Type text into a session (from the argument, or stdin if none).
    Send {
        id: String,
        text: Option<String>,
        /// Press Enter after the text.
        #[arg(long)]
        submit: bool,
    },
    /// Press named keys in a session, such as enter, tab, up or ctrl+c.
    SendKey {
        id: String,
        #[arg(required = true)]
        keys: Vec<String>,
    },
    /// Print a session's screen and scrollback as plain text.
    Capture {
        id: String,
        /// Print the bytes as received, with terminal control sequences.
        #[arg(long)]
        raw: bool,
        /// Only the last N lines.
        #[arg(long)]
        lines: Option<usize>,
    },
    /// Start saved restorable sessions again, as new processes (all if no names).
    Restore { names: Vec<String> },
    /// List sessions saved as restorable.
    Restorable,
    /// Stop saving a session as restorable.
    Forget { name: String },
    /// Wait until a session ends (exit code is the session's), or until text appears.
    Wait {
        id: String,
        /// Wait for this text in the session's output instead of for its end.
        #[arg(long = "for-text")]
        for_text: Option<String>,
        /// Give up after this many seconds (exit code 9).
        #[arg(long)]
        timeout: Option<f64>,
    },
}

#[derive(Args)]
struct CreateArgs {
    /// Shell profile id (see `termquorum profiles`). Defaults to the platform default shell.
    #[arg(long)]
    profile: Option<String>,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    cwd: Option<PathBuf>,
    /// Environment class: development, testing, staging, production or restricted.
    #[arg(long, default_value = "development")]
    env: EnvironmentClass,
    /// Record redacted output for `termquorum replay`.
    #[arg(long)]
    record: bool,
    /// Attach after creating.
    #[arg(long, short)]
    attach: bool,
    /// Save how the session was started so `session restore` can start it
    /// again after the daemon restarts (as a new process).
    #[arg(long)]
    restorable: bool,
    /// Program and arguments to run instead of a profile.
    #[arg(last = true)]
    command: Vec<String>,
}

#[derive(Subcommand)]
enum HostCmd {
    List,
    /// Add an SSH host profile.
    Add(HostAddArgs),
    Remove {
        name: String,
    },
    /// Show the host key the server presents, without logging in.
    Scan {
        name: String,
    },
    /// Trust the host key after you confirm its fingerprint.
    Trust {
        name: String,
        /// The SHA256 fingerprint you verified out of band. Without it you are asked to confirm.
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// Open an SSH session (and attach unless --detached).
    Connect {
        name: String,
        #[arg(long)]
        detached: bool,
        /// Save the connection so `session restore` can open it again.
        #[arg(long)]
        restorable: bool,
    },
    /// Store this host's password or key passphrase in the OS credential store.
    SetSecret {
        name: String,
        /// password or key-passphrase
        #[arg(value_parser = ["password", "key-passphrase"])]
        kind: String,
    },
    /// Delete this host's stored secrets.
    ClearSecrets {
        name: String,
    },
}

#[derive(Args)]
struct HostAddArgs {
    name: String,
    #[arg(long)]
    hostname: String,
    #[arg(long)]
    user: String,
    #[arg(long, default_value_t = 22)]
    port: u16,
    /// agent, key or password
    #[arg(long, default_value = "agent", value_parser = ["agent", "key", "password"])]
    auth: String,
    /// Private key path for --auth key.
    #[arg(long)]
    key: Option<String>,
    #[arg(long, default_value = "development")]
    env: EnvironmentClass,
    #[arg(long)]
    group: Option<String>,
    #[arg(long = "tag")]
    tags: Vec<String>,
    #[arg(long)]
    favorite: bool,
    #[arg(long)]
    description: Option<String>,
}

#[derive(Subcommand)]
enum AgentCmd {
    List,
    /// Register an agent. Its token is printed once.
    Add(AgentAddArgs),
    Remove {
        id: String,
    },
    /// Issue a new token and invalidate the old one.
    RotateToken {
        id: String,
    },
    /// Run one command as an agent, through QuorumGuard.
    Run(AgentRunArgs),
    /// Show a job.
    Status {
        job: String,
    },
    /// Cancel a job.
    Cancel {
        job: String,
    },
    /// List jobs.
    Jobs,
}

#[derive(Args)]
struct AgentAddArgs {
    id: String,
    /// claude-code, codex, gemini-cli, ollama, mcp or custom
    #[arg(long)]
    kind: String,
    #[arg(long)]
    name: Option<String>,
    /// Environment classes the agent may act in (repeatable).
    #[arg(long = "env", default_values = ["development", "testing"])]
    envs: Vec<EnvironmentClass>,
    /// Only these executables (repeatable). Empty means any not denied.
    #[arg(long = "allow")]
    allow: Vec<String>,
    #[arg(long = "deny")]
    deny: Vec<String>,
    #[arg(long, default_value_t = 600)]
    max_runtime: u64,
    /// Every command needs approval.
    #[arg(long)]
    require_approval: bool,
    /// Working directories must be inside this directory.
    #[arg(long)]
    workspace: Option<PathBuf>,
}

#[derive(Args)]
struct AgentRunArgs {
    agent: String,
    /// Environment variable that holds the agent token.
    #[arg(long, default_value = "TERMQUORUM_AGENT_TOKEN")]
    token_env: String,
    #[arg(long, default_value = "development")]
    env: EnvironmentClass,
    #[arg(long)]
    cwd: Option<PathBuf>,
    #[arg(long)]
    timeout: Option<u64>,
    /// Return as soon as the job is accepted.
    #[arg(long)]
    no_wait: bool,
    /// Executable and arguments. No shell is used.
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

#[derive(Subcommand)]
enum WorkflowCmd {
    /// Check a workflow file without running it.
    Validate { file: PathBuf },
    /// Run a workflow file.
    Run { file: PathBuf },
    /// Show a workflow run.
    Status { run: String },
    /// List workflow runs.
    List,
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Evaluate a command offline, without running it or recording it.
    Check(PolicyCheckArgs),
    /// Show the active policy file and version.
    Show,
    /// Write the default policy to the config directory for editing.
    Init,
    /// Check a policy file for errors.
    Validate { file: PathBuf },
    /// Show the machine's managed policy (set by an administrator). Needs no
    /// daemon. Exits 1 when the file is not trusted or not valid.
    Managed,
}

#[derive(Args)]
struct PolicyCheckArgs {
    /// Evaluate as this registered agent (default: an agent allowed everywhere).
    #[arg(long)]
    agent: Option<String>,
    #[arg(long, default_value = "development")]
    env: EnvironmentClass,
    #[arg(long)]
    cwd: Option<PathBuf>,
    /// Treat the command as one shell string instead of an argument vector.
    #[arg(long)]
    shell: bool,
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

#[derive(Subcommand)]
enum ApprovalCmd {
    List,
    Show { id: String },
    Approve(VoteArgs),
    Reject(VoteArgs),
}

#[derive(Args)]
struct VoteArgs {
    id: String,
    /// Reviewer name in reviewers.toml.
    #[arg(long, default_value = "local-user")]
    reviewer: String,
    /// Reviewer private key file (default: your reviewer key).
    #[arg(long)]
    key: Option<PathBuf>,
    /// Do not ask for confirmation.
    #[arg(long)]
    yes: bool,
}

#[derive(Subcommand)]
enum ReviewerCmd {
    /// Show your reviewer public key.
    Show,
    List,
    /// Register a reviewer public key.
    Add {
        name: String,
        #[arg(long)]
        public_key: String,
        #[arg(long, default_value = "human", value_parser = ["human", "agent"])]
        kind: String,
        #[arg(long = "role")]
        roles: Vec<String>,
    },
    Remove {
        name: String,
    },
    /// Create a new reviewer key file (for a second reviewer) and print its public key.
    Keygen {
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Show recent audit events.
    Tail {
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
    },
    /// Export the log as a signed bundle.
    Export { path: PathBuf },
    /// Verify a bundle or log file offline, or the live log when no path is given.
    Verify {
        path: Option<PathBuf>,
        /// Expected audit public key (hex). Without it the key inside the bundle is used.
        #[arg(long)]
        public_key: Option<String>,
    },
}

pub struct Ctx {
    pub paths: Paths,
    /// The --home given on the command line, passed on to a daemon we start.
    pub home: Option<PathBuf>,
    pub out: Out,
    pub autostart: bool,
}

impl Ctx {
    /// Connect to the daemon, starting it first if allowed.
    pub async fn client(&self) -> Result<(Client, tokio::sync::mpsc::UnboundedReceiver<Event>)> {
        match Client::connect(&self.paths, "cli").await {
            Ok(c) => Ok(c),
            Err(ClientError::Connect(_)) | Err(ClientError::Token(_)) if self.autostart => {
                start_daemon(&self.paths, self.home.as_deref())?;
                eprintln!("started the TermQuorum daemon");
                for _ in 0..50 {
                    if let Ok(c) = Client::connect(&self.paths, "cli").await {
                        return Ok(c);
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(fail(exit::DAEMON_UNAVAILABLE, "the daemon did not come up; run `termquorumd` in a terminal to see why"))
            }
            Err(e) => Err(rpc_err(e)),
        }
    }
}

fn daemon_binary() -> Result<PathBuf> {
    let name = format!("termquorumd{}", std::env::consts::EXE_SUFFIX);
    if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)) {
        let p = dir.join(&name);
        if p.is_file() {
            return Ok(p);
        }
    }
    termquorum_terminal_core::profiles::find_in_path(&name)
        .ok_or_else(|| fail(exit::DAEMON_UNAVAILABLE, format!("cannot find {name} next to termquorum or on PATH")))
}

fn start_daemon(paths: &Paths, home: Option<&Path>) -> Result<()> {
    let bin = daemon_binary()?;
    paths.ensure()?;
    let log = std::fs::OpenOptions::new().create(true).append(true).open(paths.log_dir().join("termquorumd.log"))?;
    let mut cmd = std::process::Command::new(bin);
    if let Some(h) = home {
        cmd.arg("--home").arg(h);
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
    #[cfg(windows)]
    let _guard = win_handles::NoInherit::std_handles();
    cmd.spawn().context("start termquorumd")?;
    Ok(())
}

#[cfg(windows)]
mod win_handles {
    //! Rust starts Windows processes with handle inheritance on, so the daemon
    //! inherited this process's standard handles when they were inheritable
    //! pipes. `termquorum daemon start | Out-Null` then waited for the pipe to
    //! close, which only happened when the daemon stopped. The standard
    //! handles are made non-inheritable while the daemon is started, then
    //! restored.
    use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation};
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};

    pub struct NoInherit(Vec<HANDLE>);

    impl NoInherit {
        pub fn std_handles() -> Self {
            let mut changed = Vec::new();
            for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                // SAFETY: GetStdHandle returns a handle owned by this process or
                // null/invalid; the flag calls only change its inherit bit.
                unsafe {
                    let h = GetStdHandle(which);
                    if h.is_null() || h == INVALID_HANDLE_VALUE {
                        continue;
                    }
                    let mut flags = 0u32;
                    if GetHandleInformation(h, &mut flags) != 0
                        && flags & HANDLE_FLAG_INHERIT != 0
                        && SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) != 0
                    {
                        changed.push(h);
                    }
                }
            }
            Self(changed)
        }
    }

    impl Drop for NoInherit {
        fn drop(&mut self) {
            for &h in &self.0 {
                // SAFETY: restores the inherit bit this guard cleared.
                unsafe {
                    SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
                }
            }
        }
    }
}

/// Find a session by full id or unique prefix.
async fn resolve_session(c: &Client, id: &str) -> Result<SessionInfo> {
    let list: Vec<SessionInfo> = c.call(Request::ListSessions).await.map_err(rpc_err)?;
    let hits: Vec<SessionInfo> = list.into_iter().filter(|s| s.id.starts_with(id) || s.name == id).collect();
    match hits.len() {
        1 => Ok(hits.into_iter().next().unwrap()),
        0 => Err(fail(exit::NOT_FOUND, format!("no session matches {id}"))),
        n => Err(fail(exit::USAGE, format!("{n} sessions match {id}; use more of the id"))),
    }
}

fn main() {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { exit::USAGE } else { exit::OK };
            let _ = e.print();
            std::process::exit(code);
        }
    };
    // The hook must never start a daemon or prompt; it fails closed.
    if let Command::Hook { kind } = &cli.command {
        let paths = cli.home.clone().map(Paths::under).or_else(|| Paths::resolve().ok());
        std::process::exit(hook::run(kind, paths));
    }
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime");
    let json = cli.json;
    let code = rt.block_on(async move {
        match run(cli).await {
            Ok(code) => code,
            Err(e) => {
                let code = e.downcast_ref::<CliError>().map(|c| c.code).unwrap_or(exit::ERROR);
                if json {
                    print_json(&serde_json::json!({ "error": format!("{e:#}"), "exit_code": code }));
                } else {
                    eprintln!("termquorum: {e:#}");
                }
                code
            }
        }
    });
    std::process::exit(code);
}

async fn run(cli: Cli) -> Result<i32> {
    let paths = match &cli.home {
        Some(h) => Paths::under(h.clone()),
        None => Paths::resolve()?,
    };
    let ctx = Ctx { paths, home: cli.home.clone(), out: Out { json: cli.json }, autostart: !cli.no_autostart };
    match cli.command {
        Command::Version => {
            let v = serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "protocol": PROTOCOL_VERSION,
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
            });
            if ctx.out.json {
                print_json(&v);
            } else {
                println!(
                    "termquorum {} (protocol {}, {} {})",
                    env!("CARGO_PKG_VERSION"),
                    PROTOCOL_VERSION,
                    std::env::consts::OS,
                    std::env::consts::ARCH
                );
            }
            Ok(exit::OK)
        }
        Command::Doctor => doctor(&ctx).await,
        Command::Daemon(c) => daemon_cmd(&ctx, c).await,
        Command::Profiles => {
            let profiles = termquorum_terminal_core::discover_profiles();
            if ctx.out.json {
                print_json(&profiles);
            } else {
                table(&["ID", "NAME", "PROGRAM"], profiles.iter().map(|p| vec![p.id.clone(), p.name.clone(), p.program.clone()]).collect());
            }
            Ok(exit::OK)
        }
        Command::Session(c) => session_cmd(&ctx, c).await,
        Command::Host(c) => host_cmd(&ctx, c).await,
        Command::Agent(c) => agent_cmd(&ctx, c).await,
        Command::Workflow(c) => workflow::run_cmd(&ctx, c).await,
        Command::Policy(c) => policy_cmd(&ctx, c),
        Command::Approval(c) => approval_cmd(&ctx, c).await,
        Command::Reviewer(c) => reviewer_cmd(&ctx, c),
        Command::Audit(c) => audit_cmd(&ctx, c).await,
        Command::Hook { .. } => unreachable!("handled before the runtime starts"),
        Command::Replay(a) => replay::run(&a),
        Command::Events { count } => {
            let (_c, rx) = ctx.client().await?;
            script::events(rx, ctx.out.json, count).await
        }
    }
}

async fn doctor(ctx: &Ctx) -> Result<i32> {
    let p = &ctx.paths;
    let daemon = match Client::connect(p, "cli-doctor").await {
        Ok((c, _)) => c.call::<DaemonStatus>(Request::Status).await.ok(),
        Err(_) => None,
    };
    let policy_file = p.policy_file();
    let policy = if policy_file.exists() {
        termquorum_quorumguard::Policy::load(&policy_file).map(|pl| pl.version).map_err(|e| format!("{e:#}"))
    } else {
        Ok(termquorum_quorumguard::Policy::default_policy().version + " (built-in default)")
    };
    let profiles = termquorum_terminal_core::discover_profiles();
    #[cfg(unix)]
    let ssh_agent = std::env::var_os("SSH_AUTH_SOCK").map(|s| Path::new(&s).exists()).unwrap_or(false);
    #[cfg(windows)]
    let ssh_agent = Path::new(r"\\.\pipe\openssh-ssh-agent").exists();
    let report = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "platform": format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
        "paths": {
            "config": p.config_dir, "data": p.data_dir, "runtime": p.runtime_dir,
            "policy": policy_file, "agents": p.agents_file(), "hosts": p.hosts_file(),
            "audit": p.audit_dir(), "recordings": p.recordings_dir(), "logs": p.log_dir(),
        },
        "daemon": daemon,
        "daemon_binary": daemon_binary().ok(),
        "policy": match &policy { Ok(v) => serde_json::json!({"ok": true, "version": v}), Err(e) => serde_json::json!({"ok": false, "error": e}) },
        "reviewer_key": p.reviewer_key_file().exists(),
        "profiles": profiles.iter().map(|x| &x.id).collect::<Vec<_>>(),
        "ssh_agent_available": ssh_agent,
        "credential_backend": termquorum_credentials::OsStore.backend_name(),
    });
    if ctx.out.json {
        print_json(&report);
    } else {
        println!("termquorum {} on {} {}", env!("CARGO_PKG_VERSION"), std::env::consts::OS, std::env::consts::ARCH);
        println!("config dir     {}", p.config_dir.display());
        println!("data dir       {}", p.data_dir.display());
        match &daemon {
            Some(s) => println!(
                "daemon         running, pid {}, {} sessions, {} pending approvals, {} audit events",
                s.pid, s.sessions, s.pending_approvals, s.audit_events
            ),
            None => println!("daemon         not running (start it with `termquorum daemon start`)"),
        }
        match daemon_binary() {
            Ok(b) => println!("daemon binary  {}", b.display()),
            Err(e) => println!("daemon binary  {e}"),
        }
        match &policy {
            Ok(v) => println!("policy         {v}"),
            Err(e) => println!("policy         ERROR {e}"),
        }
        println!("reviewer key   {}", if p.reviewer_key_file().exists() { "present" } else { "not created yet (the daemon creates it)" });
        println!("shells         {}", profiles.iter().map(|x| x.id.as_str()).collect::<Vec<_>>().join(", "));
        println!("ssh agent      {}", if ssh_agent { "available" } else { "not found" });
        println!("credentials    {}", termquorum_credentials::OsStore.backend_name());
    }
    Ok(if policy.is_ok() { exit::OK } else { exit::ERROR })
}

use termquorum_credentials::SecretStore;

async fn daemon_cmd(ctx: &Ctx, c: DaemonCmd) -> Result<i32> {
    match c {
        DaemonCmd::Start { restore } => {
            let client = if let Ok((client, _)) = Client::connect(&ctx.paths, "cli").await {
                if !restore {
                    ctx.out.message("the daemon is already running");
                    return Ok(exit::OK);
                }
                client
            } else {
                let c = Ctx { paths: ctx.paths.clone(), home: ctx.home.clone(), out: Out { json: ctx.out.json }, autostart: true };
                let (client, _) = c.client().await?;
                let st: DaemonStatus = client.call(Request::Status).await.map_err(rpc_err)?;
                if !restore {
                    ctx.out.value(&st, || format!("daemon started, pid {}", st.pid));
                    return Ok(exit::OK);
                }
                eprintln!("daemon started, pid {}", st.pid);
                client
            };
            restore_sessions(ctx, &client, Vec::new()).await
        }
        DaemonCmd::Stop => {
            let (client, _) = Client::connect(&ctx.paths, "cli").await.map_err(rpc_err)?;
            let _: serde_json::Value = client.call(Request::Shutdown).await.map_err(rpc_err)?;
            ctx.out.message("the daemon is stopping");
            Ok(exit::OK)
        }
        DaemonCmd::Status => {
            let (client, _) = Client::connect(&ctx.paths, "cli").await.map_err(rpc_err)?;
            let st: DaemonStatus = client.call(Request::Status).await.map_err(rpc_err)?;
            ctx.out.value(&st, || {
                format!(
                    "version {}\npid {}\nstarted {}\nsessions {}\npending approvals {}\naudit events {}\npolicy {}\naudit key {}",
                    st.version,
                    st.pid,
                    st.started_at,
                    st.sessions,
                    st.pending_approvals,
                    st.audit_events,
                    st.policy_version,
                    st.audit_public_key
                )
            });
            Ok(exit::OK)
        }
    }
}

fn session_rows(list: &[SessionInfo]) -> Vec<Vec<String>> {
    list.iter()
        .map(|s| {
            let kind = match &s.kind {
                SessionKind::Local { profile_id } => profile_id.clone(),
                SessionKind::Ssh { host } => format!("ssh:{host}"),
            };
            let state = match s.exit_code {
                Some(c) => format!("{:?} ({c})", s.state),
                None => format!("{:?}", s.state),
            };
            vec![
                short(&s.id),
                s.name.clone(),
                state,
                kind,
                s.environment.as_str().into(),
                s.attached_clients.to_string(),
                s.created_at.clone(),
            ]
        })
        .collect()
}

async fn session_cmd(ctx: &Ctx, cmd: SessionCmd) -> Result<i32> {
    if let SessionCmd::Recordings = cmd {
        let dir = ctx.paths.recordings_dir();
        let mut files: Vec<(String, u64)> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                if e.path().extension().is_some_and(|x| x == "cast") {
                    files.push((e.path().display().to_string(), e.metadata().map(|m| m.len()).unwrap_or(0)));
                }
            }
        }
        files.sort();
        if ctx.out.json {
            print_json(&files.iter().map(|(p, n)| serde_json::json!({"path": p, "bytes": n})).collect::<Vec<_>>());
        } else {
            table(&["RECORDING", "BYTES"], files.iter().map(|(p, n)| vec![p.clone(), n.to_string()]).collect());
        }
        return Ok(exit::OK);
    }
    let (c, events) = ctx.client().await?;
    match cmd {
        SessionCmd::List => {
            let list: Vec<SessionInfo> = c.call(Request::ListSessions).await.map_err(rpc_err)?;
            if ctx.out.json {
                print_json(&list);
            } else {
                table(&["ID", "NAME", "STATE", "KIND", "ENV", "CLIENTS", "CREATED"], session_rows(&list));
            }
        }
        SessionCmd::Create(a) => {
            let (cols, rows) = crossterm::terminal::size().unwrap_or((120, 32));
            let cwd = match a.cwd {
                Some(p) => Some(std::path::absolute(&p)?.display().to_string()),
                None => None,
            };
            let info: SessionInfo = c
                .call(Request::CreateSession(CreateSession {
                    profile_id: a.profile,
                    command: (!a.command.is_empty()).then_some(a.command),
                    name: a.name,
                    cwd,
                    cols,
                    rows,
                    environment: a.env,
                    record: a.record,
                    restorable: a.restorable,
                }))
                .await
                .map_err(rpc_err)?;
            if a.attach && !ctx.out.json {
                return attach::attach(&c, events, &info.id).await;
            }
            ctx.out.value(&info, || format!("created session {} ({})", info.id, info.name));
        }
        SessionCmd::Attach { id } => {
            let s = resolve_session(&c, &id).await?;
            return attach::attach(&c, events, &s.id).await;
        }
        SessionCmd::Detach { id } => {
            let s = resolve_session(&c, &id).await?;
            let _: serde_json::Value = c.call(Request::DetachAll { session_id: s.id.clone() }).await.map_err(rpc_err)?;
            ctx.out.message(&format!("detached all clients from {}; it keeps running", s.name));
        }
        SessionCmd::Stop { id } => {
            let s = resolve_session(&c, &id).await?;
            let _: serde_json::Value = c.call(Request::Stop { session_id: s.id.clone() }).await.map_err(rpc_err)?;
            ctx.out.message(&format!("stop sent to {}", s.name));
        }
        SessionCmd::Rename { id, name } => {
            let s = resolve_session(&c, &id).await?;
            let _: serde_json::Value = c.call(Request::Rename { session_id: s.id.clone(), name: name.clone() }).await.map_err(rpc_err)?;
            ctx.out.message(&format!("renamed to {name}"));
        }
        SessionCmd::Remove { id } => {
            let s = resolve_session(&c, &id).await?;
            let _: serde_json::Value = c.call(Request::Remove { session_id: s.id.clone() }).await.map_err(rpc_err)?;
            ctx.out.message(&format!("removed {}", s.name));
        }
        SessionCmd::Send { id, text, submit } => {
            let s = resolve_session(&c, &id).await?;
            return script::send(&c, &s, text, submit).await;
        }
        SessionCmd::SendKey { id, keys } => {
            let s = resolve_session(&c, &id).await?;
            return script::send_keys(&c, &s, &keys).await;
        }
        SessionCmd::Capture { id, raw, lines } => {
            let s = resolve_session(&c, &id).await?;
            return script::capture(&c, &s, raw, lines, ctx.out.json).await;
        }
        SessionCmd::Wait { id, for_text, timeout } => {
            let s = resolve_session(&c, &id).await?;
            return script::wait(&c, events, &s, for_text, timeout, ctx.out.json).await;
        }
        SessionCmd::Restore { names } => return restore_sessions(ctx, &c, names).await,
        SessionCmd::Restorable => {
            let list: Vec<RestorableSession> = c.call(Request::ListRestorable).await.map_err(rpc_err)?;
            if ctx.out.json {
                print_json(&list);
            } else {
                table(
                    &["NAME", "STARTS", "ENV", "SAVED"],
                    list.iter()
                        .map(|r| {
                            let what = match (&r.host, &r.command, &r.profile_id) {
                                (Some(h), _, _) => format!("ssh:{h}"),
                                (None, Some(cmd), _) => cmd.join(" "),
                                (None, None, Some(p)) => format!("profile:{p}"),
                                _ => "default shell".into(),
                            };
                            vec![r.name.clone(), what, r.environment.as_str().into(), r.saved_at.clone()]
                        })
                        .collect(),
                );
            }
        }
        SessionCmd::Forget { name } => {
            let _: serde_json::Value = c.call(Request::Forget { name: name.clone() }).await.map_err(rpc_err)?;
            ctx.out.message(&format!("{name} will not be restored"));
        }
        SessionCmd::Recordings => unreachable!(),
    }
    Ok(exit::OK)
}

async fn restore_sessions(ctx: &Ctx, c: &Client, names: Vec<String>) -> Result<i32> {
    let r: RestoreResult = c.call(Request::Restore { names }).await.map_err(rpc_err)?;
    if ctx.out.json {
        print_json(&r);
    } else {
        if r.restored.is_empty() && r.skipped.is_empty() && r.failed.is_empty() {
            println!("no sessions are saved as restorable");
        }
        for s in &r.restored {
            println!("restored {} as a new process (session {})", s.name, short(&s.id));
        }
        for n in &r.skipped {
            println!("{n} is already running");
        }
        for (n, why) in &r.failed {
            eprintln!("could not restore {n}: {why}");
        }
    }
    Ok(if r.failed.is_empty() { exit::OK } else { exit::ERROR })
}

fn confirm(question: &str) -> Result<bool> {
    use std::io::{BufRead, IsTerminal, Write};
    if !std::io::stdin().is_terminal() {
        return Err(fail(exit::USAGE, "confirmation needed but stdin is not a terminal; pass the value explicitly"));
    }
    eprint!("{question} [y/N] ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

async fn host_cmd(ctx: &Ctx, cmd: HostCmd) -> Result<i32> {
    use termquorum_credentials::{OsStore, host_key_passphrase_account, host_password_account};
    match cmd {
        HostCmd::SetSecret { name, kind } => {
            let secret = rpassword::prompt_password(format!("{kind} for {name}: "))?;
            if secret.is_empty() {
                return Err(fail(exit::USAGE, "empty secret not stored"));
            }
            let account = if kind == "password" { host_password_account(&name) } else { host_key_passphrase_account(&name) };
            OsStore.set(&account, &secret).map_err(|e| anyhow!("{e}"))?;
            ctx.out.message(&format!("stored the {kind} for {name} in {}", OsStore.backend_name()));
            return Ok(exit::OK);
        }
        HostCmd::ClearSecrets { name } => {
            let _ = OsStore.delete(&host_password_account(&name));
            let _ = OsStore.delete(&host_key_passphrase_account(&name));
            ctx.out.message(&format!("removed stored secrets for {name}"));
            return Ok(exit::OK);
        }
        _ => {}
    }
    let (c, events) = ctx.client().await?;
    match cmd {
        HostCmd::List => {
            let hosts: Vec<HostProfile> = c.call(Request::ListHosts).await.map_err(rpc_err)?;
            if ctx.out.json {
                print_json(&hosts);
            } else {
                table(
                    &["NAME", "TARGET", "AUTH", "ENV", "GROUP", "TAGS"],
                    hosts
                        .iter()
                        .map(|h| {
                            let auth = match &h.auth {
                                HostAuth::Agent => "agent".to_string(),
                                HostAuth::Key { path } => format!("key {path}"),
                                HostAuth::Password => "password".to_string(),
                            };
                            vec![
                                format!("{}{}", if h.favorite { "* " } else { "" }, h.name),
                                format!("{}@{}:{}", h.user, h.hostname, h.port),
                                auth,
                                h.environment.as_str().into(),
                                h.group.clone().unwrap_or_default(),
                                h.tags.join(","),
                            ]
                        })
                        .collect(),
                );
            }
        }
        HostCmd::Add(a) => {
            let auth = match a.auth.as_str() {
                "agent" => HostAuth::Agent,
                "password" => HostAuth::Password,
                _ => HostAuth::Key { path: a.key.ok_or_else(|| fail(exit::USAGE, "--auth key needs --key PATH"))? },
            };
            let host = HostProfile {
                name: a.name.clone(),
                hostname: a.hostname,
                port: a.port,
                user: a.user,
                auth,
                environment: a.env,
                group: a.group,
                tags: a.tags,
                favorite: a.favorite,
                description: a.description,
            };
            let _: serde_json::Value = c.call(Request::AddHost { host }).await.map_err(rpc_err)?;
            ctx.out.message(&format!("added {}; next, check its host key with `termquorum host trust {}`", a.name, a.name));
        }
        HostCmd::Remove { name } => {
            let _: serde_json::Value = c.call(Request::RemoveHost { name: name.clone() }).await.map_err(rpc_err)?;
            ctx.out.message(&format!("removed {name}"));
        }
        HostCmd::Scan { name } => {
            let k: HostKeyInfo = c.call(Request::ScanHostKey { name }).await.map_err(rpc_err)?;
            ctx.out.value(&k, || format!("{} presents {} {}", k.host, k.algorithm, k.fingerprint_sha256));
        }
        HostCmd::Trust { name, fingerprint } => {
            let fp = match fingerprint {
                Some(f) => f,
                None => {
                    let k: HostKeyInfo = c.call(Request::ScanHostKey { name: name.clone() }).await.map_err(rpc_err)?;
                    eprintln!("{} presents this {} key:\n  {}", k.host, k.algorithm, k.fingerprint_sha256);
                    eprintln!("Compare it with the fingerprint from the server's administrator or console before trusting it.");
                    if !confirm("Trust this key?")? {
                        return Err(fail(exit::DENIED, "not trusted"));
                    }
                    k.fingerprint_sha256
                }
            };
            let k: HostKeyInfo = c.call(Request::TrustHostKey { name, fingerprint_sha256: fp }).await.map_err(rpc_err)?;
            ctx.out.value(&k, || format!("trusted {} {} for {}", k.algorithm, k.fingerprint_sha256, k.host));
        }
        HostCmd::Connect { name, detached, restorable } => {
            let (cols, rows) = crossterm::terminal::size().unwrap_or((120, 32));
            let r: std::result::Result<SessionInfo, ClientError> =
                c.call(Request::ConnectHost { name: name.clone(), cols, rows, restorable }).await;
            let info = match r {
                Ok(i) => i,
                Err(e) if e.code() == Some(ErrorCode::HostKeyUnknown) => {
                    return Err(fail(exit::HOST_KEY, format!("{e}\nCheck and trust the key first: termquorum host trust {name}")));
                }
                Err(e) => return Err(rpc_err(e)),
            };
            if detached || ctx.out.json {
                ctx.out.value(&info, || format!("connected, session {}", info.id));
            } else {
                return attach::attach(&c, events, &info.id).await;
            }
        }
        HostCmd::SetSecret { .. } | HostCmd::ClearSecrets { .. } => unreachable!(),
    }
    Ok(exit::OK)
}

fn job_exit(j: &JobInfo) -> i32 {
    match j.status {
        JobStatus::Completed => exit::OK,
        JobStatus::Denied => exit::DENIED,
        JobStatus::WaitingForApproval => exit::APPROVAL_REQUIRED,
        JobStatus::Failed => j.exit_code.filter(|c| *c > 0 && *c < 256).unwrap_or(exit::ERROR),
        _ => exit::ERROR,
    }
}

fn job_text(j: &JobInfo) -> String {
    let mut s = format!(
        "job {} {:?}: {} {} ({}, risk {})",
        short(&j.id),
        j.status,
        j.spec.executable,
        j.spec.args.join(" "),
        j.evaluation.decision.as_str(),
        j.evaluation.risk.as_str()
    );
    for r in &j.evaluation.reasons {
        s.push_str(&format!("\n  reason: {r}"));
    }
    if let Some(a) = &j.approval_id
        && j.status == JobStatus::WaitingForApproval
    {
        s.push_str(&format!("\n  waiting for approval {a}: termquorum approval show {a}"));
    }
    if let Some(c) = j.exit_code {
        s.push_str(&format!("\n  exit code {c}"));
    }
    if !j.output.is_empty() {
        s.push_str("\n--- output (redacted) ---\n");
        s.push_str(j.output.trim_end());
        if j.output_truncated {
            s.push_str("\n[output truncated]");
        }
    }
    s
}

async fn agent_cmd(ctx: &Ctx, cmd: AgentCmd) -> Result<i32> {
    use termquorum_agents::registry::{AgentRecord, AgentRegistry};
    let reg_path = ctx.paths.agents_file();
    let load = || AgentRegistry::load(&reg_path).map_err(|e| anyhow!("{e}"));
    match cmd {
        AgentCmd::Add(a) => {
            ctx.paths.ensure()?;
            let mut reg = load()?;
            let mut rec = AgentRecord::new(&a.id, &a.kind);
            rec.display_name = a.name.unwrap_or_else(|| a.id.clone());
            rec.environments = a.envs;
            rec.allowed_executables = a.allow;
            rec.denied_executables = a.deny;
            rec.max_runtime_secs = a.max_runtime;
            rec.require_approval = a.require_approval;
            rec.workspace = match a.workspace {
                Some(w) => Some(std::path::absolute(&w)?.display().to_string()),
                None => None,
            };
            let token = reg.add(rec).map_err(|e| fail(exit::USAGE, e.to_string()))?;
            reg.save(&reg_path).map_err(|e| anyhow!("{e}"))?;
            if ctx.out.json {
                print_json(&serde_json::json!({ "id": a.id, "token": token }));
            } else {
                println!("registered agent {}", a.id);
                println!("token (shown once; store it where only this agent can read it):\n{token}");
            }
            return Ok(exit::OK);
        }
        AgentCmd::Remove { id } => {
            let mut reg = load()?;
            reg.remove(&id).map_err(|e| fail(exit::NOT_FOUND, e.to_string()))?;
            reg.save(&reg_path).map_err(|e| anyhow!("{e}"))?;
            ctx.out.message(&format!("removed agent {id}"));
            return Ok(exit::OK);
        }
        AgentCmd::RotateToken { id } => {
            let mut reg = load()?;
            let token = reg.rotate_token(&id).map_err(|e| fail(exit::NOT_FOUND, e.to_string()))?;
            reg.save(&reg_path).map_err(|e| anyhow!("{e}"))?;
            if ctx.out.json {
                print_json(&serde_json::json!({ "id": id, "token": token }));
            } else {
                println!("new token for {id} (the old one no longer works):\n{token}");
            }
            return Ok(exit::OK);
        }
        _ => {}
    }
    let (c, _events) = ctx.client().await?;
    match cmd {
        AgentCmd::List => {
            let list: Vec<AgentInfo> = c.call(Request::ListAgents).await.map_err(rpc_err)?;
            if ctx.out.json {
                print_json(&list);
            } else {
                table(
                    &["ID", "KIND", "ENVIRONMENTS", "ALLOWED", "APPROVAL", "ENABLED"],
                    list.iter()
                        .map(|a| {
                            vec![
                                a.id.clone(),
                                a.kind.clone(),
                                a.environments.iter().map(|e| e.as_str()).collect::<Vec<_>>().join(","),
                                if a.allowed_executables.is_empty() { "any".into() } else { a.allowed_executables.join(",") },
                                if a.require_approval { "always".into() } else { "by policy".into() },
                                a.enabled.to_string(),
                            ]
                        })
                        .collect(),
                );
            }
            Ok(exit::OK)
        }
        AgentCmd::Run(a) => {
            let token = std::env::var(&a.token_env).map_err(|_| fail(exit::USAGE, format!("set {} to the agent's token", a.token_env)))?;
            let cwd = match a.cwd {
                Some(p) => std::path::absolute(&p)?,
                None => std::env::current_dir()?,
            };
            let spec = ExecSpec {
                executable: a.command[0].clone(),
                args: a.command[1..].to_vec(),
                cwd: Some(cwd.display().to_string()),
                target: "local".into(),
                environment: a.env,
                env: Vec::new(),
                timeout_secs: a.timeout,
            };
            let mut job: JobInfo = c.call(Request::AgentRun { agent_id: a.agent, agent_token: token, spec }).await.map_err(rpc_err)?;
            if !a.no_wait {
                let mut told = false;
                while !job.status.is_finished() {
                    if job.status == JobStatus::WaitingForApproval && !told && !ctx.out.json {
                        eprintln!(
                            "waiting for approval {}; approve it with `termquorum approval approve {}`",
                            job.approval_id.clone().unwrap_or_default(),
                            job.approval_id.clone().unwrap_or_default()
                        );
                        told = true;
                    }
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    job = c.call(Request::JobStatus { job_id: job.id.clone() }).await.map_err(rpc_err)?;
                }
            }
            ctx.out.value(&job, || job_text(&job));
            Ok(job_exit(&job))
        }
        AgentCmd::Status { job } => {
            let j: JobInfo = c.call(Request::JobStatus { job_id: resolve_job(&c, &job).await? }).await.map_err(rpc_err)?;
            ctx.out.value(&j, || job_text(&j));
            Ok(exit::OK)
        }
        AgentCmd::Cancel { job } => {
            let j: JobInfo = c.call(Request::CancelJob { job_id: resolve_job(&c, &job).await? }).await.map_err(rpc_err)?;
            ctx.out.value(&j, || format!("cancel sent to job {}", short(&j.id)));
            Ok(exit::OK)
        }
        AgentCmd::Jobs => {
            let list: Vec<JobInfo> = c.call(Request::ListJobs).await.map_err(rpc_err)?;
            if ctx.out.json {
                print_json(&list);
            } else {
                table(
                    &["JOB", "AGENT", "STATUS", "DECISION", "COMMAND", "CREATED"],
                    list.iter()
                        .map(|j| {
                            vec![
                                short(&j.id),
                                j.agent_id.clone(),
                                format!("{:?}", j.status),
                                j.evaluation.decision.as_str().into(),
                                j.evaluation.normalized.clone(),
                                j.created_at.clone(),
                            ]
                        })
                        .collect(),
                );
            }
            Ok(exit::OK)
        }
        AgentCmd::Add(_) | AgentCmd::Remove { .. } | AgentCmd::RotateToken { .. } => unreachable!(),
    }
}

async fn resolve_job(c: &Client, id: &str) -> Result<String> {
    let list: Vec<JobInfo> = c.call(Request::ListJobs).await.map_err(rpc_err)?;
    let hits: Vec<&JobInfo> = list.iter().filter(|j| j.id.starts_with(id)).collect();
    match hits.len() {
        1 => Ok(hits[0].id.clone()),
        0 => Err(fail(exit::NOT_FOUND, format!("no job matches {id}"))),
        n => Err(fail(exit::USAGE, format!("{n} jobs match {id}"))),
    }
}

fn load_policy(paths: &Paths) -> Result<termquorum_quorumguard::Policy> {
    let f = paths.policy_file();
    let p = if f.exists() {
        termquorum_quorumguard::Policy::load(&f).with_context(|| format!("policy {}", f.display()))?
    } else {
        termquorum_quorumguard::Policy::default_policy()
    };
    Ok(p.with_managed(termquorum_quorumguard::ManagedPolicy::load_system()))
}

fn policy_cmd(ctx: &Ctx, cmd: PolicyCmd) -> Result<i32> {
    use termquorum_quorumguard::{Policy, Subject, evaluate};
    match cmd {
        PolicyCmd::Check(a) => {
            let policy = load_policy(&ctx.paths)?;
            let agent = match &a.agent {
                Some(id) => termquorum_agents::registry::AgentRegistry::load(&ctx.paths.agents_file())
                    .map_err(|e| anyhow!("{e}"))?
                    .get(id)
                    .map(|r| r.info())
                    .ok_or_else(|| fail(exit::NOT_FOUND, format!("no agent {id}")))?,
                None => {
                    let mut r = termquorum_agents::registry::AgentRecord::new("policy-check", "custom");
                    r.environments = EnvironmentClass::ALL.to_vec();
                    r.info()
                }
            };
            let cwd = match &a.cwd {
                Some(p) => std::path::absolute(p)?,
                None => std::env::current_dir()?,
            };
            let cwd_s = cwd.display().to_string();
            let eval = if a.shell {
                let line = a.command.join(" ");
                evaluate(&policy, &agent, Subject::Shell { command: &line, cwd: Some(&cwd_s), environment: a.env })
            } else {
                let spec = ExecSpec {
                    executable: a.command[0].clone(),
                    args: a.command[1..].to_vec(),
                    cwd: Some(cwd_s.clone()),
                    target: "local".into(),
                    environment: a.env,
                    env: Vec::new(),
                    timeout_secs: None,
                };
                evaluate(&policy, &agent, Subject::Exec(&spec))
            };
            let r = &eval.result;
            ctx.out.value(r, || {
                let mut s =
                    format!("{} (risk {}) under policy {}\n  {}", r.decision.as_str(), r.risk.as_str(), r.policy_version, r.normalized);
                for reason in &r.reasons {
                    s.push_str(&format!("\n  reason: {reason}"));
                }
                if r.ambiguous {
                    s.push_str("\n  note: the command uses shell features that cannot be fully analyzed");
                }
                s
            });
            Ok(match r.decision {
                Decision::Allow => exit::OK,
                Decision::RequireApproval | Decision::RequireIndependentReview => exit::APPROVAL_REQUIRED,
                Decision::Deny | Decision::RequireSandboxExecution => exit::DENIED,
            })
        }
        PolicyCmd::Show => {
            let f = ctx.paths.policy_file();
            let p = load_policy(&ctx.paths)?;
            let v = serde_json::json!({ "file": f, "file_exists": f.exists(), "version": p.version });
            ctx.out.value(&v, || {
                if f.exists() {
                    format!("policy {} from {}", p.version, f.display())
                } else {
                    format!("built-in default policy {} (create {} with `termquorum policy init` to customize)", p.version, f.display())
                }
            });
            Ok(exit::OK)
        }
        PolicyCmd::Managed => {
            let path = termquorum_quorumguard::ManagedPolicy::system_path();
            let m = termquorum_quorumguard::ManagedPolicy::load_system();
            let locked = m.as_ref().is_some_and(|m| m.is_lockdown());
            let v = serde_json::json!({ "path": path, "present": m.is_some(), "policy": m });
            ctx.out.value(&v, || match &m {
                None => format!(
                    "no managed policy ({} does not exist); only your own policy applies",
                    path.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "no machine-wide path".into())
                ),
                Some(m) => match m.lockdown_reason() {
                    Some(r) => format!("LOCKDOWN: {r}"),
                    None => {
                        let mins: Vec<String> =
                            m.minimum_decision.iter().map(|(e, d)| format!("{}={}", e.as_str(), d.as_str())).collect();
                        format!(
                            "managed policy {} from {}\n  managed by:        {}\n  agents:            {}\n  ssh:               {}\n  record sessions:   {}\n  minimum decision:  {}\n  blocked programs:  {}",
                            m.fingerprint,
                            m.path.display(),
                            m.managed_by,
                            if m.allow_agents { "allowed" } else { "turned off" },
                            if m.allow_ssh { "allowed" } else { "turned off" },
                            if m.record_sessions { "always" } else { "when asked" },
                            if mins.is_empty() { "none".into() } else { mins.join(", ") },
                            if m.deny_executables.is_empty() { "none".into() } else { m.deny_executables.join(", ") },
                        )
                    }
                },
            });
            Ok(if locked { exit::ERROR } else { exit::OK })
        }
        PolicyCmd::Init => {
            let f = ctx.paths.policy_file();
            if f.exists() {
                return Err(fail(exit::USAGE, format!("{} already exists", f.display())));
            }
            ctx.paths.ensure()?;
            termquorum_protocol::paths::write_private_file(&f, termquorum_quorumguard::DEFAULT_POLICY.as_bytes())?;
            ctx.out.message(&format!("wrote {}; restart the daemon to load changes", f.display()));
            Ok(exit::OK)
        }
        PolicyCmd::Validate { file } => match Policy::load(&file) {
            Ok(p) => {
                ctx.out.value(&serde_json::json!({"ok": true, "version": p.version}), || format!("ok, version {}", p.version));
                Ok(exit::OK)
            }
            Err(e) => Err(fail(exit::ERROR, format!("{e:#}"))),
        },
    }
}

fn approval_text(a: &ApprovalInfo) -> String {
    let mut s = format!(
        "approval {}\n  status    {:?}\n  agent     {}\n  command   {}\n  cwd       {}\n  target    {} ({})\n  decision  {} (risk {})\n  strategy  {}\n  policy    {}\n  expires   {}",
        a.id,
        a.status,
        a.agent_id,
        a.command_display,
        a.cwd,
        a.target,
        a.environment.as_str(),
        a.decision.as_str(),
        a.risk.as_str(),
        a.strategy,
        a.policy_version,
        a.expires_at
    );
    for r in &a.reasons {
        s.push_str(&format!("\n  reason    {r}"));
    }
    for v in &a.votes {
        s.push_str(&format!(
            "\n  vote      {} ({}) {} at {}{}",
            v.reviewer,
            v.reviewer_kind,
            v.decision.as_str(),
            v.issued_at,
            if v.counted { "" } else { " (recorded, not counted)" }
        ));
    }
    s
}

async fn approval_cmd(ctx: &Ctx, cmd: ApprovalCmd) -> Result<i32> {
    let (c, _events) = ctx.client().await?;
    match cmd {
        ApprovalCmd::List => {
            let list: Vec<ApprovalInfo> = c.call(Request::ListApprovals).await.map_err(rpc_err)?;
            if ctx.out.json {
                print_json(&list);
            } else {
                table(
                    &["ID", "STATUS", "AGENT", "DECISION", "COMMAND", "EXPIRES"],
                    list.iter()
                        .map(|a| {
                            vec![
                                short(&a.id),
                                format!("{:?}", a.status),
                                a.agent_id.clone(),
                                a.decision.as_str().into(),
                                a.command_display.clone(),
                                a.expires_at.clone(),
                            ]
                        })
                        .collect(),
                );
            }
        }
        ApprovalCmd::Show { id } => {
            let a = get_approval(&c, &id).await?;
            ctx.out.value(&a, || approval_text(&a));
        }
        ApprovalCmd::Approve(v) => return vote(ctx, &c, v, VoteDecision::Approve).await,
        ApprovalCmd::Reject(v) => return vote(ctx, &c, v, VoteDecision::Reject).await,
    }
    Ok(exit::OK)
}

async fn get_approval(c: &Client, id: &str) -> Result<ApprovalInfo> {
    let list: Vec<ApprovalInfo> = c.call(Request::ListApprovals).await.map_err(rpc_err)?;
    let hits: Vec<&ApprovalInfo> = list.iter().filter(|a| a.id.starts_with(id)).collect();
    match hits.len() {
        1 => Ok(hits[0].clone()),
        0 => Err(fail(exit::NOT_FOUND, format!("no approval matches {id}"))),
        n => Err(fail(exit::USAGE, format!("{n} approvals match {id}"))),
    }
}

async fn vote(ctx: &Ctx, c: &Client, v: VoteArgs, decision: VoteDecision) -> Result<i32> {
    let a = get_approval(c, &v.id).await?;
    if a.status != ApprovalStatus::Pending {
        return Err(fail(exit::USAGE, format!("approval {} is {:?}", a.id, a.status)));
    }
    if !v.yes {
        eprintln!("{}", approval_text(&a));
        if !confirm(&format!("{} this request?", if decision == VoteDecision::Approve { "Approve" } else { "Reject" }))? {
            return Err(fail(exit::DENIED, "no vote sent"));
        }
    }
    let key_path = v.key.unwrap_or_else(|| ctx.paths.reviewer_key_file());
    let key = termquorum_quorumguard::ReviewerKey::load(&key_path).with_context(|| format!("reviewer key {}", key_path.display()))?;
    let signed = key.sign_vote(&a.id, &a.request_digest, decision, &v.reviewer, jiff::Timestamp::now());
    let after: ApprovalInfo = c.call(Request::SubmitVote(signed)).await.map_err(rpc_err)?;
    ctx.out.value(&after, || format!("vote recorded; approval {} is now {:?}", short(&after.id), after.status));
    Ok(exit::OK)
}

fn reviewer_cmd(ctx: &Ctx, cmd: ReviewerCmd) -> Result<i32> {
    use termquorum_quorumguard::{ReviewerKey, ReviewerKind, ReviewerRegistry};
    let reg_path = ctx.paths.config_dir.join("reviewers.toml");
    let load = || -> Result<ReviewerRegistry> {
        if reg_path.exists() { ReviewerRegistry::load(&reg_path) } else { Ok(ReviewerRegistry::default()) }
    };
    match cmd {
        ReviewerCmd::Show => {
            let k = ReviewerKey::load(&ctx.paths.reviewer_key_file())
                .with_context(|| "no reviewer key yet; start the daemon once (`termquorum daemon start`) to create it")?;
            let pk = k.public_key_hex();
            ctx.out.value(&serde_json::json!({"public_key": pk, "file": ctx.paths.reviewer_key_file()}), || pk.to_string());
        }
        ReviewerCmd::List => {
            let r = load()?;
            if ctx.out.json {
                print_json(
                    &r.all()
                        .iter()
                        .map(|x| serde_json::json!({"name": x.name, "kind": x.kind.as_str(), "roles": x.roles, "public_key": x.public_key_hex}))
                        .collect::<Vec<_>>(),
                );
            } else {
                table(
                    &["NAME", "KIND", "ROLES", "PUBLIC KEY"],
                    r.all()
                        .iter()
                        .map(|x| vec![x.name.clone(), x.kind.as_str().into(), x.roles.join(","), x.public_key_hex.clone()])
                        .collect(),
                );
            }
        }
        ReviewerCmd::Add { name, public_key, kind, roles } => {
            let mut r = load()?;
            let kind = if kind == "agent" { ReviewerKind::Agent } else { ReviewerKind::Human };
            r.add(&name, &public_key, kind, roles).map_err(|e| fail(exit::USAGE, format!("{e:#}")))?;
            ctx.paths.ensure()?;
            termquorum_protocol::paths::write_private_file(&reg_path, r.to_toml().as_bytes())?;
            ctx.out.message(&format!("registered reviewer {name}"));
        }
        ReviewerCmd::Remove { name } => {
            let r = load()?;
            let mut out = ReviewerRegistry::default();
            let mut found = false;
            for x in r.all() {
                if x.name == name {
                    found = true;
                    continue;
                }
                out.add(&x.name, &x.public_key_hex, x.kind, x.roles.clone())?;
            }
            if !found {
                return Err(fail(exit::NOT_FOUND, format!("no reviewer {name}")));
            }
            termquorum_protocol::paths::write_private_file(&reg_path, out.to_toml().as_bytes())?;
            ctx.out.message(&format!("removed reviewer {name}"));
        }
        ReviewerCmd::Keygen { out } => {
            if out.exists() {
                return Err(fail(exit::USAGE, format!("{} already exists", out.display())));
            }
            let k = ReviewerKey::load_or_create(&out)?;
            let pk = k.public_key_hex();
            ctx.out.value(&serde_json::json!({"public_key": pk, "file": out}), || {
                format!("wrote {}\npublic key {pk}\nregister it with: termquorum reviewer add NAME --public-key {pk}", out.display())
            });
        }
    }
    Ok(exit::OK)
}

async fn audit_cmd(ctx: &Ctx, cmd: AuditCmd) -> Result<i32> {
    match cmd {
        AuditCmd::Verify { path: Some(path), public_key } => {
            let r = termquorum_audit::verify_path(&path, public_key.as_deref())?;
            let ok = r.ok;
            ctx.out.value(&r, || verify_text(&r));
            Ok(if ok { exit::OK } else { exit::VERIFY_FAILED })
        }
        AuditCmd::Verify { path: None, .. } => {
            let (c, _) = ctx.client().await?;
            let r: serde_json::Value = c.call(Request::AuditVerify).await.map_err(rpc_err)?;
            let ok = r["ok"].as_bool().unwrap_or(false);
            if ctx.out.json {
                print_json(&r);
            } else {
                println!(
                    "{}: {} events, head {}",
                    if ok { "verified" } else { "VERIFICATION FAILED" },
                    r["events"],
                    r["head_hash"].as_str().unwrap_or("-")
                );
                if let Some(issues) = r["issues"].as_array() {
                    for i in issues {
                        println!("  record {}: {}", i["index"], i["problem"].as_str().unwrap_or(""));
                    }
                }
            }
            Ok(if ok { exit::OK } else { exit::VERIFY_FAILED })
        }
        AuditCmd::Export { path } => {
            let (c, _) = ctx.client().await?;
            let abs = std::path::absolute(&path)?;
            let b: serde_json::Value = c.call(Request::AuditExport { path: abs.display().to_string() }).await.map_err(rpc_err)?;
            let summary =
                serde_json::json!({ "path": abs, "events": b["event_count"], "head_hash": b["head_hash"], "public_key": b["public_key"] });
            ctx.out.value(&summary, || {
                format!(
                    "exported {} events to {}\nhead hash {}\npublic key {}\nverify with: termquorum audit verify {} --public-key {}",
                    b["event_count"],
                    abs.display(),
                    b["head_hash"].as_str().unwrap_or(""),
                    b["public_key"].as_str().unwrap_or(""),
                    abs.display(),
                    b["public_key"].as_str().unwrap_or("")
                )
            });
            Ok(exit::OK)
        }
        AuditCmd::Tail { limit } => {
            let (c, _) = ctx.client().await?;
            let events: Vec<serde_json::Value> = c.call(Request::AuditTail { limit }).await.map_err(rpc_err)?;
            if ctx.out.json {
                print_json(&events);
            } else {
                table(
                    &["SEQ", "TIME", "KIND", "AGENT", "DECISION", "COMMAND"],
                    events
                        .iter()
                        .map(|e| {
                            let s = |k: &str| e[k].as_str().unwrap_or("").to_string();
                            vec![e["seq"].to_string(), s("timestamp"), s("kind"), s("agent_id"), s("decision"), s("command")]
                        })
                        .collect(),
                );
            }
            Ok(exit::OK)
        }
    }
}

fn verify_text(r: &termquorum_audit::VerifyReport) -> String {
    let mut s = format!(
        "{}: {} events{}\nhead hash {}\nkey {}{}",
        if r.ok { "verified" } else { "VERIFICATION FAILED" },
        r.events,
        match (r.first_seq, r.last_seq) {
            (Some(a), Some(b)) => format!(", seq {a} to {b}"),
            _ => String::new(),
        },
        r.head_hash.as_deref().unwrap_or("-"),
        r.public_key.as_deref().unwrap_or("-"),
        if r.key_pinned { " (pinned)" } else { " (from the bundle; pass --public-key to pin it)" }
    );
    for i in &r.issues {
        s.push_str(&format!("\n  record {}: {}", i.index, i.problem));
    }
    for w in &r.warnings {
        s.push_str(&format!("\n  warning: {w}"));
    }
    s
}
