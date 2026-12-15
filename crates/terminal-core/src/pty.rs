//! A real process attached to a pseudoterminal.
//!
//! This wraps `portable-pty`, which uses ConPTY on Windows and the system PTY
//! on Unix. Nothing here simulates terminal output: bytes come from the child
//! process through the PTY master.

use std::io::{Read, Write};
use std::path::PathBuf;

use anyhow::{Context, Result};
use portable_pty::{Child, ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};

/// What to run and how big the terminal starts.
#[derive(Debug, Clone)]
pub struct SpawnSpec {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    /// Extra environment variables. The child inherits the parent environment
    /// otherwise; interactive shells need it to behave normally.
    pub env: Vec<(String, String)>,
    pub cols: u16,
    pub rows: u16,
}

impl SpawnSpec {
    pub fn new(program: impl Into<String>) -> Self {
        Self { program: program.into(), args: Vec::new(), cwd: None, env: Vec::new(), cols: 120, rows: 32 }
    }
}

/// How the process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitInfo {
    pub code: u32,
    pub success: bool,
}

pub struct PtyProcess {
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    reader: Option<Box<dyn Read + Send>>,
    child: Box<dyn Child + Send + Sync>,
    killer: Box<dyn ChildKiller + Send + Sync>,
    pid: Option<u32>,
    #[cfg(windows)]
    _job: Option<crate::windows_job::Job>,
}

impl std::fmt::Debug for PtyProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PtyProcess").field("pid", &self.pid).finish_non_exhaustive()
    }
}

impl PtyProcess {
    pub fn spawn(spec: &SpawnSpec) -> Result<Self> {
        let system = native_pty_system();
        let pair = system
            .openpty(PtySize { rows: spec.rows.max(1), cols: spec.cols.max(1), pixel_width: 0, pixel_height: 0 })
            .context("open pseudoterminal")?;

        let mut cmd = CommandBuilder::new(&spec.program);
        cmd.args(&spec.args);
        if let Some(cwd) = &spec.cwd {
            cmd.cwd(cwd);
        }
        // Advertise a capable terminal to Unix programs. ConPTY ignores TERM.
        if !spec.env.iter().any(|(k, _)| k == "TERM") {
            cmd.env("TERM", "xterm-256color");
        }
        cmd.env("COLORTERM", "truecolor");
        cmd.env("TERMQUORUM", "1");
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }

        let child = pair.slave.spawn_command(cmd).with_context(|| format!("spawn {}", spec.program))?;
        // The slave side must be closed in this process, otherwise reads on the
        // master never see end of file after the child exits.
        drop(pair.slave);

        let pid = child.process_id();
        let killer = child.clone_killer();
        let reader = pair.master.try_clone_reader().context("clone PTY reader")?;
        let writer = pair.master.take_writer().context("take PTY writer")?;

        #[cfg(windows)]
        let job = match pid {
            // Processes the child starts before this assignment are not in the
            // job. This window is short and is documented as a limitation.
            Some(pid) => match crate::windows_job::Job::create_kill_on_close() {
                Ok(job) => match job.assign_pid(pid) {
                    Ok(()) => Some(job),
                    Err(e) => {
                        tracing::warn!(pid, error = %e, "could not assign process to Job Object");
                        None
                    }
                },
                Err(e) => {
                    tracing::warn!(error = %e, "could not create Job Object");
                    None
                }
            },
            None => None,
        };

        Ok(Self {
            master: pair.master,
            writer,
            reader: Some(reader),
            child,
            killer,
            pid,
            #[cfg(windows)]
            _job: job,
        })
    }

    /// The process id of the direct child, when the platform reports one.
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// The blocking reader for PTY output. It can be taken once; callers run
    /// it on a dedicated thread.
    pub fn take_reader(&mut self) -> Option<Box<dyn Read + Send>> {
        self.reader.take()
    }

    pub fn write_all(&mut self, data: &[u8]) -> Result<()> {
        self.writer.write_all(data).context("write to PTY")?;
        self.writer.flush().context("flush PTY")?;
        Ok(())
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        self.master.resize(PtySize { rows: rows.max(1), cols: cols.max(1), pixel_width: 0, pixel_height: 0 }).context("resize PTY")
    }

    pub fn size(&self) -> Option<(u16, u16)> {
        self.master.get_size().ok().map(|s| (s.cols, s.rows))
    }

    /// Non-blocking check for exit.
    pub fn try_wait(&mut self) -> Result<Option<ExitInfo>> {
        Ok(self.child.try_wait().context("poll child")?.map(|s| ExitInfo { code: s.exit_code(), success: s.success() }))
    }

    /// Blocks until the child exits.
    pub fn wait(&mut self) -> Result<ExitInfo> {
        let s = self.child.wait().context("wait for child")?;
        Ok(ExitInfo { code: s.exit_code(), success: s.success() })
    }

    /// Ends the process. On Windows, dropping the Job Object ends the rest of
    /// the process tree as well.
    pub fn kill(&mut self) -> Result<()> {
        match self.killer.kill() {
            Ok(()) => Ok(()),
            // Already gone is fine.
            Err(e) if self.child.try_wait().ok().flatten().is_some() => {
                tracing::debug!(error = %e, "kill after exit");
                Ok(())
            }
            Err(e) => Err(e).context("kill child"),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    fn read_until(rx: &mpsc::Receiver<Vec<u8>>, needle: &str, timeout: Duration) -> String {
        let deadline = Instant::now() + timeout;
        let mut out = Vec::new();
        while Instant::now() < deadline {
            if let Ok(chunk) = rx.recv_timeout(Duration::from_millis(50)) {
                out.extend(chunk);
                if String::from_utf8_lossy(&out).contains(needle) {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn pump(mut p: PtyProcess) -> (PtyProcess, mpsc::Receiver<Vec<u8>>) {
        let mut reader = p.take_reader().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        (p, rx)
    }

    #[test]
    fn real_shell_echo_round_trip() {
        let spec = SpawnSpec::new("/bin/sh");
        let (mut p, rx) = pump(PtyProcess::spawn(&spec).unwrap());
        assert!(p.pid().is_some());
        p.write_all(b"echo tq_$((40+2))_ok\n").unwrap();
        let out = read_until(&rx, "tq_42_ok", Duration::from_secs(10));
        // The shell computed 42, so this is real process output, not an echo of input.
        assert!(out.contains("tq_42_ok"), "output was: {out:?}");
        p.write_all(b"exit 3\n").unwrap();
        let exit = p.wait().unwrap();
        assert_eq!(exit.code, 3);
        assert!(!exit.success);
    }

    #[test]
    fn resize_is_seen_by_child() {
        let spec = SpawnSpec { cols: 80, rows: 24, ..SpawnSpec::new("/bin/sh") };
        let (mut p, rx) = pump(PtyProcess::spawn(&spec).unwrap());
        p.resize(133, 41).unwrap();
        assert_eq!(p.size(), Some((133, 41)));
        p.write_all(b"stty size\n").unwrap();
        let out = read_until(&rx, "41 133", Duration::from_secs(10));
        assert!(out.contains("41 133"), "output was: {out:?}");
        p.kill().unwrap();
    }

    #[test]
    fn kill_ends_process() {
        let spec = SpawnSpec { args: vec!["-c".into(), "sleep 30".into()], ..SpawnSpec::new("/bin/sh") };
        let mut p = PtyProcess::spawn(&spec).unwrap();
        assert!(p.try_wait().unwrap().is_none());
        p.kill().unwrap();
        let exit = p.wait().unwrap();
        assert!(!exit.success);
    }

    #[test]
    fn environment_and_cwd_are_applied() {
        let dir = tempfile::tempdir().unwrap();
        let spec = SpawnSpec {
            args: vec!["-c".into(), "printf '%s|%s' \"$TQ_TEST\" \"$(pwd)\"".into()],
            cwd: Some(dir.path().to_path_buf()),
            env: vec![("TQ_TEST".into(), "hello".into())],
            ..SpawnSpec::new("/bin/sh")
        };
        let (mut p, rx) = pump(PtyProcess::spawn(&spec).unwrap());
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let expected = format!("hello|{}", canon.display());
        let out = read_until(&rx, &expected, Duration::from_secs(10));
        assert!(out.contains(&expected), "output was: {out:?}");
        p.wait().unwrap();
    }

    #[test]
    fn missing_program_is_an_error() {
        let spec = SpawnSpec::new("/definitely/not/a/program-tq");
        assert!(PtyProcess::spawn(&spec).is_err());
    }
}
