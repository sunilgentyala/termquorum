//! A real process attached to a pseudoterminal.
//!
//! This wraps `portable-pty`, which uses ConPTY on Windows and the system PTY
//! on Unix. Nothing here simulates terminal output: bytes come from the child
//! process through the PTY master.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use portable_pty::{Child, ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};

type SharedWriter = Arc<Mutex<Box<dyn Write + Send>>>;

/// The cursor position request a terminal answers with `ESC [ row ; col R`.
#[cfg_attr(not(windows), allow(dead_code))]
const CURSOR_POSITION_REQUEST: &[u8] = b"\x1b[6n";
/// ConPTY asks the terminal to switch to "win32-input-mode" and back.
#[cfg_attr(not(windows), allow(dead_code))]
const WIN32_INPUT_MODE: [&[u8]; 2] = [b"\x1b[?9001h", b"\x1b[?9001l"];
/// Output scanned for the startup cursor request before giving up on it.
#[cfg_attr(not(windows), allow(dead_code))]
const STARTUP_SCAN_LIMIT: usize = 64 * 1024;

/// Fixes two ConPTY behaviors that break input when the daemon sits between
/// the console and the terminal.
///
/// 1. `portable-pty` starts ConPTY with `PSEUDOCONSOLE_INHERIT_CURSOR`, so
///    ConPTY first writes `ESC [ 6 n` and waits for the terminal's reply. The
///    daemon owns each session, and often no terminal is attached at that
///    moment, so the first key the user typed was consumed while ConPTY
///    waited: typing `ping` ran `ing`. This reader answers that first request
///    itself with the top-left position of the new screen and removes it from
///    the output, so an attached terminal does not answer it a second time.
///    Later requests pass through unchanged.
/// 2. ConPTY asks the terminal for "win32-input-mode" (`ESC [ ? 9001 h`).
///    Passed on to a terminal that supports it, such as Windows Terminal
///    running `termquorum session attach`, keys then arrive as escape
///    sequences, so the attach client never saw the Ctrl+] byte and could not
///    detach. The request is removed, and ConPTY reads plain VT input instead.
#[cfg_attr(not(windows), allow(dead_code))]
struct ConptyOutputFilter<R> {
    inner: R,
    writer: SharedWriter,
    /// Bytes read but not yet returned to the caller.
    queued: Vec<u8>,
    /// A possible start of a filtered sequence at the end of the last read.
    carry: Vec<u8>,
    scanned: usize,
    answered: bool,
    eof: bool,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl<R: Read> ConptyOutputFilter<R> {
    fn new(inner: R, writer: SharedWriter) -> Self {
        Self { inner, writer, queued: Vec::new(), carry: Vec::new(), scanned: 0, answered: false, eof: false }
    }

    fn reply(&self) {
        if let Ok(mut w) = self.writer.lock()
            && let Err(e) = w.write_all(b"\x1b[1;1R").and_then(|()| w.flush())
        {
            tracing::warn!(error = %e, "could not answer the terminal's cursor position request");
        }
    }

    fn watching_cursor(&self) -> bool {
        !self.answered && self.scanned < STARTUP_SCAN_LIMIT
    }

    fn patterns(&self) -> Vec<&'static [u8]> {
        let mut v: Vec<&'static [u8]> = WIN32_INPUT_MODE.to_vec();
        if self.watching_cursor() {
            v.push(CURSOR_POSITION_REQUEST);
        }
        v
    }

    /// Removes filtered sequences from `data` and holds back a trailing
    /// partial match in `carry`.
    fn filter(&mut self, mut data: Vec<u8>, at_eof: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        let mut i = 0;
        'scan: while i < data.len() {
            if data[i] == 0x1b {
                for pat in self.patterns() {
                    if data[i..].starts_with(pat) {
                        if pat == CURSOR_POSITION_REQUEST {
                            self.reply();
                            self.answered = true;
                        }
                        i += pat.len();
                        continue 'scan;
                    }
                    if !at_eof && pat.starts_with(&data[i..]) {
                        // The rest of this read may be the start of a sequence.
                        self.carry = data.split_off(i);
                        break 'scan;
                    }
                }
            }
            out.push(data[i]);
            i += 1;
        }
        out
    }
}

impl<R: Read> Read for ConptyOutputFilter<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if !self.queued.is_empty() {
                let n = out.len().min(self.queued.len());
                out[..n].copy_from_slice(&self.queued[..n]);
                self.queued.drain(..n);
                return Ok(n);
            }
            if self.eof {
                return Ok(0);
            }
            let mut buf = [0u8; 8192];
            let n = self.inner.read(&mut buf)?;
            let mut data = std::mem::take(&mut self.carry);
            if n == 0 {
                self.eof = true;
                self.queued = self.filter(data, true);
                continue;
            }
            data.extend_from_slice(&buf[..n]);
            self.scanned += n;
            self.queued = self.filter(data, false);
        }
    }
}

/// Turns Ctrl+C handling back on for this process, so shells started from it
/// inherit it. A process started with CREATE_NEW_PROCESS_GROUP, or by a parent
/// that ignores Ctrl+C, has it off, and then Ctrl+C typed in a session could
/// not stop a command such as `ping -t`.
#[cfg(windows)]
fn enable_ctrl_c_for_children() {
    // SAFETY: a null handler with FALSE only clears the process's "ignore
    // Ctrl+C" attribute.
    let ok = unsafe { windows_sys::Win32::System::Console::SetConsoleCtrlHandler(None, 0) };
    if ok == 0 {
        tracing::debug!(error = %std::io::Error::last_os_error(), "could not turn on Ctrl+C handling");
    }
}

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
    writer: SharedWriter,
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

        #[cfg(windows)]
        enable_ctrl_c_for_children();
        let child = pair.slave.spawn_command(cmd).with_context(|| format!("spawn {}", spec.program))?;
        // The slave side must be closed in this process, otherwise reads on the
        // master never see end of file after the child exits.
        drop(pair.slave);

        let pid = child.process_id();
        let killer = child.clone_killer();
        let reader = pair.master.try_clone_reader().context("clone PTY reader")?;
        let writer: SharedWriter = Arc::new(Mutex::new(pair.master.take_writer().context("take PTY writer")?));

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
        let reader = self.reader.take()?;
        #[cfg(windows)]
        let reader: Box<dyn Read + Send> = Box::new(ConptyOutputFilter::new(reader, self.writer.clone()));
        Some(reader)
    }

    pub fn write_all(&mut self, data: &[u8]) -> Result<()> {
        let mut w = self.writer.lock().map_err(|_| anyhow::anyhow!("PTY writer lock poisoned"))?;
        w.write_all(data).context("write to PTY")?;
        w.flush().context("flush PTY")?;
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

#[cfg(test)]
mod output_filter_tests {
    use super::*;

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl Write for Sink {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A reader that returns the given chunks one read at a time.
    struct Chunks(Vec<Vec<u8>>);
    impl Read for Chunks {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Ok(0);
            }
            let c = self.0.remove(0);
            out[..c.len()].copy_from_slice(&c);
            Ok(c.len())
        }
    }

    fn run(chunks: &[&[u8]]) -> (Vec<u8>, Vec<u8>) {
        let sink = Sink::default();
        let writer: SharedWriter = Arc::new(Mutex::new(Box::new(sink.clone())));
        let mut r = ConptyOutputFilter::new(Chunks(chunks.iter().map(|c| c.to_vec()).collect()), writer);
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        let replied = sink.0.lock().unwrap().clone();
        (out, replied)
    }

    #[test]
    fn answers_and_removes_the_first_request() {
        let (out, replied) = run(&[b"\x1b[?9001h\x1b[6nprompt> "]);
        assert_eq!(out, b"prompt> ");
        assert_eq!(replied, b"\x1b[1;1R");
    }

    #[test]
    fn finds_a_request_split_across_reads() {
        let (out, replied) = run(&[b"abc\x1b[", b"6nxyz"]);
        assert_eq!(out, b"abcxyz");
        assert_eq!(replied, b"\x1b[1;1R");
    }

    #[test]
    fn later_requests_pass_through() {
        let (out, replied) = run(&[b"\x1b[6n", b"one\x1b[6ntwo"]);
        assert_eq!(out, b"one\x1b[6ntwo");
        assert_eq!(replied, b"\x1b[1;1R");
    }

    #[test]
    fn win32_input_mode_requests_are_removed_everywhere() {
        let (out, replied) = run(&[b"a\x1b[?9001hb", b"c\x1b[?90", b"01ld\x1b[?9001h"]);
        assert_eq!(out, b"abcd");
        assert!(replied.is_empty());
    }

    #[test]
    fn a_lone_escape_at_the_end_is_kept() {
        let (out, _) = run(&[b"x\x1b[?90"]);
        assert_eq!(out, b"x\x1b[?90");
    }

    #[test]
    fn output_without_a_request_is_unchanged() {
        let (out, replied) = run(&[b"hello \x1b", b"[31mred\x1b[0m"]);
        assert_eq!(out, b"hello \x1b[31mred\x1b[0m");
        assert!(replied.is_empty());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    /// Typing straight after start must reach the shell whole. Before the
    /// startup cursor reply, ConPTY swallowed the first key, so `set /a 40+2`
    /// arrived as `et /a 40+2` and never printed 42.
    #[test]
    fn first_keystrokes_reach_cmd() {
        let mut p = PtyProcess::spawn(&SpawnSpec::new("cmd.exe")).unwrap();
        let mut reader = p.take_reader().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        p.write_all(b"set /a 40+2\r").unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut out = Vec::new();
        let mut seen = false;
        while Instant::now() < deadline {
            if let Ok(c) = rx.recv_timeout(Duration::from_millis(100)) {
                out.extend(c);
                // The input echo is "set /a 40+2"; 42 only appears when cmd ran it.
                if String::from_utf8_lossy(&out).contains("42") {
                    seen = true;
                    break;
                }
            }
        }
        let _ = p.kill();
        assert!(seen, "cmd output was: {:?}", String::from_utf8_lossy(&out));
    }

    fn pump(p: &mut PtyProcess) -> mpsc::Receiver<Vec<u8>> {
        let mut reader = p.take_reader().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        rx
    }

    fn wait_for(rx: &mpsc::Receiver<Vec<u8>>, out: &mut Vec<u8>, needle: &str, secs: u64) -> bool {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < deadline {
            if let Ok(c) = rx.recv_timeout(Duration::from_millis(100)) {
                out.extend(c);
                if String::from_utf8_lossy(out).contains(needle) {
                    return true;
                }
            }
        }
        false
    }

    /// Ctrl+C typed in a session stops the running command, even when this
    /// process was itself started with Ctrl+C turned off, as the daemon was
    /// when the CLI launched it with CREATE_NEW_PROCESS_GROUP.
    #[test]
    fn ctrl_c_stops_a_running_command() {
        // SAFETY: sets this test process to ignore Ctrl+C, like the old daemon.
        unsafe { windows_sys::Win32::System::Console::SetConsoleCtrlHandler(None, 1) };
        let mut p = PtyProcess::spawn(&SpawnSpec::new("cmd.exe")).unwrap();
        let rx = pump(&mut p);
        let mut out = Vec::new();
        p.write_all(b"ping -t 127.0.0.1\r").unwrap();
        assert!(wait_for(&rx, &mut out, "TTL=", 30), "ping never replied: {:?}", String::from_utf8_lossy(&out));
        p.write_all(b"\x03").unwrap();
        std::thread::sleep(Duration::from_millis(500));
        // Only a prompt that is back can run this and print 42.
        p.write_all(b"set /a 6*7\r").unwrap();
        let mut after = Vec::new();
        let ok = wait_for(&rx, &mut after, "42", 20);
        let _ = p.kill();
        assert!(ok, "after Ctrl+C: {:?}", String::from_utf8_lossy(&after));
    }

    /// ConPTY's win32-input-mode request never reaches the attached terminal.
    #[test]
    fn win32_input_mode_request_is_not_passed_on() {
        let mut p = PtyProcess::spawn(&SpawnSpec::new("cmd.exe")).unwrap();
        let rx = pump(&mut p);
        let mut out = Vec::new();
        p.write_all(b"echo tq_marker\r").unwrap();
        assert!(wait_for(&rx, &mut out, "tq_marker", 20));
        let _ = p.kill();
        assert!(!String::from_utf8_lossy(&out).contains("\x1b[?9001"), "{:?}", String::from_utf8_lossy(&out));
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
