//! Session recordings in asciicast v2 format, for the Terminal Time Machine.
//!
//! A recording is a replay of what the terminal showed. It is not a
//! snapshot of the machine and cannot roll anything back. Output is passed
//! through the secret redactor chunk by chunk before it is written; a secret
//! split across two output chunks can escape redaction, so recordings must
//! still be treated as sensitive.
//! Format reference: <https://docs.asciinema.org/manual/asciicast/v2/>

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub struct Recorder {
    path: PathBuf,
    out: BufWriter<File>,
    started: Instant,
}

impl Recorder {
    pub fn create(dir: &Path, session_id: &str, cols: u16, rows: u16, title: &str) -> std::io::Result<Self> {
        termquorum_protocol::paths::ensure_private_dir(dir)?;
        let path = dir.join(format!("{session_id}.cast"));
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&path)?;
        let mut out = BufWriter::new(file);
        let header = serde_json::json!({
            "version": 2,
            "width": cols,
            "height": rows,
            "timestamp": jiff::Timestamp::now().as_second(),
            "title": title,
        });
        writeln!(out, "{header}")?;
        Ok(Self { path, out, started: Instant::now() })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn output(&mut self, data: &[u8]) {
        let text = String::from_utf8_lossy(data);
        let redacted = termquorum_privacy::redact(&text).text;
        let t = self.started.elapsed().as_secs_f64();
        let line = serde_json::json!([t, "o", redacted]);
        let _ = writeln!(self.out, "{line}");
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        let t = self.started.elapsed().as_secs_f64();
        let line = serde_json::json!([t, "r", format!("{cols}x{rows}")]);
        let _ = writeln!(self.out, "{line}");
    }

    pub fn flush(&mut self) {
        let _ = self.out.flush();
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.flush();
    }
}
