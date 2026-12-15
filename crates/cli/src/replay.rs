//! `termquorum replay`: play back an asciicast v2 recording.
//!
//! Replay only shows what was recorded. It does not undo anything, and the
//! recording holds output only (input is not recorded). Output was redacted
//! chunk by chunk when it was written, so a secret split across two chunks
//! may not have been caught.

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::time::Duration;

use clap::Args;

use crate::{Result, exit, fail};

#[derive(Args)]
pub struct ReplayArgs {
    /// Recording file (.cast).
    pub file: PathBuf,
    /// Playback speed multiplier.
    #[arg(long, default_value_t = 1.0)]
    pub speed: f64,
    /// Longest pause, in seconds, between two outputs.
    #[arg(long, default_value_t = 2.0)]
    pub max_idle: f64,
    /// Print everything at once.
    #[arg(long)]
    pub no_wait: bool,
}

pub fn run(a: &ReplayArgs) -> Result<i32> {
    if !(a.speed > 0.0 && a.speed.is_finite()) {
        return Err(fail(exit::USAGE, "--speed must be greater than 0"));
    }
    let f = std::fs::File::open(&a.file)?;
    let mut lines = std::io::BufReader::new(f).lines();
    let header: serde_json::Value = serde_json::from_str(&lines.next().ok_or_else(|| fail(exit::USAGE, "empty recording"))??)?;
    if header["version"] != 2 {
        return Err(fail(exit::USAGE, "only asciicast version 2 recordings are supported"));
    }
    let mut out = std::io::stdout();
    let mut last = 0.0f64;
    for line in lines {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let ev: serde_json::Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let (Some(t), Some(kind), Some(data)) = (ev[0].as_f64(), ev[1].as_str(), ev[2].as_str()) else { continue };
        if kind != "o" {
            continue;
        }
        if !a.no_wait {
            let gap = ((t - last).max(0.0) / a.speed).min(a.max_idle);
            if gap > 0.0 {
                std::thread::sleep(Duration::from_secs_f64(gap));
            }
        }
        last = t;
        out.write_all(data.as_bytes())?;
        out.flush()?;
    }
    Ok(exit::OK)
}
