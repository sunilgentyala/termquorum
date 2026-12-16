//! Daemon settings (`config.toml`) and saved hosts (`hosts.toml`).

use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use termquorum_protocol::types::HostProfile;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    /// Bytes of output kept per session for reattach.
    pub scrollback_bytes: usize,
    pub max_sessions: usize,
    /// Also trust keys from the user's OpenSSH known_hosts file.
    pub use_openssh_known_hosts: bool,
    /// Record new sessions unless the request says otherwise.
    pub record_by_default: bool,
    /// Maximum bytes of job output kept.
    pub job_output_bytes: usize,
    /// Start sessions saved as restorable when the daemon starts. Off by
    /// default; `daemon start --restore` does the same once.
    pub restore_on_start: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            scrollback_bytes: 2 * 1024 * 1024,
            max_sessions: 64,
            use_openssh_known_hosts: true,
            record_by_default: false,
            job_output_bytes: 256 * 1024,
            restore_on_start: false,
        }
    }
}

impl Settings {
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(t) => toml::from_str(&t).with_context(|| format!("parse {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostsFile {
    #[serde(default)]
    host: Vec<HostProfile>,
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) && !name.starts_with('.')
}

pub fn load_hosts(path: &Path) -> Result<Vec<HostProfile>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    let f: HostsFile = toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    for h in &f.host {
        validate_host(h)?;
    }
    Ok(f.host)
}

pub fn validate_host(h: &HostProfile) -> Result<()> {
    if !valid_name(&h.name) {
        bail!("host name {:?} is not valid: use letters, digits, '-', '_' or '.'", h.name);
    }
    if h.hostname.is_empty() || h.hostname.contains(char::is_whitespace) || h.hostname.starts_with('-') {
        bail!("hostname {:?} is not valid", h.hostname);
    }
    if h.user.is_empty() || h.user.contains(char::is_whitespace) || h.user.starts_with('-') {
        bail!("user {:?} is not valid", h.user);
    }
    if h.port == 0 {
        bail!("port must be 1 to 65535");
    }
    Ok(())
}

pub fn save_hosts(path: &Path, hosts: &[HostProfile]) -> Result<()> {
    let body = toml::to_string_pretty(&HostsFile { host: hosts.to_vec() })?;
    let text = format!("# TermQuorum saved hosts. Passwords and passphrases are kept in the OS credential store, not here.\n\n{body}");
    termquorum_protocol::paths::write_private_file(path, text.as_bytes())?;
    Ok(())
}
