//! Per-user file locations and the local IPC endpoint name.
//!
//! By default files live in the platform's per-user directories:
//! `%APPDATA%\TermQuorum` on Windows, `~/.config/termquorum` and
//! `~/.local/share/termquorum` on Linux, and
//! `~/Library/Application Support/TermQuorum` on macOS.
//! Setting `TERMQUORUM_HOME` puts everything under one directory instead,
//! which tests use to run isolated daemons.

use std::path::{Path, PathBuf};

/// Environment variable that overrides every TermQuorum path.
pub const HOME_ENV: &str = "TERMQUORUM_HOME";

#[derive(Debug, Clone)]
pub struct Paths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub runtime_dir: PathBuf,
    /// Stable identifier for this set of paths, used to name the IPC endpoint.
    pub instance_id: String,
}

impl Paths {
    /// Resolve paths from `TERMQUORUM_HOME` or the platform defaults.
    pub fn resolve() -> std::io::Result<Self> {
        if let Some(home) = std::env::var_os(HOME_ENV) {
            return Ok(Self::under(PathBuf::from(home)));
        }
        let dirs = directories::ProjectDirs::from("", "", "TermQuorum")
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "cannot determine the user's home directory"))?;
        let runtime_dir = dirs.runtime_dir().map(Path::to_path_buf).unwrap_or_else(|| dirs.data_local_dir().join("run"));
        let config_dir = dirs.config_dir().to_path_buf();
        Ok(Self { instance_id: instance_id_for(&config_dir), config_dir, data_dir: dirs.data_dir().to_path_buf(), runtime_dir })
    }

    /// All paths under a single root directory.
    pub fn under(root: PathBuf) -> Self {
        Self {
            instance_id: instance_id_for(&root),
            config_dir: root.join("config"),
            data_dir: root.join("data"),
            runtime_dir: root.join("run"),
        }
    }

    pub fn token_file(&self) -> PathBuf {
        self.config_dir.join("ipc.token")
    }
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }
    pub fn policy_file(&self) -> PathBuf {
        self.config_dir.join("policy.toml")
    }
    pub fn agents_file(&self) -> PathBuf {
        self.config_dir.join("agents.toml")
    }
    pub fn hosts_file(&self) -> PathBuf {
        self.config_dir.join("hosts.toml")
    }
    pub fn known_hosts_file(&self) -> PathBuf {
        self.config_dir.join("known_hosts")
    }
    /// How restorable sessions were started (see `session restore`).
    pub fn restorable_file(&self) -> PathBuf {
        self.data_dir.join("restorable-sessions.json")
    }
    pub fn reviewer_key_file(&self) -> PathBuf {
        self.config_dir.join("reviewer.key")
    }
    pub fn audit_dir(&self) -> PathBuf {
        self.data_dir.join("audit")
    }
    pub fn recordings_dir(&self) -> PathBuf {
        self.data_dir.join("recordings")
    }
    pub fn log_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }

    /// Create every directory with owner-only permissions on Unix.
    pub fn ensure(&self) -> std::io::Result<()> {
        for dir in [&self.config_dir, &self.data_dir, &self.runtime_dir, &self.audit_dir(), &self.recordings_dir(), &self.log_dir()] {
            ensure_private_dir(dir)?;
        }
        Ok(())
    }

    /// Unix socket path for the daemon.
    #[cfg(unix)]
    pub fn socket_path(&self) -> PathBuf {
        self.runtime_dir.join("termquorumd.sock")
    }

    /// Named pipe name (without the `\\.\pipe\` prefix) for the daemon.
    #[cfg(windows)]
    pub fn pipe_name(&self) -> String {
        format!("termquorum-{}", self.instance_id)
    }
}

/// Create a directory (and parents) and restrict it to the owner on Unix.
pub fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Write a file that only the owner can read. On Unix the file is created
/// with mode 0600 before any content is written. On Windows the file inherits
/// the ACL of the user's profile directory.
pub fn write_private_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    // An existing file keeps its old mode on open, so tighten it before any
    // content is written.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(contents)?;
    f.sync_all()?;
    Ok(())
}

/// Load the IPC token, creating a new random one if the file does not exist.
pub fn load_or_create_token(paths: &Paths) -> std::io::Result<String> {
    let path = paths.token_file();
    match std::fs::read_to_string(&path) {
        Ok(s) if s.trim().len() == 64 => return Ok(s.trim().to_string()),
        Ok(_) | Err(_) => {}
    }
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| std::io::Error::other(e.to_string()))?;
    let token = hex::encode(bytes);
    write_private_file(&path, token.as_bytes())?;
    Ok(token)
}

/// Read an existing token without creating one.
pub fn read_token(paths: &Paths) -> std::io::Result<String> {
    Ok(std::fs::read_to_string(paths.token_file())?.trim().to_string())
}

/// FNV-1a over the path, so two TERMQUORUM_HOME roots get two endpoints.
fn instance_id_for(path: &Path) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in path.to_string_lossy().as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_roots_get_distinct_ids() {
        let a = Paths::under("/tmp/a".into());
        let b = Paths::under("/tmp/b".into());
        assert_ne!(a.instance_id, b.instance_id);
    }

    #[test]
    fn token_is_created_once_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path().to_path_buf());
        paths.ensure().unwrap();
        let t1 = load_or_create_token(&paths).unwrap();
        let t2 = load_or_create_token(&paths).unwrap();
        assert_eq!(t1, t2);
        assert_eq!(t1.len(), 64);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(paths.token_file()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let dmode = std::fs::metadata(&paths.config_dir).unwrap().permissions().mode();
            assert_eq!(dmode & 0o777, 0o700);
        }
    }
}
