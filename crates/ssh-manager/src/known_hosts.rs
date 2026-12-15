//! TermQuorum's own trusted host keys.
//!
//! The file holds one line per trusted key:
//! `host[:port] algorithm SHA256:fingerprint`. Lines starting with `#` are
//! comments. Fingerprints are compared exactly.

use std::path::{Path, PathBuf};

use crate::SshError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    pub host: String,
    pub algorithm: String,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone)]
pub struct KnownHosts {
    path: PathBuf,
    keys: Vec<TrustedKey>,
}

/// `host` for port 22, `host:port` otherwise, lowercase.
pub fn host_label(host: &str, port: u16) -> String {
    let h = host.to_ascii_lowercase();
    if port == 22 { h } else { format!("{h}:{port}") }
}

/// What the trusted file says about a presented key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Trusted,
    /// The host has trusted keys of the same algorithm and none match.
    Mismatch {
        expected: String,
    },
    Unknown,
}

impl KnownHosts {
    pub fn load(path: &Path) -> Result<Self, SshError> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(SshError::KnownHosts(e.to_string())),
        };
        let mut keys = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() != 3 || !parts[2].starts_with("SHA256:") {
                return Err(SshError::KnownHosts(format!("{} line {}: expected `host algorithm SHA256:...`", path.display(), n + 1)));
            }
            keys.push(TrustedKey {
                host: parts[0].to_ascii_lowercase(),
                algorithm: parts[1].to_string(),
                fingerprint_sha256: parts[2].to_string(),
            });
        }
        Ok(Self { path: path.to_path_buf(), keys })
    }

    pub fn keys(&self) -> &[TrustedKey] {
        &self.keys
    }

    pub fn lookup(&self, label: &str, algorithm: &str, fingerprint: &str) -> Lookup {
        let mut same_alg = None;
        for k in self.keys.iter().filter(|k| k.host == label) {
            if k.algorithm == algorithm {
                if k.fingerprint_sha256 == fingerprint {
                    return Lookup::Trusted;
                }
                same_alg = Some(k.fingerprint_sha256.clone());
            }
        }
        match same_alg {
            Some(expected) => Lookup::Mismatch { expected },
            None => Lookup::Unknown,
        }
    }

    /// Record a key the user confirmed. Replaces an existing key of the same
    /// algorithm for that host (an explicit re-trust after a key rotation).
    pub fn trust(&mut self, key: TrustedKey) -> Result<(), SshError> {
        if !key.fingerprint_sha256.starts_with("SHA256:") || key.fingerprint_sha256.contains(char::is_whitespace) {
            return Err(SshError::KnownHosts("fingerprint must look like SHA256:...".into()));
        }
        self.keys.retain(|k| !(k.host == key.host && k.algorithm == key.algorithm));
        self.keys.push(key);
        self.save()
    }

    pub fn remove_host(&mut self, label: &str) -> Result<usize, SshError> {
        let before = self.keys.len();
        self.keys.retain(|k| k.host != label);
        self.save()?;
        Ok(before - self.keys.len())
    }

    fn save(&self) -> Result<(), SshError> {
        let mut out = String::from("# TermQuorum trusted SSH host keys: host[:port] algorithm SHA256:fingerprint\n");
        for k in &self.keys {
            out.push_str(&format!("{} {} {}\n", k.host, k.algorithm, k.fingerprint_sha256));
        }
        termquorum_protocol::paths::write_private_file(&self.path, out.as_bytes()).map_err(|e| SshError::KnownHosts(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_lookup_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("known_hosts");
        let mut kh = KnownHosts::load(&p).unwrap();
        assert_eq!(kh.lookup("example", "ssh-ed25519", "SHA256:a"), Lookup::Unknown);
        kh.trust(TrustedKey { host: "example".into(), algorithm: "ssh-ed25519".into(), fingerprint_sha256: "SHA256:a".into() }).unwrap();
        let kh = KnownHosts::load(&p).unwrap();
        assert_eq!(kh.lookup("example", "ssh-ed25519", "SHA256:a"), Lookup::Trusted);
        assert_eq!(kh.lookup("example", "ssh-ed25519", "SHA256:b"), Lookup::Mismatch { expected: "SHA256:a".into() });
        assert_eq!(kh.lookup("example", "rsa-sha2-512", "SHA256:b"), Lookup::Unknown);
        assert_eq!(kh.lookup("example:2222", "ssh-ed25519", "SHA256:a"), Lookup::Unknown);
    }

    #[test]
    fn labels_and_bad_lines() {
        assert_eq!(host_label("Box.Example", 22), "box.example");
        assert_eq!(host_label("box", 2222), "box:2222");
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("kh");
        std::fs::write(&p, "box ssh-ed25519 notafingerprint\n").unwrap();
        assert!(KnownHosts::load(&p).is_err());
    }
}
