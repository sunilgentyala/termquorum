//! SSH for TermQuorum.
//!
//! Host keys are always verified. A server is accepted only when its key
//! matches a fingerprint the user trusted in TermQuorum's own `known_hosts`
//! file, or a key in the user's OpenSSH `known_hosts`. An unknown key stops
//! the connection and reports the fingerprint so the user can confirm it
//! (`termquorum host trust`); a changed key stops the connection with a
//! mismatch error. There is no option to skip this check.
//!
//! Authentication uses the running SSH agent, a private key file (with an
//! optional passphrase from the OS credential store) or a password from the
//! OS credential store. Passwords are never read from files or arguments.
//!
//! Not in 0.1.1: jump hosts, port forwarding, SFTP, host certificates,
//! keyboard-interactive and agent forwarding.

pub mod known_hosts;
mod session;

pub use known_hosts::{KnownHosts, TrustedKey};
pub use session::{ConnectOptions, SshEvent, SshShell, SshWriter, connect_shell, scan_host_key};

use termquorum_protocol::types::HostKeyInfo;

#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("host key for {} is not trusted yet ({} {}). Confirm it out of band, then trust it", .0.host, .0.algorithm, .0.fingerprint_sha256)]
    HostKeyUnknown(HostKeyInfo),
    #[error("HOST KEY MISMATCH for {}: the server presented {} but {} is trusted. This can mean an attack; the connection was stopped", .got.host, .got.fingerprint_sha256, .expected)]
    HostKeyMismatch { got: HostKeyInfo, expected: String },
    #[error("server presented a host certificate, which TermQuorum 0.1.1 does not verify")]
    HostCertificate,
    #[error("authentication failed for {user}@{host} using {method}")]
    AuthFailed { user: String, host: String, method: String },
    #[error("no secret for {0} in the credential store")]
    MissingSecret(String),
    #[error("SSH agent is not available: {0}")]
    Agent(String),
    #[error("could not load key {0}: {1}")]
    Key(String, String),
    #[error("known hosts file error: {0}")]
    KnownHosts(String),
    #[error("could not connect: {0}")]
    Connect(String),
    #[error("SSH protocol error: {0}")]
    Protocol(String),
}

impl From<russh::Error> for SshError {
    fn from(e: russh::Error) -> Self {
        SshError::Protocol(e.to_string())
    }
}

/// SHA-256 fingerprint and algorithm of a public key, OpenSSH style.
pub fn describe_key(host: &str, port: u16, key: &russh::keys::PublicKey) -> HostKeyInfo {
    HostKeyInfo {
        host: known_hosts::host_label(host, port),
        algorithm: key.algorithm().as_str().to_string(),
        fingerprint_sha256: key.fingerprint(russh::keys::HashAlg::Sha256).to_string(),
    }
}
