//! SSH connection, host key verification, authentication and an
//! interactive shell channel.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::{self, Handle};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, ChannelWriteHalf, Disconnect};
use termquorum_credentials::{SecretStore, host_key_passphrase_account, host_password_account};
use termquorum_protocol::types::{HostAuth, HostKeyInfo, HostProfile};
use tokio::sync::mpsc;

use crate::known_hosts::{KnownHosts, Lookup, host_label};
use crate::{SshError, describe_key};

/// Where trust and secrets come from for one connection.
pub struct ConnectOptions<'a> {
    /// TermQuorum's trusted keys file.
    pub known_hosts: PathBuf,
    /// The user's OpenSSH known_hosts file, consulted read-only.
    pub openssh_known_hosts: Option<PathBuf>,
    pub secrets: &'a dyn SecretStore,
    pub connect_timeout: Duration,
}

enum Outcome {
    Accepted(String),
    Scanned(HostKeyInfo),
    Rejected(SshError),
}

pub struct Verifier {
    host: String,
    port: u16,
    trusted: Option<KnownHosts>,
    openssh: Option<PathBuf>,
    outcome: Arc<Mutex<Option<Outcome>>>,
}

impl Verifier {
    fn record(&self, o: Outcome) {
        if let Ok(mut slot) = self.outcome.lock() {
            *slot = Some(o);
        }
    }
}

impl client::Handler for Verifier {
    type Error = SshError;

    async fn check_server_key(&mut self, presented: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let key = match presented {
            PublicKeyOrCertificate::PublicKey { key, .. } => key,
            PublicKeyOrCertificate::Certificate(_) => {
                self.record(Outcome::Rejected(SshError::HostCertificate));
                return Ok(false);
            }
        };
        let info = describe_key(&self.host, self.port, key);
        let Some(trusted) = &self.trusted else {
            // Scan mode: report the key and stop before authenticating.
            self.record(Outcome::Scanned(info));
            return Ok(false);
        };
        let label = host_label(&self.host, self.port);
        match trusted.lookup(&label, &info.algorithm, &info.fingerprint_sha256) {
            Lookup::Trusted => {
                self.record(Outcome::Accepted(info.fingerprint_sha256.clone()));
                return Ok(true);
            }
            Lookup::Mismatch { expected } => {
                self.record(Outcome::Rejected(SshError::HostKeyMismatch { got: info, expected }));
                return Ok(false);
            }
            Lookup::Unknown => {}
        }
        if let Some(path) = &self.openssh {
            match russh::keys::check_known_hosts_path(&self.host, self.port, key, path) {
                Ok(true) => {
                    self.record(Outcome::Accepted(info.fingerprint_sha256.clone()));
                    return Ok(true);
                }
                Ok(false) => {}
                Err(russh::keys::Error::KeyChanged { line }) => {
                    let expected = format!("the key on line {line} of {}", path.display());
                    self.record(Outcome::Rejected(SshError::HostKeyMismatch { got: info, expected }));
                    return Ok(false);
                }
                // A missing or unreadable OpenSSH file just means "not known there".
                Err(_) => {}
            }
        }
        self.record(Outcome::Rejected(SshError::HostKeyUnknown(info)));
        Ok(false)
    }
}

fn config() -> Arc<client::Config> {
    let mut config = client::Config::default();
    config.keepalive_interval = Some(Duration::from_secs(30));
    config.keepalive_max = 4;
    config.inactivity_timeout = None;
    Arc::new(config)
}

async fn open(
    profile: &HostProfile,
    trusted: Option<KnownHosts>,
    openssh: Option<PathBuf>,
    timeout: Duration,
) -> Result<(Handle<Verifier>, String), SshError> {
    let outcome = Arc::new(Mutex::new(None));
    let handler = Verifier { host: profile.hostname.clone(), port: profile.port, trusted, openssh, outcome: outcome.clone() };
    let addr = (profile.hostname.clone(), profile.port);
    let result = tokio::time::timeout(timeout, client::connect(config(), addr, handler)).await;
    let taken = outcome.lock().ok().and_then(|mut s| s.take());
    match (result, taken) {
        (Ok(Ok(handle)), Some(Outcome::Accepted(fp))) => Ok((handle, fp)),
        (_, Some(Outcome::Rejected(e))) => Err(e),
        (_, Some(Outcome::Scanned(info))) => Err(SshError::HostKeyUnknown(info)),
        (Ok(Ok(_)), _) => Err(SshError::Protocol("server key was not checked".into())),
        (Ok(Err(e)), _) => Err(match e {
            SshError::Protocol(m) => SshError::Connect(m),
            other => other,
        }),
        (Err(_), _) => Err(SshError::Connect(format!("timed out after {}s", timeout.as_secs()))),
    }
}

/// Fetch a server's host key without trusting or authenticating, so the
/// user can compare the fingerprint with one obtained out of band.
pub async fn scan_host_key(profile: &HostProfile, timeout: Duration) -> Result<HostKeyInfo, SshError> {
    match open(profile, None, None, timeout).await {
        Err(SshError::HostKeyUnknown(info)) => Ok(info),
        Err(e) => Err(e),
        Ok(_) => Err(SshError::Protocol("scan unexpectedly completed a connection".into())),
    }
}

/// Output and state from a remote shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshEvent {
    Data(Vec<u8>),
    Exit(u32),
    Closed,
}

/// An interactive shell on a remote host.
pub struct SshShell {
    pub events: mpsc::Receiver<SshEvent>,
    writer: ChannelWriteHalf<client::Msg>,
    handle: Handle<Verifier>,
    pub host_key: String,
}

impl SshShell {
    pub async fn write(&self, data: &[u8]) -> Result<(), SshError> {
        self.writer.data_bytes(data.to_vec()).await.map_err(SshError::from)
    }

    pub async fn resize(&self, cols: u16, rows: u16) -> Result<(), SshError> {
        self.writer.window_change(cols as u32, rows as u32, 0, 0).await.map_err(SshError::from)
    }

    pub async fn close(&self) {
        let _ = self.writer.eof().await;
        let _ = self.writer.close().await;
        let _ = self.handle.disconnect(Disconnect::ByApplication, "", "en").await;
    }

    /// Split into the event stream and a writer usable from another task.
    pub fn into_parts(self) -> (mpsc::Receiver<SshEvent>, SshWriter) {
        (self.events, SshWriter { writer: self.writer, handle: self.handle })
    }
}

/// The writing side of an [`SshShell`].
pub struct SshWriter {
    writer: ChannelWriteHalf<client::Msg>,
    handle: Handle<Verifier>,
}

impl SshWriter {
    pub async fn write(&self, data: &[u8]) -> Result<(), SshError> {
        self.writer.data_bytes(data.to_vec()).await.map_err(SshError::from)
    }
    pub async fn resize(&self, cols: u16, rows: u16) -> Result<(), SshError> {
        self.writer.window_change(cols as u32, rows as u32, 0, 0).await.map_err(SshError::from)
    }
    pub async fn close(&self) {
        let _ = self.writer.eof().await;
        let _ = self.writer.close().await;
        let _ = self.handle.disconnect(Disconnect::ByApplication, "", "en").await;
    }
}

fn expand_home(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\"))
        && let Some(home) = std::env::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(path)
}

async fn authenticate(handle: &mut Handle<Verifier>, profile: &HostProfile, secrets: &dyn SecretStore) -> Result<(), SshError> {
    let fail =
        |method: &str| SshError::AuthFailed { user: profile.user.clone(), host: profile.hostname.clone(), method: method.to_string() };
    match &profile.auth {
        HostAuth::Password => {
            let account = host_password_account(&profile.name);
            let pw = secrets
                .get(&account)
                .map_err(|e| SshError::MissingSecret(format!("{account} ({e})")))?
                .ok_or_else(|| SshError::MissingSecret(account.clone()))?;
            let r = handle.authenticate_password(profile.user.clone(), pw.as_str()).await?;
            if r.success() { Ok(()) } else { Err(fail("password")) }
        }
        HostAuth::Key { path } => {
            let passphrase = secrets.get(&host_key_passphrase_account(&profile.name)).ok().flatten();
            let full = expand_home(path);
            let key = russh::keys::load_secret_key(&full, passphrase.as_ref().map(|p| p.as_str()))
                .map_err(|e| SshError::Key(full.display().to_string(), e.to_string()))?;
            let hash = handle.best_supported_rsa_hash().await?.flatten();
            let r = handle.authenticate_publickey(profile.user.clone(), PrivateKeyWithHashAlg::new(Arc::new(key), hash)).await?;
            if r.success() { Ok(()) } else { Err(fail("key file")) }
        }
        HostAuth::Agent => {
            #[cfg(unix)]
            let mut agent =
                russh::keys::agent::client::AgentClient::connect_env().await.map_err(|e| SshError::Agent(e.to_string()))?.dynamic();
            #[cfg(windows)]
            let mut agent = russh::keys::agent::client::AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent")
                .await
                .map_err(|e| SshError::Agent(e.to_string()))?
                .dynamic();
            let identities = agent.request_identities().await.map_err(|e| SshError::Agent(e.to_string()))?;
            if identities.is_empty() {
                return Err(SshError::Agent("the agent holds no keys".into()));
            }
            let hash = handle.best_supported_rsa_hash().await?.flatten();
            for id in identities {
                let key = id.public_key().into_owned();
                match handle.authenticate_publickey_with(profile.user.clone(), key, hash, &mut agent).await {
                    Ok(r) if r.success() => return Ok(()),
                    Ok(_) => continue,
                    Err(e) => tracing::debug!(error = %e, "agent key was not usable"),
                }
            }
            Err(fail("SSH agent"))
        }
    }
}

/// Connect, verify the host key, authenticate and start an interactive
/// shell with a PTY of the given size.
pub async fn connect_shell(profile: &HostProfile, opts: &ConnectOptions<'_>, cols: u16, rows: u16) -> Result<SshShell, SshError> {
    let trusted = KnownHosts::load(&opts.known_hosts)?;
    let (mut handle, host_key) = open(profile, Some(trusted), opts.openssh_known_hosts.clone(), opts.connect_timeout).await?;
    authenticate(&mut handle, profile, opts.secrets).await?;

    let channel = handle.channel_open_session().await?;
    channel.request_pty(false, "xterm-256color", cols as u32, rows as u32, 0, 0, &[]).await?;
    channel.request_shell(false).await?;
    let (mut reader, writer) = channel.split();
    let (tx, rx) = mpsc::channel(256);
    tokio::spawn(async move {
        loop {
            match reader.wait().await {
                Some(ChannelMsg::Data { data }) => {
                    if tx.send(SshEvent::Data(data.to_vec())).await.is_err() {
                        break;
                    }
                }
                Some(ChannelMsg::ExtendedData { data, .. }) => {
                    if tx.send(SshEvent::Data(data.to_vec())).await.is_err() {
                        break;
                    }
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    let _ = tx.send(SshEvent::Exit(exit_status)).await;
                }
                Some(ChannelMsg::Close) | None => {
                    let _ = tx.send(SshEvent::Closed).await;
                    break;
                }
                Some(_) => {}
            }
        }
    });
    Ok(SshShell { events: rx, writer, handle, host_key })
}
