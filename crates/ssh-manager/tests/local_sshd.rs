//! End-to-end tests against a real OpenSSH server started on a loopback
//! port. They need `sshd` and `ssh-keygen`; when either is missing the
//! tests print SKIPPED and return, and that is reported as a skip, not a
//! pass, in DEVELOPMENT_STATUS.md.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use termquorum_credentials::MemoryStore;
use termquorum_protocol::types::{EnvironmentClass, HostAuth, HostProfile};
use termquorum_ssh::{ConnectOptions, KnownHosts, SshError, SshEvent, TrustedKey, connect_shell, scan_host_key};

const SSHD: &str = "/usr/sbin/sshd";

struct Server {
    child: Child,
    port: u16,
    dir: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn keygen(path: &Path, kind: &str) {
    let st = Command::new("ssh-keygen").args(["-q", "-t", kind, "-N", "", "-f"]).arg(path).stdout(Stdio::null()).status().unwrap();
    assert!(st.success());
}

fn fingerprint(pubfile: &Path) -> String {
    let out = Command::new("ssh-keygen").arg("-lf").arg(pubfile).output().unwrap();
    String::from_utf8(out.stdout).unwrap().split_whitespace().nth(1).unwrap().to_string()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn start() -> Option<Server> {
    if !Path::new(SSHD).exists() || Command::new("ssh-keygen").arg("-?").output().is_err() {
        eprintln!("SKIPPED: sshd or ssh-keygen not installed");
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    keygen(&d.join("host_ed25519"), "ed25519");
    keygen(&d.join("client_ed25519"), "ed25519");
    std::fs::copy(d.join("client_ed25519.pub"), d.join("authorized_keys")).unwrap();
    let port = free_port();
    let cfg = format!(
        "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host_ed25519\nAuthorizedKeysFile {d}/authorized_keys\n\
         PasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nStrictModes no\n\
         UsePAM no\nPidFile {d}/sshd.pid\nPermitRootLogin yes\nLogLevel ERROR\n",
        d = d.display()
    );
    std::fs::write(d.join("sshd_config"), cfg).unwrap();
    // OpenSSH checks for its privilege separation directory.
    let _ = std::fs::create_dir_all("/run/sshd");
    let child = Command::new(SSHD)
        .args(["-D", "-e", "-f"])
        .arg(d.join("sshd_config"))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    // The Server guard kills and waits for sshd when it is dropped.
    let server = Server { child, port, dir };
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Some(server);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(server);
    panic!("sshd did not start");
}

fn user() -> String {
    String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout).unwrap().trim().to_string()
}

fn profile(port: u16, auth: HostAuth) -> HostProfile {
    HostProfile {
        name: "local-test".into(),
        hostname: "127.0.0.1".into(),
        port,
        user: user(),
        auth,
        environment: EnvironmentClass::Development,
        group: None,
        tags: vec![],
        favorite: false,
        description: None,
    }
}

fn opts<'a>(kh: PathBuf, openssh: Option<PathBuf>, secrets: &'a MemoryStore) -> ConnectOptions<'a> {
    ConnectOptions { known_hosts: kh, openssh_known_hosts: openssh, secrets, connect_timeout: Duration::from_secs(10) }
}

fn key_auth(s: &Server) -> HostAuth {
    HostAuth::Key { path: s.dir.path().join("client_ed25519").display().to_string() }
}

#[tokio::test]
async fn full_flow_against_real_sshd() {
    let Some(server) = start() else { return };
    let d = server.dir.path().to_path_buf();
    let expected = fingerprint(&d.join("host_ed25519.pub"));
    let secrets = MemoryStore::default();
    let p = profile(server.port, key_auth(&server));

    // 1. Scan reports the same fingerprint as ssh-keygen.
    let info = scan_host_key(&p, Duration::from_secs(10)).await.unwrap();
    assert_eq!(info.fingerprint_sha256, expected);
    assert_eq!(info.algorithm, "ssh-ed25519");

    // 2. Unknown key: refused before authentication.
    let kh = d.join("tq_known_hosts");
    match connect_shell(&p, &opts(kh.clone(), None, &secrets), 80, 24).await {
        Err(SshError::HostKeyUnknown(i)) => assert_eq!(i.fingerprint_sha256, expected),
        Err(e) => panic!("expected unknown key, got {e}"),
        Ok(_) => panic!("expected unknown key, got a connection"),
    }

    // 3. Trusted key: key file auth, real remote shell output.
    let mut known = KnownHosts::load(&kh).unwrap();
    known.trust(TrustedKey { host: info.host.clone(), algorithm: info.algorithm.clone(), fingerprint_sha256: expected.clone() }).unwrap();
    let mut shell = connect_shell(&p, &opts(kh.clone(), None, &secrets), 80, 24).await.unwrap();
    assert_eq!(shell.host_key, expected);
    shell.write(b"stty size; echo tq-$((6*7)); exit 5\n").await.unwrap();
    let mut out = Vec::new();
    let mut exit = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while let Ok(Some(ev)) = tokio::time::timeout_at(deadline, shell.events.recv()).await {
        match ev {
            SshEvent::Data(d) => out.extend(d),
            SshEvent::Exit(c) => exit = Some(c),
            SshEvent::Closed => break,
        }
    }
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("tq-42"), "remote output: {text}");
    assert!(text.contains("24 80"), "remote output: {text}");
    assert_eq!(exit, Some(5));

    // 4. A different trusted fingerprint for the same algorithm is a mismatch.
    let mut known = KnownHosts::load(&kh).unwrap();
    known
        .trust(TrustedKey {
            host: info.host.clone(),
            algorithm: info.algorithm.clone(),
            fingerprint_sha256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        })
        .unwrap();
    assert!(matches!(connect_shell(&p, &opts(kh.clone(), None, &secrets), 80, 24).await, Err(SshError::HostKeyMismatch { .. })));

    // 5. OpenSSH known_hosts: the real key is accepted, a different key is a mismatch.
    let empty = d.join("empty_known_hosts");
    let host_pub = std::fs::read_to_string(d.join("host_ed25519.pub")).unwrap();
    let key_part: Vec<&str> = host_pub.split_whitespace().take(2).collect();
    let openssh = d.join("openssh_known_hosts");
    std::fs::write(&openssh, format!("[127.0.0.1]:{} {} {}\n", server.port, key_part[0], key_part[1])).unwrap();
    let shell = connect_shell(&p, &opts(empty.clone(), Some(openssh.clone()), &secrets), 80, 24).await.unwrap();
    shell.close().await;
    keygen(&d.join("other_ed25519"), "ed25519");
    let other = std::fs::read_to_string(d.join("other_ed25519.pub")).unwrap();
    let other: Vec<&str> = other.split_whitespace().take(2).collect();
    std::fs::write(&openssh, format!("[127.0.0.1]:{} {} {}\n", server.port, other[0], other[1])).unwrap();
    assert!(matches!(
        connect_shell(&p, &opts(empty.clone(), Some(openssh), &secrets), 80, 24).await,
        Err(SshError::HostKeyMismatch { .. })
    ));
}

#[tokio::test]
async fn auth_failures_are_reported() {
    let Some(server) = start() else { return };
    let d = server.dir.path().to_path_buf();
    let secrets = MemoryStore::default();
    let p = profile(server.port, key_auth(&server));
    let info = scan_host_key(&p, Duration::from_secs(10)).await.unwrap();
    let kh = d.join("kh");
    KnownHosts::load(&kh)
        .unwrap()
        .trust(TrustedKey { host: info.host, algorithm: info.algorithm, fingerprint_sha256: info.fingerprint_sha256 })
        .unwrap();

    // Password auth with no stored password never reaches the server.
    let pw = profile(server.port, HostAuth::Password);
    assert!(matches!(connect_shell(&pw, &opts(kh.clone(), None, &secrets), 80, 24).await, Err(SshError::MissingSecret(_))));

    // A key that is not authorized is rejected by the server.
    keygen(&d.join("stranger"), "ed25519");
    let stranger = profile(server.port, HostAuth::Key { path: d.join("stranger").display().to_string() });
    assert!(matches!(connect_shell(&stranger, &opts(kh, None, &secrets), 80, 24).await, Err(SshError::AuthFailed { .. })));
}
