//! Managed policy: a machine-wide policy that an administrator owns.
//!
//! An organization (an IT department, a university lab) can place a
//! managed policy on a machine. It sits above each user's own
//! `policy.toml`: for every request QuorumGuard takes the stricter of the
//! two, so a user can tighten what the managed policy allows but never
//! loosen it.
//!
//! The file is read from a fixed, machine-wide path. No flag, environment
//! variable or setting points TermQuorum at another file or turns it off.
//!
//! * Linux and other Unix: `/etc/termquorum/managed-policy.toml`
//! * macOS: `/Library/Application Support/TermQuorum/managed-policy.toml`
//! * Windows: `%ProgramData%\TermQuorum\managed-policy.toml`
//!
//! The file and its folder must be owned by an administrator (root on Unix;
//! Administrators, SYSTEM or TrustedInstaller on Windows), and on Unix must
//! not be writable by group or others or be a symbolic link. A file that
//! fails these checks, or does not parse, puts TermQuorum in lockdown:
//! agent requests are denied, SSH connections are refused and sessions are
//! recorded, because the intended policy cannot be known.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use termquorum_protocol::{Decision, EnvironmentClass};

use crate::engine::stricter;
use crate::policy::DecisionName;

/// Name of the managed policy file in its machine-wide folder.
pub const FILE_NAME: &str = "managed-policy.toml";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManaged {
    version: u32,
    #[serde(default)]
    managed_by: Option<String>,
    #[serde(default = "yes")]
    allow_agents: bool,
    #[serde(default = "yes")]
    allow_ssh: bool,
    #[serde(default)]
    record_sessions: bool,
    #[serde(default)]
    minimum_decision: BTreeMap<EnvironmentClass, DecisionName>,
    #[serde(default)]
    deny_executables: Vec<String>,
}

fn yes() -> bool {
    true
}

/// Where the managed policy came from and whether it can be used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum ManagedState {
    /// The file was read, its ownership checked, and it parsed.
    Trusted,
    /// The file exists but others could have written it.
    Untrusted { reason: String },
    /// The file is trusted but does not parse or has unsupported values.
    Invalid { reason: String },
}

/// A loaded managed policy, or the lockdown that stands in for one.
#[derive(Debug, Clone, Serialize)]
pub struct ManagedPolicy {
    pub path: PathBuf,
    #[serde(flatten)]
    pub state: ManagedState,
    pub managed_by: String,
    pub allow_agents: bool,
    pub allow_ssh: bool,
    pub record_sessions: bool,
    pub minimum_decision: BTreeMap<EnvironmentClass, Decision>,
    pub deny_executables: Vec<String>,
    /// First 12 hex digits of the SHA-256 of the file's text (LF line
    /// endings), or `lockdown`. Part of the effective policy version, so an
    /// approval made under one managed policy is void under another.
    pub fingerprint: String,
}

impl ManagedPolicy {
    /// The machine-wide path for this platform, or `None` where it cannot be
    /// determined (Windows without `ProgramData`).
    pub fn system_path() -> Option<PathBuf> {
        #[cfg(windows)]
        {
            std::env::var_os("ProgramData").map(|p| PathBuf::from(p).join("TermQuorum").join(FILE_NAME))
        }
        #[cfg(target_os = "macos")]
        {
            Some(PathBuf::from("/Library/Application Support/TermQuorum").join(FILE_NAME))
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            Some(PathBuf::from("/etc/termquorum").join(FILE_NAME))
        }
    }

    /// Load the machine's managed policy. `None` when there is no file.
    pub fn load_system() -> Option<Self> {
        let path = Self::system_path()?;
        Self::load(&path, true)
    }

    /// Load from `path`. With `check_owner`, the ownership and permission
    /// checks above apply; tests of parsing pass `false`.
    pub fn load(path: &Path, check_owner: bool) -> Option<Self> {
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => return Some(Self::lockdown(path, ManagedState::Untrusted { reason: format!("cannot read it: {e}") })),
            Ok(_) => {}
        }
        if check_owner && let Err(reason) = trust::check(path) {
            return Some(Self::lockdown(path, ManagedState::Untrusted { reason }));
        }
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => return Some(Self::lockdown(path, ManagedState::Untrusted { reason: format!("cannot read it: {e}") })),
        };
        match Self::parse(path, &text) {
            Ok(m) => Some(m),
            Err(e) => Some(Self::lockdown(path, ManagedState::Invalid { reason: format!("{e:#}") })),
        }
    }

    /// Parse the text of a managed policy file.
    pub fn parse(path: &Path, text: &str) -> Result<Self> {
        let raw: RawManaged = toml::from_str(text).context("parse managed policy TOML")?;
        if raw.version != 1 {
            bail!("version must be 1");
        }
        let mut deny = Vec::new();
        for e in &raw.deny_executables {
            let n = crate::shell::normalize_executable(e, &BTreeMap::new());
            if n.is_empty() {
                bail!("deny_executables has an empty name");
            }
            if !deny.contains(&n) {
                deny.push(n);
            }
        }
        let normalized = text.replace("\r\n", "\n");
        let hash = hex::encode(Sha256::digest(normalized.as_bytes()));
        Ok(Self {
            path: path.to_path_buf(),
            state: ManagedState::Trusted,
            managed_by: raw
                .managed_by
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "your administrator".into()),
            allow_agents: raw.allow_agents,
            allow_ssh: raw.allow_ssh,
            record_sessions: raw.record_sessions,
            minimum_decision: raw.minimum_decision.into_iter().map(|(k, v)| (k, v.into())).collect(),
            deny_executables: deny,
            fingerprint: hash[..12].to_string(),
        })
    }

    fn lockdown(path: &Path, state: ManagedState) -> Self {
        Self {
            path: path.to_path_buf(),
            state,
            managed_by: "the managed policy".into(),
            allow_agents: false,
            allow_ssh: false,
            record_sessions: true,
            minimum_decision: EnvironmentClass::ALL.iter().map(|e| (*e, Decision::Deny)).collect(),
            deny_executables: Vec::new(),
            fingerprint: "lockdown".into(),
        }
    }

    pub fn is_lockdown(&self) -> bool {
        self.state != ManagedState::Trusted
    }

    /// Why this policy is in lockdown, for messages.
    pub fn lockdown_reason(&self) -> Option<String> {
        match &self.state {
            ManagedState::Trusted => None,
            ManagedState::Untrusted { reason } => {
                Some(format!("the managed policy at {} is not trusted ({reason}), so TermQuorum is locked down", self.path.display()))
            }
            ManagedState::Invalid { reason } => {
                Some(format!("the managed policy at {} is not valid ({reason}), so TermQuorum is locked down", self.path.display()))
            }
        }
    }

    /// Apply the managed policy to a decision the user's policy reached.
    /// Returns the stricter decision and adds a reason for each tightening.
    pub fn apply(&self, environment: EnvironmentClass, executables: &[String], decision: Decision, reasons: &mut Vec<String>) -> Decision {
        let mut push = |r: String| {
            if !reasons.contains(&r) {
                reasons.push(r);
            }
        };
        if let Some(r) = self.lockdown_reason() {
            push(r);
            return Decision::Deny;
        }
        let mut d = decision;
        if !self.allow_agents {
            push(format!("agent execution is turned off on this machine by {}", self.managed_by));
            d = Decision::Deny;
        }
        for exe in executables {
            if self.deny_executables.contains(exe) {
                push(format!("{exe} is blocked on this machine by {}", self.managed_by));
                d = Decision::Deny;
            }
        }
        if let Some(min) = self.minimum_decision.get(&environment) {
            let next = stricter(d, *min);
            if next != d {
                push(format!("{} sets at least {} for {} environments", self.managed_by, min.as_str(), environment.as_str()));
            }
            d = next;
        }
        d
    }

    /// The refusal message when SSH is not allowed, or `None` if it is.
    pub fn ssh_refusal(&self) -> Option<String> {
        if let Some(r) = self.lockdown_reason() {
            return Some(r);
        }
        (!self.allow_ssh).then(|| format!("SSH connections are turned off on this machine by {}", self.managed_by))
    }
}

#[cfg(unix)]
mod trust {
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    fn check_one(p: &Path, what: &str) -> Result<(), String> {
        let m = std::fs::symlink_metadata(p).map_err(|e| format!("cannot inspect the {what}: {e}"))?;
        if m.file_type().is_symlink() {
            return Err(format!("the {what} is a symbolic link"));
        }
        if m.uid() != 0 {
            return Err(format!("the {what} is owned by user id {}, not root", m.uid()));
        }
        if m.mode() & 0o022 != 0 {
            return Err(format!("the {what} can be written by group or others (mode {:o})", m.mode() & 0o7777));
        }
        Ok(())
    }

    /// Permission problems that make a file untrusted, whoever owns it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn permission_problem(p: &Path) -> Option<String> {
        let m = std::fs::symlink_metadata(p).ok()?;
        if m.file_type().is_symlink() {
            return Some("it is a symbolic link".into());
        }
        (m.mode() & 0o022 != 0).then(|| format!("it can be written by group or others (mode {:o})", m.mode() & 0o7777))
    }

    pub fn check(path: &Path) -> Result<(), String> {
        check_one(path, "file")?;
        if let Some(dir) = path.parent() {
            check_one(dir, "folder")?;
        }
        Ok(())
    }
}

#[cfg(windows)]
mod trust {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};

    /// Administrators, SYSTEM and TrustedInstaller.
    const TRUSTED_OWNERS: &[&str] = &["S-1-5-32-544", "S-1-5-18", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"];

    fn owner_sid(p: &Path) -> Result<String, String> {
        let wide: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut owner: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: wide is NUL-terminated; out pointers are valid; sd is freed below.
        let rc = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("cannot read its owner (error {rc})"));
        }
        let mut s: *mut u16 = std::ptr::null_mut();
        // SAFETY: owner points into sd, which is still alive.
        let ok = unsafe { ConvertSidToStringSidW(owner, &mut s) };
        let result = if ok == 0 || s.is_null() {
            Err("cannot read its owner".to_string())
        } else {
            // SAFETY: s is a NUL-terminated wide string from the system.
            let len = unsafe { (0..).take_while(|i| *s.add(*i) != 0).count() };
            let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(s, len) });
            // SAFETY: allocated by ConvertSidToStringSidW.
            unsafe { LocalFree(s as _) };
            Ok(text)
        };
        // SAFETY: allocated by GetNamedSecurityInfoW.
        unsafe { LocalFree(sd as _) };
        result
    }

    fn check_one(p: &Path, what: &str) -> Result<(), String> {
        let m = std::fs::symlink_metadata(p).map_err(|e| format!("cannot inspect the {what}: {e}"))?;
        if m.file_type().is_symlink() {
            return Err(format!("the {what} is a symbolic link"));
        }
        let sid = owner_sid(p).map_err(|e| format!("the {what}: {e}"))?;
        if !TRUSTED_OWNERS.contains(&sid.as_str()) {
            return Err(format!("the {what} is owned by {sid}, not Administrators, SYSTEM or TrustedInstaller"));
        }
        Ok(())
    }

    pub fn check(path: &Path) -> Result<(), String> {
        check_one(path, "file")?;
        if let Some(dir) = path.parent() {
            check_one(dir, "folder")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
version = 1
managed_by = "Example University IT"
allow_ssh = false
record_sessions = true
deny_executables = ["curl", "Invoke-WebRequest.exe"]

[minimum_decision]
production = "require_independent_review"
staging = "require_approval"
"#;

    fn sample() -> ManagedPolicy {
        ManagedPolicy::parse(Path::new("/etc/termquorum/managed-policy.toml"), SAMPLE).unwrap()
    }

    #[test]
    fn shipped_example_parses() {
        let text = include_str!("../../../policies/managed-policy.example.toml");
        let m = ManagedPolicy::parse(Path::new("example"), text).unwrap();
        assert_eq!(m.state, ManagedState::Trusted);
        assert_eq!(m.minimum_decision.get(&EnvironmentClass::Restricted), Some(&Decision::Deny));
    }

    #[test]
    fn parses_and_fingerprints() {
        let m = sample();
        assert_eq!(m.state, ManagedState::Trusted);
        assert_eq!(m.managed_by, "Example University IT");
        assert!(m.allow_agents);
        assert!(!m.allow_ssh);
        assert!(m.record_sessions);
        assert_eq!(m.deny_executables, vec!["curl".to_string(), "invoke-webrequest".to_string()]);
        assert_eq!(m.fingerprint.len(), 12);
        let crlf = ManagedPolicy::parse(Path::new("x"), &SAMPLE.replace('\n', "\r\n")).unwrap();
        assert_eq!(m.fingerprint, crlf.fingerprint);
    }

    #[test]
    fn rejects_unknown_keys_and_versions() {
        assert!(ManagedPolicy::parse(Path::new("x"), "version = 1\nallow_everything = true\n").is_err());
        assert!(ManagedPolicy::parse(Path::new("x"), "version = 2\n").is_err());
    }

    #[test]
    fn only_tightens() {
        let m = sample();
        let mut r = Vec::new();
        assert_eq!(m.apply(EnvironmentClass::Production, &["git".into()], Decision::Allow, &mut r), Decision::RequireIndependentReview);
        assert_eq!(r.len(), 1);
        let mut r = Vec::new();
        assert_eq!(m.apply(EnvironmentClass::Production, &["git".into()], Decision::Deny, &mut r), Decision::Deny);
        assert!(r.is_empty());
        let mut r = Vec::new();
        assert_eq!(m.apply(EnvironmentClass::Development, &["curl".into()], Decision::Allow, &mut r), Decision::Deny);
        let mut r = Vec::new();
        assert_eq!(m.apply(EnvironmentClass::Development, &["git".into()], Decision::Allow, &mut r), Decision::Allow);
        assert!(m.ssh_refusal().is_some());
    }

    #[test]
    fn agents_off_denies_everything() {
        let m = ManagedPolicy::parse(Path::new("x"), "version = 1\nallow_agents = false\n").unwrap();
        let mut r = Vec::new();
        assert_eq!(m.apply(EnvironmentClass::Development, &["ls".into()], Decision::Allow, &mut r), Decision::Deny);
        assert!(m.ssh_refusal().is_none());
    }

    #[test]
    fn missing_file_is_no_policy() {
        let dir = tempfile::tempdir().unwrap();
        assert!(ManagedPolicy::load(&dir.path().join(FILE_NAME), true).is_none());
    }

    #[test]
    fn invalid_file_locks_down() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(FILE_NAME);
        std::fs::write(&p, "version = 1\nallow_agents = maybe\n").unwrap();
        let m = ManagedPolicy::load(&p, false).unwrap();
        assert!(matches!(m.state, ManagedState::Invalid { .. }));
        assert!(m.is_lockdown());
        let mut r = Vec::new();
        assert_eq!(m.apply(EnvironmentClass::Development, &["ls".into()], Decision::Allow, &mut r), Decision::Deny);
        assert!(r[0].contains("not valid"));
        assert!(m.ssh_refusal().is_some());
        assert!(m.record_sessions);
    }

    #[cfg(unix)]
    #[test]
    fn writable_or_linked_file_is_untrusted() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(FILE_NAME);
        std::fs::write(&p, "version = 1\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
        // Whoever runs the test, a world-writable file is never trusted.
        assert!(trust::permission_problem(&p).is_some());
        let m = ManagedPolicy::load(&p, true).unwrap();
        assert!(matches!(m.state, ManagedState::Untrusted { .. }));
        assert!(m.is_lockdown());

        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(trust::permission_problem(&link).unwrap().contains("symbolic link"));
        assert!(ManagedPolicy::load(&link, true).unwrap().is_lockdown());
    }

    #[cfg(unix)]
    #[test]
    fn file_not_owned_by_root_is_untrusted() {
        // Only meaningful when the test does not run as root.
        // SAFETY: getuid has no preconditions.
        if unsafe { libc_getuid() } == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(FILE_NAME);
        std::fs::write(&p, "version = 1\n").unwrap();
        let m = ManagedPolicy::load(&p, true).unwrap();
        match m.state {
            ManagedState::Untrusted { reason } => assert!(reason.contains("not root"), "{reason}"),
            other => panic!("expected untrusted, got {other:?}"),
        }
    }

    #[cfg(unix)]
    unsafe extern "C" {
        #[link_name = "getuid"]
        fn libc_getuid() -> u32;
    }
}
