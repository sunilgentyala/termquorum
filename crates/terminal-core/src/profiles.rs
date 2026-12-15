//! Shell profile discovery.
//!
//! Only shells that are actually present are returned. Custom profiles from
//! the user's configuration are merged in by the daemon.

use std::path::{Path, PathBuf};

pub use termquorum_protocol::ProfileInfo as Profile;

fn profile(id: &str, name: &str, program: &Path, args: &[&str], family: &str) -> Profile {
    Profile {
        id: id.to_string(),
        name: name.to_string(),
        program: program.to_string_lossy().into_owned(),
        args: args.iter().map(|s| s.to_string()).collect(),
        family: family.to_string(),
    }
}

/// Finds `name` on `PATH`. On Windows, `name` should include its extension.
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|dir| dir.join(name)).find(|p| is_executable(p))
}

fn is_executable(p: &Path) -> bool {
    match std::fs::metadata(p) {
        Ok(m) if m.is_file() => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                m.permissions().mode() & 0o111 != 0
            }
            #[cfg(not(unix))]
            {
                true
            }
        }
        _ => false,
    }
}

/// Decodes the output of `wsl.exe --list --quiet`.
///
/// `wsl.exe` writes UTF-16LE by default; when `WSL_UTF8=1` is set it writes
/// UTF-8. Both are handled. Returns distribution names in the order listed.
pub fn parse_wsl_list(raw: &[u8]) -> Vec<String> {
    let looks_utf16 = raw.len() >= 2
        && raw.len().is_multiple_of(2)
        && (raw.starts_with(&[0xFF, 0xFE]) || raw.iter().skip(1).step_by(2).filter(|b| **b == 0).count() * 2 >= raw.len() / 2);
    let text = if looks_utf16 {
        let units: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(raw).into_owned()
    };
    text.trim_start_matches('\u{feff}').lines().map(|l| l.replace('\0', "").trim().to_string()).filter(|l| !l.is_empty()).collect()
}

/// A profile id that is safe to use in configuration and URLs.
pub fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

/// Discovers installed shells on this machine.
pub fn discover_profiles() -> Vec<Profile> {
    let mut v = Vec::new();
    #[cfg(windows)]
    windows::discover(&mut v);
    #[cfg(unix)]
    unix::discover(&mut v);
    v
}

/// The profile used when none is named.
pub fn default_profile(profiles: &[Profile]) -> Option<&Profile> {
    #[cfg(windows)]
    let order = ["pwsh", "powershell", "cmd"];
    #[cfg(not(windows))]
    let order = ["login-shell", "bash", "zsh", "sh"];
    order.iter().find_map(|id| profiles.iter().find(|p| p.id == *id)).or_else(|| profiles.first())
}

#[cfg(unix)]
mod unix {
    use super::*;

    pub(super) fn discover(v: &mut Vec<Profile>) {
        if let Ok(shell) = std::env::var("SHELL") {
            let p = PathBuf::from(&shell);
            if is_executable(&p) {
                let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or(shell.clone());
                v.push(profile("login-shell", &format!("Login shell ({name})"), &p, &["-l"], "posix"));
            }
        }
        for (id, name, bin, family) in [
            ("bash", "Bash", "bash", "posix"),
            ("zsh", "Zsh", "zsh", "posix"),
            ("fish", "Fish", "fish", "fish"),
            ("sh", "POSIX sh", "sh", "posix"),
            ("pwsh", "PowerShell 7", "pwsh", "powershell"),
        ] {
            if let Some(p) = find_in_path(bin) {
                v.push(profile(id, name, &p, &[], family));
            }
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn env_path(var: &str, rest: &[&str]) -> Option<PathBuf> {
        let mut p = PathBuf::from(std::env::var_os(var)?);
        for r in rest {
            p.push(r);
        }
        Some(p)
    }

    pub(super) fn discover(v: &mut Vec<Profile>) {
        let pwsh =
            find_in_path("pwsh.exe").or_else(|| env_path("ProgramFiles", &["PowerShell", "7", "pwsh.exe"]).filter(|p| is_executable(p)));
        if let Some(p) = pwsh {
            v.push(profile("pwsh", "PowerShell 7", &p, &["-NoLogo"], "powershell"));
        }
        if let Some(p) = env_path("SystemRoot", &["System32", "WindowsPowerShell", "v1.0", "powershell.exe"]).filter(|p| is_executable(p)) {
            v.push(profile("powershell", "Windows PowerShell", &p, &["-NoLogo"], "powershell"));
        }
        let cmd = std::env::var_os("ComSpec")
            .map(PathBuf::from)
            .or_else(|| env_path("SystemRoot", &["System32", "cmd.exe"]))
            .filter(|p| is_executable(p));
        if let Some(p) = cmd {
            v.push(profile("cmd", "Command Prompt", &p, &[], "cmd"));
        }
        let git_bash = env_path("ProgramFiles", &["Git", "bin", "bash.exe"])
            .filter(|p| is_executable(p))
            .or_else(|| env_path("LOCALAPPDATA", &["Programs", "Git", "bin", "bash.exe"]).filter(|p| is_executable(p)));
        if let Some(p) = git_bash {
            v.push(profile("git-bash", "Git Bash", &p, &["--login", "-i"], "posix"));
        }
        if let Some(wsl) = env_path("SystemRoot", &["System32", "wsl.exe"]).filter(|p| is_executable(p)) {
            let out = Command::new(&wsl)
                .args(["--list", "--quiet"])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            match out {
                Ok(o) if o.status.success() => {
                    for distro in parse_wsl_list(&o.stdout) {
                        v.push(profile(
                            &format!("wsl-{}", slug(&distro)),
                            &format!("WSL: {distro}"),
                            &wsl,
                            &["--distribution", &distro],
                            "wsl",
                        ));
                    }
                }
                Ok(o) => tracing::debug!(status = ?o.status, "wsl.exe --list returned an error; no WSL profiles"),
                Err(e) => tracing::debug!(error = %e, "wsl.exe could not run; no WSL profiles"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16le(s: &str, bom: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if bom {
            out.extend([0xFF, 0xFE]);
        }
        for u in s.encode_utf16() {
            out.extend(u.to_le_bytes());
        }
        out
    }

    #[test]
    fn wsl_utf16_output() {
        let raw = utf16le("Ubuntu-24.04\r\ndocker-desktop\r\n\r\n", false);
        assert_eq!(parse_wsl_list(&raw), vec!["Ubuntu-24.04", "docker-desktop"]);
    }

    #[test]
    fn wsl_utf16_with_bom() {
        let raw = utf16le("Debian\r\n", true);
        assert_eq!(parse_wsl_list(&raw), vec!["Debian"]);
    }

    #[test]
    fn wsl_utf8_output() {
        assert_eq!(parse_wsl_list(b"Ubuntu\nkali-linux\n"), vec!["Ubuntu", "kali-linux"]);
    }

    #[test]
    fn wsl_empty_output() {
        assert!(parse_wsl_list(b"").is_empty());
        assert!(parse_wsl_list(&utf16le("\r\n", false)).is_empty());
    }

    #[test]
    fn slug_is_safe() {
        assert_eq!(slug("Ubuntu-24.04"), "ubuntu-24-04");
        assert_eq!(slug("  My Distro!! "), "my-distro");
    }

    #[cfg(unix)]
    #[test]
    fn finds_sh_on_unix() {
        let profiles = discover_profiles();
        assert!(profiles.iter().any(|p| p.id == "sh"), "{profiles:?}");
        assert!(default_profile(&profiles).is_some());
    }
}
