//! Path patterns and argument path extraction.
//!
//! Paths are compared after normalization: backslashes become `/`, letters
//! are lowercased, repeated separators collapse and `.` and `..` segments are
//! resolved lexically. Matching is therefore case-insensitive on every
//! platform, which errs toward flagging more requests, not fewer.

use std::path::Path;

use anyhow::{Context, Result};
use regex::Regex;

#[derive(Debug, Clone)]
pub struct PathPattern {
    pub source: String,
    re: Regex,
}

fn home_dir() -> Option<String> {
    std::env::var("HOME").ok().or_else(|| std::env::var("USERPROFILE").ok()).filter(|h| !h.is_empty())
}

impl PathPattern {
    /// `{home}` is replaced with the current user's home directory.
    pub fn new(pattern: &str) -> Result<Self> {
        let expanded = match (pattern.contains("{home}"), home_dir()) {
            (true, Some(h)) => pattern.replace("{home}", &h),
            _ => pattern.to_string(),
        };
        let norm = normalize_lexically(&expanded);
        let mut re = String::from("^");
        let (body, also_base) = match norm.strip_suffix("/**") {
            Some(base) if !base.is_empty() => (norm.as_str(), Some(base.to_string())),
            _ => (norm.as_str(), None),
        };
        let chars: Vec<char> = body.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            match chars[i] {
                '*' if i + 1 < chars.len() && chars[i + 1] == '*' => {
                    // "**/" also matches zero directories.
                    if i + 2 < chars.len() && chars[i + 2] == '/' {
                        re.push_str("(?:.*/)?");
                        i += 3;
                    } else {
                        re.push_str(".*");
                        i += 2;
                    }
                    continue;
                }
                '*' => re.push_str("[^/]*"),
                '?' => re.push_str("[^/]"),
                c => re.push_str(&regex::escape(&c.to_string())),
            }
            i += 1;
        }
        re.push('$');
        if let Some(base) = also_base {
            re = format!("(?:{re})|^{}$", regex::escape(&base));
        }
        Ok(Self { source: pattern.to_string(), re: Regex::new(&re).with_context(|| format!("path pattern {pattern:?}"))? })
    }

    pub fn matches(&self, normalized_path: &str) -> bool {
        self.re.is_match(normalized_path)
    }
}

/// Normalizes a path string for comparison. Works on Windows and Unix
/// spellings regardless of the host platform.
pub fn normalize_lexically(p: &str) -> String {
    let p = p.trim().trim_matches(|c| c == '"' || c == '\'');
    let lower = p.replace('\\', "/").to_lowercase();
    let absolute = lower.starts_with('/');
    let mut drive: Option<String> = None;
    let mut rest = lower.as_str();
    if rest.len() >= 2 && rest.as_bytes()[1] == b':' && rest.as_bytes()[0].is_ascii_alphabetic() {
        drive = Some(rest[..2].to_string());
        rest = &rest[2..];
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|l| *l != "..") {
                    parts.pop();
                } else if !absolute && drive.is_none() {
                    parts.push("..");
                }
            }
            s => parts.push(s),
        }
    }
    let joined = parts.join("/");
    match drive {
        Some(d) if rest.starts_with('/') || joined.is_empty() && rest.is_empty() => {
            if joined.is_empty() {
                format!("{d}/")
            } else {
                format!("{d}/{joined}")
            }
        }
        Some(d) => format!("{d}{joined}"),
        None if absolute => format!("/{joined}"),
        None if joined.is_empty() && !p.is_empty() => ".".to_string(),
        None => joined,
    }
}

/// Strings in `args` that may name a path, normalized. For `--flag=value`
/// the value is used. Relative paths are also resolved against `cwd`, and
/// `~` is also expanded to the home directory, so both spellings are checked.
pub fn candidate_paths(args: &[String], cwd: Option<&Path>) -> Vec<String> {
    let home = home_dir();
    let mut out = Vec::new();
    for a in args {
        let value = if a.starts_with('-') {
            match a.split_once('=') {
                Some((_, v)) if !v.is_empty() => v,
                _ => continue,
            }
        } else {
            a.as_str()
        };
        if value.is_empty() || value.contains("://") {
            continue;
        }
        let n = normalize_lexically(value);
        out.push(n.clone());
        if let (Some(rest), Some(h)) = (value.strip_prefix('~'), &home)
            && (rest.is_empty() || rest.starts_with('/') || rest.starts_with('\\'))
        {
            out.push(normalize_lexically(&format!("{h}{rest}")));
        }
        let looks_relative = !n.starts_with('/') && !(n.len() >= 2 && n.as_bytes()[1] == b':') && !n.starts_with('~');
        if looks_relative && let Some(cwd) = cwd {
            out.push(normalize_lexically(&format!("{}/{}", cwd.to_string_lossy(), value)));
        }
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalization() {
        assert_eq!(normalize_lexically("C:\\Windows\\System32\\"), "c:/windows/system32");
        assert_eq!(normalize_lexically("/etc/../etc/./passwd"), "/etc/passwd");
        assert_eq!(normalize_lexically("/../../"), "/");
        assert_eq!(normalize_lexically("C:\\"), "c:/");
        assert_eq!(normalize_lexically("a/b/../../.."), "..");
        assert_eq!(normalize_lexically("'/tmp/x'"), "/tmp/x");
    }

    #[test]
    fn globbing() {
        let p = PathPattern::new("**/.ssh/id_*").unwrap();
        assert!(p.matches("/home/a/.ssh/id_rsa"));
        assert!(p.matches(".ssh/id_ed25519"));
        assert!(!p.matches("/home/a/.ssh/known_hosts"));
        let etc = PathPattern::new("/etc/**").unwrap();
        assert!(etc.matches("/etc"));
        assert!(etc.matches("/etc/ssh/sshd_config"));
        assert!(!etc.matches("/etcetera"));
        let win = PathPattern::new("C:/Windows/**").unwrap();
        assert!(win.matches(&normalize_lexically("c:\\WINDOWS\\system32\\drivers")));
        let root = PathPattern::new("/").unwrap();
        assert!(root.matches("/"));
        assert!(!root.matches("/tmp"));
    }

    #[test]
    fn candidates_include_resolved_relative_paths() {
        let args = vec!["-rf".to_string(), "../../etc".to_string(), "--out=/tmp/x".to_string()];
        let c = candidate_paths(&args, Some(Path::new("/home/u/project")));
        assert!(c.contains(&"/home/etc".to_string()), "{c:?}");
        assert!(c.contains(&"/tmp/x".to_string()));
        assert!(!c.iter().any(|x| x == "-rf"));
    }
}
