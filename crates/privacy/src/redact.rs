//! Pattern-based secret redaction.

use std::sync::OnceLock;

use regex::Regex;

/// Replacement text for anything redacted.
pub const REDACTED: &str = "[REDACTED]";

/// Result of redacting a string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redaction {
    pub text: String,
    /// Names of the rules that matched, in rule order, without duplicates.
    pub rules: Vec<&'static str>,
}

impl Redaction {
    pub fn changed(&self) -> bool {
        !self.rules.is_empty()
    }
}

struct Rule {
    name: &'static str,
    re: Regex,
    /// Index of the capture group to replace. 0 replaces the whole match.
    group: usize,
}

fn rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let r = |name, pat: &str, group| Rule { name, re: Regex::new(pat).expect("valid redaction pattern"), group };
        vec![
            r(
                "private_key_block",
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
                0,
            ),
            r("aws_access_key_id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", 0),
            r("github_token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b", 0),
            r("anthropic_key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}", 0),
            r("openai_key", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}", 0),
            r("google_api_key", r"\bAIza[0-9A-Za-z_\-]{35}\b", 0),
            r("slack_token", r"\bxox[abposr]-[A-Za-z0-9\-]{10,}", 0),
            r("jwt", r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}", 0),
            r("bearer_token", r"(?i)\b(?:authorization:\s*)?bearer\s+([A-Za-z0-9._~+/\-]{16,}=*)", 1),
            r("url_credentials", r"([a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]+:)([^@\s/]+)(@)", 2),
            // KEY=value and KEY: value where the key name suggests a secret.
            r(
                "secret_assignment",
                r#"(?i)\b[A-Z0-9_\-]*(?:password|passwd|pwd|secret|token|api[_\-]?key|access[_\-]?key|private[_\-]?key|client[_\-]?secret)[A-Z0-9_\-]*\s*[=:]\s*("[^"]*"|'[^']*'|[^\s"';&|]+)"#,
                1,
            ),
            // ConvertTo-SecureString -String 'x' -AsPlainText
            r(
                "powershell_plaintext_secure_string",
                r#"(?i)convertto-securestring\s+(?:-string\s+)?("[^"]*"|'[^']*'|\S+)"#,
                1,
            ),
        ]
    })
}

/// Redacts secrets in free text such as a command line or terminal output.
pub fn redact(input: &str) -> Redaction {
    let mut text = input.to_string();
    let mut hits = Vec::new();
    for rule in rules() {
        let mut matched = false;
        let replaced = rule.re.replace_all(&text, |caps: &regex::Captures<'_>| {
            matched = true;
            let whole = caps.get(0).expect("group 0");
            match caps.get(rule.group) {
                Some(g) if rule.group != 0 => {
                    let start = g.start() - whole.start();
                    let end = g.end() - whole.start();
                    let s = whole.as_str();
                    format!("{}{}{}", &s[..start], REDACTED, &s[end..])
                }
                _ => REDACTED.to_string(),
            }
        });
        if matched {
            text = replaced.into_owned();
            hits.push(rule.name);
        }
    }
    Redaction { text, rules: hits }
}

/// Command-line flags whose following argument is a secret.
const SECRET_FLAGS: &[&str] = &[
    "--password",
    "--pass",
    "--passwd",
    "--token",
    "--api-key",
    "--apikey",
    "--secret",
    "--client-secret",
    "--access-key",
    "--secret-key",
    "-password",
    "-token",
    "-apikey",
];

/// Redacts an argument vector. Values after flags such as `--password` and
/// `--token` are replaced, `--password=x` forms are handled, and every
/// argument is also passed through [`redact`].
pub fn redact_args(args: &[String]) -> (Vec<String>, Vec<&'static str>) {
    let mut out = Vec::with_capacity(args.len());
    let mut rules_hit: Vec<&'static str> = Vec::new();
    let mut hide_next = false;
    for a in args {
        if hide_next {
            out.push(REDACTED.to_string());
            hide_next = false;
            if !rules_hit.contains(&"secret_flag") {
                rules_hit.push("secret_flag");
            }
            continue;
        }
        let lower = a.to_ascii_lowercase();
        if SECRET_FLAGS.contains(&lower.as_str()) {
            hide_next = true;
            out.push(a.clone());
            continue;
        }
        if let Some((flag, _)) = a.split_once('=')
            && SECRET_FLAGS.contains(&flag.to_ascii_lowercase().as_str())
        {
            out.push(format!("{flag}={REDACTED}"));
            if !rules_hit.contains(&"secret_flag") {
                rules_hit.push("secret_flag");
            }
            continue;
        }
        let r = redact(a);
        for name in r.rules {
            if !rules_hit.contains(&name) {
                rules_hit.push(name);
            }
        }
        out.push(r.text);
    }
    (out, rules_hit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn assert_hidden(input: &str, secret: &str, rule: &str) {
        let r = redact(input);
        assert!(!r.text.contains(secret), "{rule}: secret survived in {:?}", r.text);
        assert!(r.rules.contains(&rule), "{rule}: rules were {:?}", r.rules);
    }

    #[test]
    fn known_formats_are_redacted() {
        assert_hidden("aws configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE", "aws_access_key_id");
        let gh = format!("ghp_{}", "a".repeat(36));
        assert_hidden(&format!("git clone https://x:{gh}@github.com/o/r"), &gh, "url_credentials");
        assert_hidden(&format!("export GH={gh}"), &gh, "github_token");
        assert_hidden("curl -H 'Authorization: Bearer abcdefghijklmnop1234'", "abcdefghijklmnop1234", "bearer_token");
        assert_hidden("psql postgres://app:hunter2@db/prod", "hunter2", "url_credentials");
        assert_hidden("DB_PASSWORD=hunter2 ./run", "hunter2", "secret_assignment");
        assert_hidden("api_key: 'abc123xyz'", "abc123xyz", "secret_assignment");
        assert_hidden("$p = ConvertTo-SecureString 'P@ssw0rd!' -AsPlainText -Force", "P@ssw0rd!", "powershell_plaintext_secure_string");
        let key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n-----END OPENSSH PRIVATE KEY-----";
        assert_hidden(key, "b3BlbnNzaC1rZXk=", "private_key_block");
        assert_hidden(
            "x eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "dozjgNryP4J3",
            "jwt",
        );
        assert_hidden(&format!("sk-ant-api03-{}", "x".repeat(30)), "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "anthropic_key");
    }

    #[test]
    fn ordinary_text_is_unchanged() {
        for s in ["ls -la /tmp", "git status", "Get-ChildItem C:\\Users", "echo hello world", "cargo build --release"] {
            let r = redact(s);
            assert_eq!(r.text, s);
            assert!(!r.changed());
        }
    }

    #[test]
    fn secret_flags_in_argv() {
        let args: Vec<String> = ["login", "--password", "hunter2", "--token=abc", "--user", "bob"].iter().map(|s| s.to_string()).collect();
        let (out, rules) = redact_args(&args);
        assert_eq!(out, vec!["login", "--password", REDACTED, "--token=[REDACTED]", "--user", "bob"]);
        assert_eq!(rules, vec!["secret_flag"]);
    }

    proptest! {
        #[test]
        fn redaction_never_panics_and_is_idempotent(s in "\\PC{0,200}") {
            let once = redact(&s);
            let twice = redact(&once.text);
            prop_assert_eq!(&once.text, &twice.text);
        }

        #[test]
        fn assigned_secrets_never_survive(name in "[A-Z]{0,6}(PASSWORD|TOKEN|SECRET)", value in "[A-Za-z0-9]{6,40}") {
            let r = redact(&format!("{name}={value} cmd"));
            let needle = format!("={}", value);
            prop_assert!(!r.text.contains(&needle));
        }
    }
}
