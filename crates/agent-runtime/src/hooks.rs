//! Adapters for agent pre-execution hooks.
//!
//! Each supported agent can call an external program before it runs a shell
//! command and accept or block the command based on that program's output.
//! `termquorum hook <kind>` is that program: it reads the hook's JSON from
//! stdin, asks the daemon for a decision, and prints the reply in the shape
//! the agent expects.
//!
//! * Claude Code and Codex: `PreToolUse`; the command is in
//!   `tool_input.command`; a block is
//!   `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",...}}`.
//! * Gemini CLI: `BeforeTool` for `run_shell_command`; a block is
//!   `{"decision":"deny","reason":...}` with exit code 2 and the reason on
//!   stderr.
//!
//! On ALLOW the adapter prints nothing and exits 0, so the agent's own
//! permission prompts still apply; TermQuorum never widens what an agent may
//! do. Every other decision blocks the command and says why. When the input
//! cannot be read or the daemon cannot be reached, the adapter blocks
//! (fails closed).
//!
//! A hook only sees commands that the agent routes through its shell tool.
//! Hooks are a guard rail for cooperating agents, not a sandbox; see
//! THREAT_MODEL.md.

use serde_json::{Value, json};
use termquorum_protocol::types::{Decision, HookVerdict};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookKind {
    ClaudeCode,
    Codex,
    GeminiCli,
}

impl HookKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "claude-code" | "claude" => Some(Self::ClaudeCode),
            "codex" => Some(Self::Codex),
            "gemini-cli" | "gemini" => Some(Self::GeminiCli),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
            Self::GeminiCli => "gemini-cli",
        }
    }
}

/// What the hook asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookInput {
    /// A shell command the agent wants to run.
    Command { command: String, cwd: Option<String> },
    /// A tool that is not a shell command; TermQuorum does not decide it.
    NotShell { tool_name: String },
}

/// What the adapter should print and how it should exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

const SHELL_TOOLS: &[&str] = &["bash", "shell", "local_shell", "exec_command", "run_shell_command", "container.exec"];

/// Parse the JSON a hook writes to stdin.
pub fn parse_input(_kind: HookKind, raw: &str) -> Result<HookInput, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("hook input is not JSON: {e}"))?;
    let tool = v.get("tool_name").and_then(Value::as_str).unwrap_or("").to_string();
    let cwd = v.get("cwd").and_then(Value::as_str).map(str::to_string);
    let input = v.get("tool_input").cloned().unwrap_or(Value::Null);
    let command = match input.get("command") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Array(parts)) => {
            let words: Option<Vec<&str>> = parts.iter().map(Value::as_str).collect();
            words.map(|w| w.iter().map(|s| quote_word(s)).collect::<Vec<_>>().join(" "))
        }
        _ => None,
    };
    let is_shell = SHELL_TOOLS.contains(&tool.to_ascii_lowercase().as_str());
    match (is_shell, command) {
        (true, Some(c)) => {
            let cwd = input.get("workdir").and_then(Value::as_str).map(str::to_string).or(cwd);
            Ok(HookInput::Command { command: c, cwd })
        }
        (true, None) => Err(format!("shell tool {tool:?} sent no command")),
        (false, _) => Ok(HookInput::NotShell { tool_name: tool }),
    }
}

/// Quote one argv word for the POSIX shell grammar QuorumGuard analyzes.
fn quote_word(s: &str) -> String {
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./=:,+@%".contains(&b)) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// Render the daemon's verdict for the agent.
pub fn render_verdict(kind: HookKind, verdict: &HookVerdict) -> HookOutput {
    let e = &verdict.evaluation;
    if e.decision == Decision::Allow {
        return HookOutput { stdout: String::new(), stderr: String::new(), exit_code: 0 };
    }
    let mut reason = format!("TermQuorum {} ({} risk", e.decision.as_str(), e.risk.as_str());
    if !e.reasons.is_empty() {
        reason.push_str(": ");
        reason.push_str(&e.reasons.join("; "));
    }
    reason.push(')');
    match (&verdict.approval_id, e.decision) {
        (Some(id), _) => reason.push_str(&format!(
            ". Approval {id} is waiting for a reviewer. After it is approved \
             (termquorum approval approve {id}), run the same command again."
        )),
        (None, Decision::RequireSandboxExecution) => {
            reason.push_str(". This command needs sandboxed execution, which TermQuorum 0.1.0 does not provide.")
        }
        _ => {}
    }
    block(kind, &reason)
}

/// Block with a reason, in the agent's format.
pub fn block(kind: HookKind, reason: &str) -> HookOutput {
    match kind {
        HookKind::ClaudeCode | HookKind::Codex => HookOutput {
            stdout: json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            })
            .to_string(),
            stderr: reason.to_string(),
            exit_code: 0,
        },
        HookKind::GeminiCli => {
            HookOutput { stdout: json!({ "decision": "deny", "reason": reason }).to_string(), stderr: reason.to_string(), exit_code: 2 }
        }
    }
}

/// Output for a non-shell tool: no opinion.
pub fn pass() -> HookOutput {
    HookOutput { stdout: String::new(), stderr: String::new(), exit_code: 0 }
}

/// Output when the check could not be made at all.
pub fn fail_closed(kind: HookKind, why: &str) -> HookOutput {
    block(kind, &format!("TermQuorum could not check this command ({why}), so it is blocked."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use termquorum_protocol::types::{PolicyEvaluation, RiskLevel};

    fn verdict(decision: Decision, approval: Option<&str>) -> HookVerdict {
        HookVerdict {
            evaluation: PolicyEvaluation {
                request_id: "r".into(),
                request_digest: "d".into(),
                decision,
                risk: RiskLevel::High,
                reasons: vec!["recursive delete".into()],
                ambiguous: false,
                policy_version: "v".into(),
                normalized: "rm -rf x".into(),
            },
            approval_id: approval.map(str::to_string),
        }
    }

    #[test]
    fn claude_code_input() {
        let raw = r#"{"session_id":"s","cwd":"/w","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls -la","description":"x"}}"#;
        assert_eq!(
            parse_input(HookKind::ClaudeCode, raw).unwrap(),
            HookInput::Command { command: "ls -la".into(), cwd: Some("/w".into()) }
        );
        let edit = r#"{"tool_name":"Edit","tool_input":{"file_path":"a"}}"#;
        assert!(matches!(parse_input(HookKind::ClaudeCode, edit).unwrap(), HookInput::NotShell { .. }));
    }

    #[test]
    fn argv_command_is_quoted() {
        let raw = r#"{"tool_name":"shell","tool_input":{"command":["bash","-lc","rm -rf x; echo 'hi'"],"workdir":"/repo"}}"#;
        let HookInput::Command { command, cwd } = parse_input(HookKind::Codex, raw).unwrap() else { panic!() };
        assert_eq!(command, r#"bash -lc 'rm -rf x; echo '\''hi'\'''"#);
        assert_eq!(cwd.as_deref(), Some("/repo"));
    }

    #[test]
    fn gemini_input_and_block() {
        let raw = r#"{"hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":"git push --force"}}"#;
        assert!(matches!(parse_input(HookKind::GeminiCli, raw).unwrap(), HookInput::Command { .. }));
        let out = render_verdict(HookKind::GeminiCli, &verdict(Decision::Deny, None));
        assert_eq!(out.exit_code, 2);
        let v: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(v["decision"], "deny");
    }

    #[test]
    fn allow_is_silent_and_others_block() {
        assert_eq!(render_verdict(HookKind::ClaudeCode, &verdict(Decision::Allow, None)), pass());
        let out = render_verdict(HookKind::ClaudeCode, &verdict(Decision::RequireApproval, Some("ap-1")));
        let v: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(v["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap().contains("ap-1"));
    }

    #[test]
    fn bad_input_and_shell_without_command() {
        assert!(parse_input(HookKind::ClaudeCode, "not json").is_err());
        assert!(parse_input(HookKind::ClaudeCode, r#"{"tool_name":"Bash","tool_input":{}}"#).is_err());
        let out = fail_closed(HookKind::Codex, "daemon not running");
        assert!(out.stdout.contains("deny"));
    }
}
