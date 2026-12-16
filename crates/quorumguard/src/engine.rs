//! The QuorumGuard evaluation pipeline.
//!
//! Step numbers refer to the twelve enforcement steps in the architecture
//! document. Authentication (step 1) happens before this module is called:
//! callers pass the registered agent that the presented token resolved to.
//! Execution, recording and evidence (steps 10 to 12) happen after it, in the
//! daemon and the audit crate.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde_json::json;
use sha2::{Digest, Sha256};
use termquorum_protocol::{AgentInfo, Decision, EnvironmentClass, ExecSpec, PolicyEvaluation, RiskLevel};

use crate::paths::candidate_paths;
use crate::policy::{Policy, StrategyKind};
use crate::shell::{Analysis, Feature, analyze_argv, analyze_shell};

/// Environment variables that change how programs find or load code.
pub const LOADER_VARIABLES: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "PATH",
    "PATHEXT",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PERL5LIB",
    "PERL5OPT",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_CONFIG_GLOBAL",
    "COMSPEC",
    "PSMODULEPATH",
];

/// What is being evaluated.
#[derive(Debug, Clone)]
pub enum Subject<'a> {
    /// A structured request that TermQuorum itself will execute.
    Exec(&'a ExecSpec),
    /// A shell command string reported by an agent hook before the agent runs
    /// it in its own shell.
    Shell { command: &'a str, cwd: Option<&'a str>, environment: EnvironmentClass },
}

#[derive(Debug, Clone)]
pub struct Evaluation {
    pub result: PolicyEvaluation,
    pub analysis: Analysis,
    /// Approval strategy when the decision needs approval.
    pub strategy: Option<StrategyKind>,
    pub matched_rules: Vec<String>,
    pub resolved_cwd: Option<PathBuf>,
    pub environment: EnvironmentClass,
    pub agent_id: String,
}

fn severity(d: Decision) -> u8 {
    match d {
        Decision::Allow => 0,
        Decision::RequireApproval => 1,
        Decision::RequireIndependentReview => 2,
        Decision::RequireSandboxExecution => 3,
        Decision::Deny => 4,
    }
}

/// The stricter of two decisions.
pub fn stricter(a: Decision, b: Decision) -> Decision {
    if severity(b) > severity(a) { b } else { a }
}

fn is_absolute_any(p: &str) -> bool {
    p.starts_with('/') || p.starts_with('\\') || (p.len() >= 3 && p.as_bytes()[1] == b':' && matches!(p.as_bytes()[2], b'/' | b'\\'))
}

fn path_within(child: &Path, parent: &Path) -> bool {
    child.starts_with(parent)
}

struct Acc {
    decision: Decision,
    risk: RiskLevel,
    reasons: Vec<String>,
    rules: BTreeSet<String>,
}

impl Acc {
    fn deny(&mut self, reason: impl Into<String>) {
        self.decision = Decision::Deny;
        self.push(reason.into());
    }
    fn push(&mut self, r: String) {
        if !self.reasons.contains(&r) {
            self.reasons.push(r);
        }
    }
    fn raise(&mut self, r: RiskLevel, reason: impl Into<String>) {
        if r > self.risk {
            self.risk = r;
        }
        self.push(reason.into());
    }
}

/// Evaluates a request. Pure apart from resolving the working directory on
/// disk; the same inputs and policy always give the same decision.
pub fn evaluate(policy: &Policy, agent: &AgentInfo, subject: Subject<'_>) -> Evaluation {
    let request_id = uuid::Uuid::new_v4().to_string();
    type Prepared<'s> = (EnvironmentClass, Option<&'s str>, String, Analysis, Vec<(String, String)>);
    let (environment, cwd_in, command_line, analysis, extra_env): Prepared<'_> = match &subject {
        Subject::Exec(spec) => {
            let mut argv = vec![spec.executable.clone()];
            argv.extend(spec.args.iter().cloned());
            (
                spec.environment,
                spec.cwd.as_deref(),
                shell_words::join(&argv),
                analyze_argv(&spec.executable, &spec.args, &policy.aliases),
                spec.env.clone(),
            )
        }
        Subject::Shell { command, cwd, environment } => {
            (*environment, *cwd, command.to_string(), analyze_shell(command, &policy.aliases), Vec::new())
        }
    };
    let env_policy = policy.env(environment);
    let mut acc = Acc { decision: Decision::Allow, risk: RiskLevel::Low, reasons: Vec::new(), rules: BTreeSet::new() };

    // Step 3: normalize the working directory.
    let mut resolved_cwd = None;
    if let Some(c) = cwd_in {
        if !is_absolute_any(c) {
            acc.deny(format!("working directory must be an absolute path: {c}"));
        } else {
            match std::fs::canonicalize(c) {
                Ok(p) => resolved_cwd = Some(p),
                Err(_) if matches!(subject, Subject::Exec(_)) => acc.deny(format!("working directory does not exist: {c}")),
                Err(_) => resolved_cwd = Some(PathBuf::from(c)),
            }
        }
    }
    if analysis.features.contains(&Feature::Empty) {
        acc.deny("empty command");
    }

    // Step 4: the agent's own permissions.
    if !agent.enabled {
        acc.deny(format!("agent {} is disabled", agent.id));
    }
    if !agent.environments.contains(&environment) {
        acc.deny(format!("agent {} is not permitted in {} environments", agent.id, environment.as_str()));
    }
    let lower = |v: &Vec<String>| v.iter().map(|s| crate::shell::normalize_executable(s, &policy.aliases)).collect::<Vec<_>>();
    let denied = lower(&agent.denied_executables);
    let allowed = lower(&agent.allowed_executables);
    for seg in &analysis.segments {
        if denied.contains(&seg.executable) {
            acc.deny(format!("agent {} may not run {}", agent.id, seg.executable));
        }
        if !allowed.is_empty() && !allowed.contains(&seg.executable) {
            acc.deny(format!("{} is not in agent {}'s allowed executables", seg.executable, agent.id));
        }
    }
    if let Some(ws) = &agent.workspace {
        let ws_path = std::fs::canonicalize(ws).unwrap_or_else(|_| PathBuf::from(ws));
        match &resolved_cwd {
            Some(c) if path_within(c, &ws_path) => {}
            Some(c) => acc.deny(format!("working directory {} is outside the agent's workspace {}", c.display(), ws_path.display())),
            None if matches!(subject, Subject::Exec(_)) => acc.deny("agent has a workspace, so a working directory is required"),
            None => {}
        }
    }

    // Explicit deny and sandbox rules.
    for rule in &policy.deny {
        if rule.applies_to(environment) && analysis.segments.iter().any(|s| rule.matcher.matches(&s.executable, &s.args, &command_line)) {
            acc.rules.insert(rule.id.clone());
            acc.deny(format!("denied by rule {}: {}", rule.id, rule.reason));
        }
    }
    let mut sandbox = false;
    for rule in &policy.sandbox {
        if rule.applies_to(environment) && analysis.segments.iter().any(|s| rule.matcher.matches(&s.executable, &s.args, &command_line)) {
            acc.rules.insert(rule.id.clone());
            acc.push(format!("rule {}: {}", rule.id, rule.reason));
            sandbox = true;
        }
    }
    if analysis.features.contains(&Feature::EncodedCommand) && !sandbox {
        acc.push("encoded command cannot be reviewed".into());
        sandbox = true;
    }

    // Step 6: risk.
    let mutating_context = analysis.features.contains(&Feature::Redirection);
    for seg in &analysis.segments {
        let base = match policy.executables.get(&seg.executable) {
            Some(r) => {
                if *r > RiskLevel::Low {
                    acc.raise(*r, format!("{} is classified {}", seg.executable, r.as_str()));
                }
                *r
            }
            None => {
                let r = policy.default_risk;
                acc.raise(r, format!("{} is not classified; default risk {}", seg.executable, r.as_str()));
                r
            }
        };
        let mut seg_risk = base;
        for rule in &policy.rules {
            if rule.matcher.matches(&seg.executable, &seg.args, &command_line) {
                acc.rules.insert(rule.id.clone());
                seg_risk = seg_risk.max(rule.risk);
                acc.raise(rule.risk, format!("rule {}: {}", rule.id, rule.reason));
            }
        }
        let read_only = seg_risk == RiskLevel::Low && !mutating_context;
        let paths = candidate_paths(&seg.args, resolved_cwd.as_deref());
        for pr in &policy.paths {
            if !pr.any_access && read_only {
                continue;
            }
            if let Some(p) = paths.iter().find(|p| pr.patterns.iter().any(|pat| pat.matches(p))) {
                acc.rules.insert(pr.id.clone());
                acc.raise(pr.risk, format!("rule {}: {} ({p})", pr.id, pr.reason));
            }
        }
    }
    if analysis.features.contains(&Feature::PrivilegeEscalation) {
        acc.raise(policy.privilege_escalation, "runs with elevated privileges");
    }
    let mut loader_names: Vec<String> =
        extra_env.iter().map(|(k, _)| k.to_ascii_uppercase()).filter(|k| LOADER_VARIABLES.contains(&k.as_str())).collect();
    if let Subject::Shell { command, .. } = &subject {
        let upper = command.to_ascii_uppercase();
        for v in LOADER_VARIABLES {
            if upper.contains(&format!("{v}=")) || upper.contains(&format!("$ENV:{v}")) {
                loader_names.push(v.to_string());
            }
        }
    }
    loader_names.sort();
    loader_names.dedup();
    if !loader_names.is_empty() {
        acc.raise(policy.loader_environment, format!("sets {} which changes how programs load code", loader_names.join(", ")));
    }

    // Step 5: environment policy maps risk and ambiguity to a decision.
    let mut decision = stricter(acc.decision, env_policy.for_risk(acc.risk));
    if analysis.ambiguous() {
        let feats: Vec<&str> = analysis.features.iter().filter(|f| f.is_ambiguous()).map(|f| f.describe()).collect();
        acc.push(format!("cannot be fully analyzed: {}", feats.join(", ")));
        decision = stricter(decision, env_policy.ambiguous);
    }
    if sandbox {
        decision = stricter(decision, Decision::RequireSandboxExecution);
    }
    if agent.require_approval && decision == Decision::Allow {
        acc.push(format!("agent {} requires approval for every command", agent.id));
        decision = Decision::RequireApproval;
    }
    // The administrator's managed policy, if any, can only tighten.
    if let Some(m) = &policy.managed {
        let exes: Vec<String> = analysis.segments.iter().map(|s| s.executable.clone()).collect();
        decision = m.apply(environment, &exes, decision, &mut acc.reasons);
    }
    if decision == Decision::Allow && acc.reasons.is_empty() {
        acc.push("low risk under this environment's policy".into());
    }

    // Steps 7 and 8: which approval strategy applies.
    let strategy = match decision {
        Decision::RequireApproval => Some(policy.approval.approval_strategy),
        Decision::RequireIndependentReview => Some(policy.approval.independent_strategy),
        _ => None,
    };

    // Step 9: the digest that approvals bind to.
    let request_digest = match &subject {
        Subject::Exec(spec) => exec_digest(&request_id, &agent.id, spec, resolved_cwd.as_deref(), &policy.version),
        Subject::Shell { command, .. } => {
            shell_digest(&request_id, &agent.id, command, resolved_cwd.as_deref(), environment, &policy.version)
        }
    };

    let normalized = termquorum_privacy::redact(&command_line).text;
    Evaluation {
        result: PolicyEvaluation {
            request_id,
            request_digest,
            decision,
            risk: acc.risk,
            reasons: acc.reasons,
            ambiguous: analysis.ambiguous(),
            policy_version: policy.version.clone(),
            normalized,
        },
        analysis,
        strategy,
        matched_rules: acc.rules.into_iter().collect(),
        resolved_cwd,
        environment,
        agent_id: agent.id.clone(),
    }
}

/// Recomputes the digest of a structured request, for the check made just
/// before execution that what runs is exactly what was approved.
pub fn exec_digest(request_id: &str, agent_id: &str, spec: &ExecSpec, resolved_cwd: Option<&Path>, policy_version: &str) -> String {
    let env_digest: Vec<(String, String)> = spec.env.iter().map(|(k, v)| (k.clone(), hex::encode(Sha256::digest(v.as_bytes())))).collect();
    let doc = json!({
        "format": "termquorum-request/1",
        "type": "exec",
        "request_id": request_id,
        "agent_id": agent_id,
        "executable": spec.executable,
        "args": spec.args,
        "cwd": resolved_cwd.map(|p| p.to_string_lossy().into_owned()),
        "target": spec.target,
        "environment": spec.environment.as_str(),
        "env": env_digest,
        "timeout_secs": spec.timeout_secs,
        "policy_version": policy_version,
    });
    hex::encode(Sha256::digest(termquorum_audit::canonical::to_canonical_string(&doc).as_bytes()))
}

/// Digest of a shell command checked through an agent hook.
pub fn shell_digest(
    request_id: &str,
    agent_id: &str,
    command: &str,
    resolved_cwd: Option<&Path>,
    environment: EnvironmentClass,
    policy_version: &str,
) -> String {
    let doc = json!({
        "format": "termquorum-request/1",
        "type": "shell",
        "request_id": request_id,
        "agent_id": agent_id,
        "command": command,
        "cwd": resolved_cwd.map(|p| p.to_string_lossy().into_owned()),
        "environment": environment.as_str(),
        "policy_version": policy_version,
    });
    hex::encode(Sha256::digest(termquorum_audit::canonical::to_canonical_string(&doc).as_bytes()))
}
