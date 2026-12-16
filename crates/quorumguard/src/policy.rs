//! Policy file schema, loading and validation.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use termquorum_protocol::{Decision, EnvironmentClass, RiskLevel};

use crate::paths::PathPattern;

/// The policy shipped with TermQuorum.
pub const DEFAULT_POLICY: &str = include_str!("../../../policies/default.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrategyKind {
    Single,
    TwoIndependent,
    Majority,
    Role,
}

impl StrategyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            StrategyKind::Single => "single",
            StrategyKind::TwoIndependent => "two_independent",
            StrategyKind::Majority => "majority",
            StrategyKind::Role => "role",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskName {
    Low,
    Medium,
    High,
    Critical,
}

impl From<RiskName> for RiskLevel {
    fn from(r: RiskName) -> Self {
        match r {
            RiskName::Low => RiskLevel::Low,
            RiskName::Medium => RiskLevel::Medium,
            RiskName::High => RiskLevel::High,
            RiskName::Critical => RiskLevel::Critical,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionName {
    Allow,
    Deny,
    RequireApproval,
    RequireIndependentReview,
    RequireSandboxExecution,
}

impl From<DecisionName> for Decision {
    fn from(d: DecisionName) -> Self {
        match d {
            DecisionName::Allow => Decision::Allow,
            DecisionName::Deny => Decision::Deny,
            DecisionName::RequireApproval => Decision::RequireApproval,
            DecisionName::RequireIndependentReview => Decision::RequireIndependentReview,
            DecisionName::RequireSandboxExecution => Decision::RequireSandboxExecution,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    version: String,
    approval: RawApproval,
    environments: BTreeMap<String, RawEnv>,
    #[serde(default)]
    aliases: BTreeMap<String, String>,
    risk: RawRisk,
    #[serde(default)]
    deny: Vec<RawMatchRule>,
    #[serde(default)]
    sandbox: Vec<RawMatchRule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApproval {
    ttl_secs: u64,
    approval_strategy: StrategyKind,
    independent_strategy: StrategyKind,
    #[serde(default)]
    roles: Vec<String>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEnv {
    low: DecisionName,
    medium: DecisionName,
    high: DecisionName,
    critical: DecisionName,
    ambiguous: DecisionName,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRisk {
    default: RiskName,
    privilege_escalation: RiskName,
    loader_environment: RiskName,
    executables: RawExecutables,
    #[serde(default)]
    paths: Vec<RawPathRule>,
    #[serde(default)]
    rules: Vec<RawRiskRule>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExecutables {
    #[serde(default)]
    low: Vec<String>,
    #[serde(default)]
    medium: Vec<String>,
    #[serde(default)]
    high: Vec<String>,
    #[serde(default)]
    critical: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPathRule {
    id: String,
    risk: RiskName,
    reason: String,
    any_access: bool,
    patterns: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRiskRule {
    id: String,
    #[serde(default)]
    executables: Vec<String>,
    #[serde(default)]
    args_any: Vec<String>,
    #[serde(default)]
    args_all: Vec<String>,
    command: Option<String>,
    risk: RiskName,
    reason: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMatchRule {
    id: String,
    #[serde(default)]
    executables: Vec<String>,
    #[serde(default)]
    args_any: Vec<String>,
    #[serde(default)]
    args_all: Vec<String>,
    command: Option<String>,
    reason: String,
    /// Empty means every environment.
    #[serde(default)]
    environments: Vec<EnvironmentClass>,
}

/// Decisions for one environment class.
#[derive(Debug, Clone, Copy)]
pub struct EnvPolicy {
    pub low: Decision,
    pub medium: Decision,
    pub high: Decision,
    pub critical: Decision,
    pub ambiguous: Decision,
}

impl EnvPolicy {
    pub fn for_risk(&self, r: RiskLevel) -> Decision {
        match r {
            RiskLevel::Low => self.low,
            RiskLevel::Medium => self.medium,
            RiskLevel::High => self.high,
            RiskLevel::Critical => self.critical,
        }
    }
}

/// Conditions shared by risk, deny and sandbox rules.
#[derive(Debug, Clone)]
pub struct Matcher {
    pub executables: Vec<String>,
    pub args_any: Vec<Regex>,
    pub args_all: Vec<Regex>,
    pub command: Option<Regex>,
}

impl Matcher {
    fn build(id: &str, exes: &[String], any: &[String], all: &[String], cmd: &Option<String>) -> Result<Self> {
        let compile = |p: &String| Regex::new(p).with_context(|| format!("rule {id}: invalid pattern {p:?}"));
        if any.is_empty() && all.is_empty() && cmd.is_none() && exes.is_empty() {
            bail!("rule {id} has no conditions and would match everything");
        }
        Ok(Self {
            executables: exes.iter().map(|e| e.to_ascii_lowercase()).collect(),
            args_any: any.iter().map(compile).collect::<Result<_>>()?,
            args_all: all.iter().map(compile).collect::<Result<_>>()?,
            command: cmd.as_ref().map(compile).transpose()?,
        })
    }

    /// `exe` is the normalized executable name, `args` the arguments and
    /// `command_line` the whole request as one string.
    pub fn matches(&self, exe: &str, args: &[String], command_line: &str) -> bool {
        if !self.executables.is_empty() && !self.executables.iter().any(|e| e == exe) {
            return false;
        }
        if !self.args_any.is_empty() && !args.iter().any(|a| self.args_any.iter().any(|r| r.is_match(a))) {
            return false;
        }
        if !self.args_all.iter().all(|r| args.iter().any(|a| r.is_match(a))) {
            return false;
        }
        if let Some(c) = &self.command
            && !c.is_match(command_line)
        {
            return false;
        }
        true
    }
}

#[derive(Debug, Clone)]
pub struct RiskRule {
    pub id: String,
    pub matcher: Matcher,
    pub risk: RiskLevel,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct MatchRule {
    pub id: String,
    pub matcher: Matcher,
    pub reason: String,
    pub environments: Vec<EnvironmentClass>,
}

impl MatchRule {
    pub fn applies_to(&self, env: EnvironmentClass) -> bool {
        self.environments.is_empty() || self.environments.contains(&env)
    }
}

#[derive(Debug, Clone)]
pub struct PathRule {
    pub id: String,
    pub risk: RiskLevel,
    pub reason: String,
    pub any_access: bool,
    pub patterns: Vec<PathPattern>,
}

#[derive(Debug, Clone)]
pub struct ApprovalSettings {
    pub ttl_secs: u64,
    pub approval_strategy: StrategyKind,
    pub independent_strategy: StrategyKind,
    pub roles: Vec<String>,
}

/// A validated, ready-to-evaluate policy.
#[derive(Debug, Clone)]
pub struct Policy {
    /// `version` from the file plus the first 12 hex digits of the SHA-256 of
    /// the file's text with CRLF line endings read as LF, so any edit yields
    /// a new version and the version does not depend on the platform.
    pub version: String,
    pub approval: ApprovalSettings,
    pub environments: BTreeMap<EnvironmentClass, EnvPolicy>,
    pub aliases: BTreeMap<String, String>,
    pub default_risk: RiskLevel,
    pub privilege_escalation: RiskLevel,
    pub loader_environment: RiskLevel,
    pub executables: BTreeMap<String, RiskLevel>,
    pub paths: Vec<PathRule>,
    pub rules: Vec<RiskRule>,
    pub deny: Vec<MatchRule>,
    pub sandbox: Vec<MatchRule>,
    /// The machine's managed policy, if any. It can only make decisions
    /// stricter. See [`crate::managed`].
    pub managed: Option<std::sync::Arc<crate::managed::ManagedPolicy>>,
}

impl Policy {
    pub fn default_policy() -> Self {
        Self::parse(DEFAULT_POLICY).expect("the bundled default policy is valid")
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("policy {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let raw: RawPolicy = toml::from_str(text).context("parse policy TOML")?;
        if raw.version.trim().is_empty() {
            bail!("policy version must not be empty");
        }
        if raw.approval.ttl_secs == 0 || raw.approval.ttl_secs > 7 * 24 * 3600 {
            bail!("approval.ttl_secs must be between 1 second and 7 days");
        }
        // Line endings are normalized first, so the same policy saved with
        // CRLF on Windows and LF elsewhere has the same version.
        let normalized = text.replace("\r\n", "\n");
        let hash = hex::encode(Sha256::digest(normalized.as_bytes()));
        let version = format!("{}+{}", raw.version.trim(), &hash[..12]);

        let mut environments = BTreeMap::new();
        for (name, e) in &raw.environments {
            let class: EnvironmentClass = name.parse().map_err(|_| anyhow::anyhow!("unknown environment class {name:?}"))?;
            environments.insert(
                class,
                EnvPolicy {
                    low: e.low.into(),
                    medium: e.medium.into(),
                    high: e.high.into(),
                    critical: e.critical.into(),
                    ambiguous: e.ambiguous.into(),
                },
            );
        }
        for class in EnvironmentClass::ALL {
            if !environments.contains_key(&class) {
                bail!("policy has no [environments.{}] section", class.as_str());
            }
        }
        let strict_ok = |c: EnvironmentClass| {
            let e = environments[&c];
            e.ambiguous != Decision::Allow && e.critical != Decision::Allow && e.high != Decision::Allow
        };
        for c in [EnvironmentClass::Production, EnvironmentClass::Restricted] {
            if !strict_ok(c) {
                bail!("{} must not allow high, critical or ambiguous requests without review", c.as_str());
            }
        }

        let mut executables = BTreeMap::new();
        for (list, level) in [
            (&raw.risk.executables.low, RiskLevel::Low),
            (&raw.risk.executables.medium, RiskLevel::Medium),
            (&raw.risk.executables.high, RiskLevel::High),
            (&raw.risk.executables.critical, RiskLevel::Critical),
        ] {
            for e in list {
                let key = e.to_ascii_lowercase();
                if let Some(prev) = executables.insert(key.clone(), level)
                    && prev != level
                {
                    bail!("executable {key:?} is listed under two risk levels");
                }
            }
        }

        let rules = raw
            .risk
            .rules
            .iter()
            .map(|r| {
                Ok(RiskRule {
                    id: r.id.clone(),
                    matcher: Matcher::build(&r.id, &r.executables, &r.args_any, &r.args_all, &r.command)?,
                    risk: r.risk.into(),
                    reason: r.reason.clone(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let build_match = |rs: &[RawMatchRule]| {
            rs.iter()
                .map(|r| {
                    Ok(MatchRule {
                        id: r.id.clone(),
                        matcher: Matcher::build(&r.id, &r.executables, &r.args_any, &r.args_all, &r.command)?,
                        reason: r.reason.clone(),
                        environments: r.environments.clone(),
                    })
                })
                .collect::<Result<Vec<_>>>()
        };
        let paths = raw
            .risk
            .paths
            .iter()
            .map(|p| {
                Ok(PathRule {
                    id: p.id.clone(),
                    risk: p.risk.into(),
                    reason: p.reason.clone(),
                    any_access: p.any_access,
                    patterns: p.patterns.iter().map(|s| PathPattern::new(s)).collect::<Result<_>>()?,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let mut ids = std::collections::BTreeSet::new();
        for id in rules.iter().map(|r| &r.id).chain(paths.iter().map(|p| &p.id)) {
            if !ids.insert(id.clone()) {
                bail!("duplicate rule id {id:?}");
            }
        }

        Ok(Self {
            version,
            approval: ApprovalSettings {
                ttl_secs: raw.approval.ttl_secs,
                approval_strategy: raw.approval.approval_strategy,
                independent_strategy: raw.approval.independent_strategy,
                roles: raw.approval.roles,
            },
            environments,
            aliases: raw.aliases.into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v.to_ascii_lowercase())).collect(),
            default_risk: raw.risk.default.into(),
            privilege_escalation: raw.risk.privilege_escalation.into(),
            loader_environment: raw.risk.loader_environment.into(),
            executables,
            paths,
            rules,
            deny: build_match(&raw.deny)?,
            sandbox: build_match(&raw.sandbox)?,
            managed: None,
        })
    }

    /// Put the machine's managed policy above this one. The effective
    /// version then names the managed policy too, so approvals made under a
    /// different managed policy no longer match.
    pub fn with_managed(mut self, managed: Option<crate::managed::ManagedPolicy>) -> Self {
        if let Some(m) = managed {
            self.version = format!("{}~managed.{}", self.version, m.fingerprint);
            self.managed = Some(std::sync::Arc::new(m));
        }
        self
    }

    pub fn env(&self, class: EnvironmentClass) -> EnvPolicy {
        self.environments[&class]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_valid() {
        let p = Policy::default_policy();
        assert!(p.version.starts_with("default-"));
        assert_eq!(p.executables.get("rm"), Some(&RiskLevel::High));
        assert_eq!(p.env(EnvironmentClass::Production).ambiguous, Decision::Deny);
    }

    #[test]
    fn any_edit_changes_version() {
        let a = Policy::parse(DEFAULT_POLICY).unwrap();
        let b = Policy::parse(&format!("{DEFAULT_POLICY}\n# edit\n")).unwrap();
        assert_ne!(a.version, b.version);
    }

    #[test]
    fn crlf_and_lf_give_the_same_version() {
        let lf = Policy::parse(DEFAULT_POLICY).unwrap();
        let crlf = Policy::parse(&DEFAULT_POLICY.replace("\r\n", "\n").replace('\n', "\r\n")).unwrap();
        assert_eq!(lf.version, crlf.version);
    }

    #[test]
    fn rejects_permissive_production() {
        let bad = DEFAULT_POLICY.replacen(
            "[environments.production]\nlow = \"allow\"\nmedium = \"require_approval\"\nhigh = \"require_independent_review\"\ncritical = \"deny\"\nambiguous = \"deny\"",
            "[environments.production]\nlow = \"allow\"\nmedium = \"allow\"\nhigh = \"allow\"\ncritical = \"allow\"\nambiguous = \"allow\"",
            1,
        );
        assert_ne!(bad, DEFAULT_POLICY);
        assert!(Policy::parse(&bad).is_err());
    }

    #[test]
    fn rejects_unknown_fields_and_bad_regex() {
        assert!(Policy::parse(&format!("{DEFAULT_POLICY}\nunknown = 1\n")).is_err());
        let bad = format!("{DEFAULT_POLICY}\n[[risk.rules]]\nid = \"x\"\ncommand = \"(\"\nrisk = \"high\"\nreason = \"r\"\n");
        assert!(Policy::parse(&bad).is_err());
    }

    #[test]
    fn rejects_missing_environment() {
        let bad = DEFAULT_POLICY.replace("[environments.restricted]", "[environments.testing2]");
        assert!(Policy::parse(&bad).is_err());
    }
}
