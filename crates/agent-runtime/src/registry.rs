//! The agent registry, stored in `agents.toml`.
//!
//! Tokens are generated here, shown once, and stored only as a SHA-256 hash.
//! Authentication compares hashes in constant time. A token identifies one
//! agent; there is no shared or wildcard token and no inheritance between
//! agents.

use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use termquorum_protocol::types::{AgentInfo, EnvironmentClass};

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("agents file could not be read: {0}")]
    Io(#[from] std::io::Error),
    #[error("agents file is not valid: {0}")]
    Parse(String),
    #[error("agent {0} already exists")]
    Exists(String),
    #[error("no agent named {0}")]
    NotFound(String),
    #[error("agent id {0:?} is not valid: use 1 to 64 letters, digits, '-' or '_'")]
    BadId(String),
    #[error("agent token was not accepted")]
    BadToken,
    #[error("agent {0} is disabled")]
    Disabled(String),
    #[error("random number generator failed")]
    Random,
}

/// Agent kinds TermQuorum knows how to integrate with. Any other kind is
/// treated as "custom".
pub const KNOWN_KINDS: &[&str] = &["claude-code", "codex", "gemini-cli", "ollama", "mcp", "custom"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRecord {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub display_name: String,
    /// Hex SHA-256 of the agent's token. Absent means the agent can only be
    /// checked through hooks, never run commands through the daemon.
    #[serde(default)]
    pub token_sha256: Option<String>,
    #[serde(default = "default_envs")]
    pub environments: Vec<EnvironmentClass>,
    #[serde(default)]
    pub allowed_executables: Vec<String>,
    #[serde(default)]
    pub denied_executables: Vec<String>,
    #[serde(default = "default_runtime")]
    pub max_runtime_secs: u64,
    #[serde(default)]
    pub require_approval: bool,
    #[serde(default)]
    pub workspace: Option<String>,
    #[serde(default)]
    pub max_tokens: Option<u64>,
    #[serde(default)]
    pub max_cost_usd: Option<f64>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_envs() -> Vec<EnvironmentClass> {
    vec![EnvironmentClass::Development, EnvironmentClass::Testing]
}
fn default_runtime() -> u64 {
    600
}
fn default_true() -> bool {
    true
}

impl AgentRecord {
    pub fn new(id: &str, kind: &str) -> Self {
        Self {
            id: id.to_string(),
            kind: kind.to_string(),
            display_name: id.to_string(),
            token_sha256: None,
            environments: default_envs(),
            allowed_executables: Vec::new(),
            denied_executables: Vec::new(),
            max_runtime_secs: default_runtime(),
            require_approval: false,
            workspace: None,
            max_tokens: None,
            max_cost_usd: None,
            enabled: true,
        }
    }

    pub fn info(&self) -> AgentInfo {
        AgentInfo {
            id: self.id.clone(),
            kind: self.kind.clone(),
            display_name: if self.display_name.is_empty() { self.id.clone() } else { self.display_name.clone() },
            environments: self.environments.clone(),
            allowed_executables: self.allowed_executables.clone(),
            denied_executables: self.denied_executables.clone(),
            max_runtime_secs: self.max_runtime_secs,
            require_approval: self.require_approval,
            workspace: self.workspace.clone(),
            max_tokens: self.max_tokens,
            max_cost_usd: self.max_cost_usd,
            enabled: self.enabled,
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    agent: Vec<AgentRecord>,
}

#[derive(Debug, Default, Clone)]
pub struct AgentRegistry {
    agents: Vec<AgentRecord>,
}

pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl AgentRegistry {
    pub fn parse(text: &str) -> Result<Self, RegistryError> {
        let file: File = toml::from_str(text).map_err(|e| RegistryError::Parse(e.to_string()))?;
        let mut reg = Self::default();
        for a in file.agent {
            if !valid_id(&a.id) {
                return Err(RegistryError::BadId(a.id));
            }
            if reg.get(&a.id).is_some() {
                return Err(RegistryError::Exists(a.id));
            }
            if let Some(h) = &a.token_sha256
                && (h.len() != 64 || hex::decode(h).is_err())
            {
                return Err(RegistryError::Parse(format!("agent {}: token_sha256 must be 64 hex characters", a.id)));
            }
            reg.agents.push(a);
        }
        Ok(reg)
    }

    /// Load from `path`; a missing file is an empty registry.
    pub fn load(path: &Path) -> Result<Self, RegistryError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn to_toml(&self) -> String {
        let header = "# TermQuorum agent registry. Tokens are stored only as SHA-256 hashes.\n\n";
        let body = toml::to_string_pretty(&File { agent: self.agents.clone() }).unwrap_or_default();
        format!("{header}{body}")
    }

    pub fn save(&self, path: &Path) -> Result<(), RegistryError> {
        termquorum_protocol::paths::write_private_file(path, self.to_toml().as_bytes())?;
        Ok(())
    }

    pub fn list(&self) -> &[AgentRecord] {
        &self.agents
    }

    pub fn get(&self, id: &str) -> Option<&AgentRecord> {
        self.agents.iter().find(|a| a.id == id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut AgentRecord> {
        self.agents.iter_mut().find(|a| a.id == id)
    }

    /// Add an agent and return its new token. The token is not stored and
    /// cannot be shown again; rotate it if it is lost.
    pub fn add(&mut self, mut record: AgentRecord) -> Result<String, RegistryError> {
        if !valid_id(&record.id) {
            return Err(RegistryError::BadId(record.id));
        }
        if self.get(&record.id).is_some() {
            return Err(RegistryError::Exists(record.id));
        }
        let token = new_token()?;
        record.token_sha256 = Some(hash_token(&token));
        self.agents.push(record);
        Ok(token)
    }

    pub fn rotate_token(&mut self, id: &str) -> Result<String, RegistryError> {
        let token = new_token()?;
        let rec = self.get_mut(id).ok_or_else(|| RegistryError::NotFound(id.to_string()))?;
        rec.token_sha256 = Some(hash_token(&token));
        Ok(token)
    }

    pub fn remove(&mut self, id: &str) -> Result<(), RegistryError> {
        let before = self.agents.len();
        self.agents.retain(|a| a.id != id);
        if self.agents.len() == before {
            return Err(RegistryError::NotFound(id.to_string()));
        }
        Ok(())
    }

    /// Check an agent's token. The error does not say whether the agent
    /// exists, so a caller cannot probe for agent names.
    pub fn authenticate(&self, id: &str, token: &str) -> Result<&AgentRecord, RegistryError> {
        let presented = Sha256::digest(token.as_bytes());
        // Compare against a fixed dummy when the agent is unknown, so the
        // work done does not depend on whether the id exists.
        let dummy = [0u8; 32];
        let (stored, rec) = match self.get(id).and_then(|r| r.token_sha256.as_deref().map(|h| (h, r))) {
            Some((h, r)) => (hex::decode(h).unwrap_or_else(|_| dummy.to_vec()), Some(r)),
            None => (dummy.to_vec(), None),
        };
        let ok: bool = presented.as_slice().ct_eq(&stored).into();
        match (ok, rec) {
            (true, Some(r)) if r.enabled => Ok(r),
            (true, Some(r)) => Err(RegistryError::Disabled(r.id.clone())),
            _ => Err(RegistryError::BadToken),
        }
    }

    /// Find the agent that a hook token belongs to, for a given hook kind.
    pub fn authenticate_hook(&self, kind: &str, token: &str) -> Result<&AgentRecord, RegistryError> {
        let presented = hash_token(token);
        let presented_bytes = hex::decode(&presented).unwrap_or_default();
        let mut found = None;
        for rec in &self.agents {
            let Some(h) = rec.token_sha256.as_deref() else { continue };
            let stored = hex::decode(h).unwrap_or_default();
            if bool::from(presented_bytes.ct_eq(&stored)) && rec.kind == kind {
                found = Some(rec);
            }
        }
        match found {
            Some(r) if r.enabled => Ok(r),
            Some(r) => Err(RegistryError::Disabled(r.id.clone())),
            None => Err(RegistryError::BadToken),
        }
    }
}

/// The identity used for a hook check that carries no token. It is never
/// stored, can never run commands through the daemon, and is limited to
/// development and testing environments.
pub fn unregistered_hook_agent(kind: &str) -> AgentInfo {
    let mut rec = AgentRecord::new(&format!("{kind}-unregistered"), kind);
    rec.display_name = format!("{kind} (no TermQuorum token)");
    rec.info()
}

fn new_token() -> Result<String, RegistryError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| RegistryError::Random)?;
    Ok(format!("tqa_{}", hex::encode(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_authenticate_rotate() {
        let mut reg = AgentRegistry::default();
        let token = reg.add(AgentRecord::new("builder", "custom")).unwrap();
        assert!(token.starts_with("tqa_") && token.len() == 68);
        assert_eq!(reg.authenticate("builder", &token).unwrap().id, "builder");
        assert!(matches!(reg.authenticate("builder", "tqa_wrong"), Err(RegistryError::BadToken)));
        assert!(matches!(reg.authenticate("nobody", &token), Err(RegistryError::BadToken)));
        let t2 = reg.rotate_token("builder").unwrap();
        assert!(reg.authenticate("builder", &token).is_err());
        assert!(reg.authenticate("builder", &t2).is_ok());
        assert!(!reg.to_toml().contains(&t2), "plain token must never be written");
    }

    #[test]
    fn tokens_do_not_cross_agents() {
        let mut reg = AgentRegistry::default();
        let a = reg.add(AgentRecord::new("a", "claude-code")).unwrap();
        let _b = reg.add(AgentRecord::new("b", "codex")).unwrap();
        assert!(reg.authenticate("b", &a).is_err());
        assert!(reg.authenticate_hook("codex", &a).is_err());
        assert_eq!(reg.authenticate_hook("claude-code", &a).unwrap().id, "a");
    }

    #[test]
    fn disabled_agent_cannot_act() {
        let mut reg = AgentRegistry::default();
        let t = reg.add(AgentRecord::new("x", "custom")).unwrap();
        reg.get_mut("x").unwrap().enabled = false;
        assert!(matches!(reg.authenticate("x", &t), Err(RegistryError::Disabled(_))));
    }

    #[test]
    fn round_trip_and_validation() {
        let mut reg = AgentRegistry::default();
        let mut rec = AgentRecord::new("deploy-bot", "custom");
        rec.environments = vec![EnvironmentClass::Staging];
        rec.allowed_executables = vec!["kubectl".into()];
        reg.add(rec).unwrap();
        let back = AgentRegistry::parse(&reg.to_toml()).unwrap();
        assert_eq!(back.get("deploy-bot").unwrap().environments, vec![EnvironmentClass::Staging]);
        assert!(matches!(reg.add(AgentRecord::new("deploy-bot", "custom")), Err(RegistryError::Exists(_))));
        assert!(matches!(reg.add(AgentRecord::new("bad id", "custom")), Err(RegistryError::BadId(_))));
        assert!(AgentRegistry::parse("[[agent]]\nid = \"a\"\nkind = \"custom\"\nsurprise = 1\n").is_err());
    }

    #[test]
    fn unregistered_hook_identity_is_limited() {
        let a = unregistered_hook_agent("claude-code");
        assert_eq!(a.id, "claude-code-unregistered");
        assert_eq!(a.environments, vec![EnvironmentClass::Development, EnvironmentClass::Testing]);
    }
}
