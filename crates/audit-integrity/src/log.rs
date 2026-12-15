//! Append-only JSONL audit log.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::GENESIS_HASH;
use crate::canonical::event_hash;
use crate::event::{AuditEvent, EventDraft};
use crate::keys::{AuditSigner, key_id};
use crate::verify::{BUNDLE_FORMAT, Bundle};

pub const LOG_FILE: &str = "audit.jsonl";
pub const PUBLIC_KEY_FILE: &str = "audit.pub";

pub struct AuditLog {
    path: PathBuf,
    file: File,
    next_seq: u64,
    prev_hash: String,
    signer: AuditSigner,
    user: String,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog").field("path", &self.path).field("next_seq", &self.next_seq).finish()
    }
}

fn now() -> String {
    format!("{:.3}", jiff::Timestamp::now())
}

impl AuditLog {
    /// Opens (or creates) the log in `dir`. The last record is checked before
    /// anything is appended. A final line without a newline, left by a crash
    /// during a write, is removed and the removal is itself recorded. Any
    /// other damage stops the log from opening, so that new records are never
    /// chained onto a log that fails verification at its head.
    pub fn open(dir: &Path, signer: AuditSigner, user: impl Into<String>) -> Result<Self> {
        termquorum_protocol::paths::ensure_private_dir(dir).with_context(|| format!("create {}", dir.display()))?;
        let path = dir.join(LOG_FILE);
        let mut opts = OpenOptions::new();
        opts.read(true).append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path).with_context(|| format!("open {}", path.display()))?;

        let mut content = String::new();
        file.read_to_string(&mut content).context("read audit log")?;
        let mut torn: Option<usize> = None;
        if !content.is_empty() && !content.ends_with('\n') {
            let keep = content.rfind('\n').map(|i| i + 1).unwrap_or(0);
            torn = Some(content.len() - keep);
            // An append-only handle cannot truncate on Windows (it lacks write
            // access to existing data), so truncate through a separate handle
            // and then reopen the log for appending.
            drop(file);
            OpenOptions::new().write(true).open(&path).and_then(|f| f.set_len(keep as u64)).context("truncate torn audit record")?;
            file = opts.open(&path).with_context(|| format!("reopen {}", path.display()))?;
            file.seek(SeekFrom::End(0))?;
            content.truncate(keep);
        }

        let (next_seq, prev_hash) = match content.lines().rev().find(|l| !l.trim().is_empty()) {
            None => (1, GENESIS_HASH.to_string()),
            Some(last) => {
                let v: Value = serde_json::from_str(last).context("last audit record is not valid JSON")?;
                let stored = v.get("hash").and_then(Value::as_str).unwrap_or_default().to_string();
                if event_hash(&v) != stored {
                    bail!(
                        "the last audit record does not match its hash; run `termquorum audit verify` and keep the file for investigation"
                    );
                }
                let seq = v.get("seq").and_then(Value::as_u64).context("last audit record has no seq")?;
                (seq + 1, stored)
            }
        };

        let pub_path = dir.join(PUBLIC_KEY_FILE);
        let pk = signer.public_key_hex();
        let existing = std::fs::read_to_string(&pub_path).unwrap_or_default();
        let key_changed = !existing.trim().is_empty() && existing.trim() != pk;
        std::fs::write(&pub_path, format!("{pk}\n")).context("write audit public key")?;

        let mut log = Self { path, file, next_seq, prev_hash, signer, user: user.into() };
        if let Some(bytes) = torn {
            log.append(EventDraft::new("audit.torn_record_removed").evidence("bytes_removed", bytes as u64))?;
        }
        if key_changed {
            log.append(
                EventDraft::new("audit.signing_key_changed")
                    .evidence("previous_key_id", key_id(existing.trim()))
                    .evidence("new_key_id", key_id(&pk)),
            )?;
        }
        Ok(log)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn public_key_hex(&self) -> String {
        self.signer.public_key_hex()
    }

    pub fn head(&self) -> (u64, &str) {
        (self.next_seq - 1, &self.prev_hash)
    }

    /// Appends one event and flushes it to disk before returning.
    pub fn append(&mut self, draft: EventDraft) -> Result<AuditEvent> {
        let mut ev = AuditEvent {
            seq: self.next_seq,
            event_id: uuid::Uuid::new_v4().to_string(),
            timestamp: now(),
            kind: draft.kind,
            user: self.user.clone(),
            session_id: draft.session_id,
            agent_id: draft.agent_id,
            target_host: draft.target_host,
            command: draft.command,
            cwd: draft.cwd,
            decision: draft.decision,
            risk: draft.risk,
            policy_version: draft.policy_version,
            exit_status: draft.exit_status,
            evidence: Value::Object(draft.evidence),
            prev_hash: self.prev_hash.clone(),
            hash: String::new(),
            signature: String::new(),
        };
        let v = serde_json::to_value(&ev)?;
        ev.hash = event_hash(&v);
        ev.signature = self.signer.sign_hash(&ev.hash);
        let mut line = serde_json::to_string(&ev)?;
        line.push('\n');
        self.file.write_all(line.as_bytes()).context("append audit record")?;
        self.file.sync_data().context("flush audit record")?;
        self.next_seq += 1;
        self.prev_hash = ev.hash.clone();
        Ok(ev)
    }

    /// All records currently in the log, oldest first.
    pub fn read_all(&self) -> Result<Vec<AuditEvent>> {
        let content = std::fs::read_to_string(&self.path)?;
        content.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).context("parse audit record")).collect()
    }

    /// The most recent `limit` records, oldest first.
    pub fn tail(&self, limit: usize) -> Result<Vec<AuditEvent>> {
        let mut all = self.read_all()?;
        let skip = all.len().saturating_sub(limit);
        Ok(all.split_off(skip))
    }

    /// Writes a self-contained bundle with every record and the public key.
    pub fn export(&self, dest: &Path) -> Result<Bundle> {
        let events: Vec<Value> = std::fs::read_to_string(&self.path)?
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        let pk = self.public_key_hex();
        let bundle = Bundle {
            format: BUNDLE_FORMAT.to_string(),
            created_at: now(),
            public_key: pk.clone(),
            key_id: key_id(&pk),
            head_hash: self.prev_hash.clone(),
            event_count: events.len() as u64,
            events,
        };
        let json = serde_json::to_string_pretty(&bundle)?;
        termquorum_protocol::paths::write_private_file(dest, json.as_bytes()).with_context(|| format!("write {}", dest.display()))?;
        Ok(bundle)
    }
}
