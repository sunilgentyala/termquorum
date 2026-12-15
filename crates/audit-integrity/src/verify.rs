//! Verification of audit logs and bundles.

use std::path::Path;

use anyhow::{Context, Result};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::GENESIS_HASH;
use crate::canonical::event_hash;
use crate::keys::{key_id, parse_public_key, verify_hash_signature};

pub const BUNDLE_FORMAT: &str = "termquorum-audit-bundle/1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bundle {
    pub format: String,
    pub created_at: String,
    pub public_key: String,
    pub key_id: String,
    pub head_hash: String,
    pub event_count: u64,
    pub events: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifyIssue {
    /// 1-based position of the record in the input.
    pub index: usize,
    pub seq: Option<u64>,
    pub problem: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub events: usize,
    pub first_seq: Option<u64>,
    pub last_seq: Option<u64>,
    /// Hash of the last record. Compare it with a copy kept elsewhere to
    /// detect records removed from the end.
    pub head_hash: Option<String>,
    pub public_key: Option<String>,
    pub key_id: Option<String>,
    /// True when the key came from the caller rather than from the bundle.
    pub key_pinned: bool,
    pub issues: Vec<VerifyIssue>,
    pub warnings: Vec<String>,
}

/// Verifies records in order against `key`.
pub fn verify_events(events: &[Value], key: &VerifyingKey) -> VerifyReport {
    let mut issues = Vec::new();
    let mut warnings = Vec::new();
    let mut prev_hash: Option<String> = None;
    let mut prev_seq: Option<u64> = None;
    let mut prev_ts: Option<String> = None;
    let mut first_seq = None;

    for (i, ev) in events.iter().enumerate() {
        let index = i + 1;
        let seq = ev.get("seq").and_then(Value::as_u64);
        let mut problem = |p: String| issues.push(VerifyIssue { index, seq, problem: p });
        if !ev.is_object() {
            problem("record is not a JSON object".into());
            continue;
        }
        let Some(seq_v) = seq else {
            problem("record has no numeric seq".into());
            continue;
        };
        if first_seq.is_none() {
            first_seq = Some(seq_v);
        }
        let stored_hash = ev.get("hash").and_then(Value::as_str).unwrap_or_default();
        let stored_prev = ev.get("prev_hash").and_then(Value::as_str).unwrap_or_default();
        let signature = ev.get("signature").and_then(Value::as_str).unwrap_or_default();

        let computed = event_hash(ev);
        if computed != stored_hash {
            problem(format!("content does not match its hash (stored {stored_hash}, computed {computed})"));
        }
        if !verify_hash_signature(key, stored_hash, signature) {
            problem("signature is not valid for this public key".into());
        }
        match (&prev_hash, prev_seq) {
            (None, _) => {
                if seq_v == 1 && stored_prev != GENESIS_HASH {
                    problem("first record does not start the chain".into());
                } else if seq_v != 1 {
                    warnings.push(format!(
                        "input starts at seq {seq_v}; records before it are not included, so the start of the chain cannot be checked"
                    ));
                }
            }
            (Some(ph), Some(ps)) => {
                if seq_v != ps + 1 {
                    problem(format!("expected seq {}, found {seq_v} (records missing, duplicated or reordered)", ps + 1));
                }
                if stored_prev != ph {
                    problem("prev_hash does not match the previous record's hash".into());
                }
            }
            _ => {}
        }
        if let (Some(pt), Some(t)) = (&prev_ts, ev.get("timestamp").and_then(Value::as_str))
            && t < pt.as_str()
        {
            warnings.push(format!("seq {seq_v}: timestamp is earlier than the previous record (system clock change?)"));
        }
        prev_ts = ev.get("timestamp").and_then(Value::as_str).map(String::from);
        prev_hash = Some(stored_hash.to_string());
        prev_seq = Some(seq_v);
    }

    let pk = hex::encode(key.to_bytes());
    VerifyReport {
        ok: issues.is_empty() && !events.is_empty(),
        events: events.len(),
        first_seq,
        last_seq: prev_seq,
        head_hash: prev_hash,
        key_id: Some(key_id(&pk)),
        public_key: Some(pk),
        key_pinned: false,
        issues,
        warnings,
    }
}

/// Verifies a bundle (`.json` from `audit export`) or a raw log (`.jsonl`).
///
/// `pinned_key_hex` is the public key the records must be signed with. For a
/// bundle it is optional; without it the bundle's own key is used, which only
/// proves the bundle is internally consistent, not who produced it. For a raw
/// log, the key is read from `audit.pub` next to it when not given.
pub fn verify_path(path: &Path, pinned_key_hex: Option<&str>) -> Result<VerifyReport> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let trimmed = text.trim_start();
    let (events, embedded_key, bundle_head): (Vec<Value>, Option<String>, Option<String>) =
        if trimmed.starts_with('{') && serde_json::from_str::<Bundle>(&text).is_ok() {
            let b: Bundle = serde_json::from_str(&text)?;
            anyhow::ensure!(b.format == BUNDLE_FORMAT, "unsupported bundle format {}", b.format);
            (b.events, Some(b.public_key), Some(b.head_hash))
        } else {
            let events = text
                .lines()
                .enumerate()
                .filter(|(_, l)| !l.trim().is_empty())
                .map(|(n, l)| serde_json::from_str(l).with_context(|| format!("line {} is not valid JSON", n + 1)))
                .collect::<Result<Vec<Value>>>()?;
            let sibling = path.parent().map(|d| d.join(crate::log::PUBLIC_KEY_FILE));
            let k = sibling.and_then(|p| std::fs::read_to_string(p).ok()).map(|s| s.trim().to_string());
            (events, k, None)
        };

    let (key_hex, pinned) = match (pinned_key_hex, &embedded_key) {
        (Some(k), _) => (k.trim().to_string(), true),
        (None, Some(k)) => (k.clone(), false),
        (None, None) => anyhow::bail!("no public key: pass --public-key, or keep audit.pub next to the log"),
    };
    let key = parse_public_key(&key_hex)?;
    let mut report = verify_events(&events, &key);
    report.key_pinned = pinned;
    if let (Some(p), Some(e)) = (pinned_key_hex, &embedded_key)
        && p.trim() != e.trim()
    {
        report.warnings.push("the bundle names a different public key than the one you pinned".into());
    }
    if !pinned {
        report.warnings.push(
            "no public key was pinned, so this only shows the records are consistent with the key stored alongside them; pin the key you trust with --public-key".into(),
        );
    }
    if let Some(h) = bundle_head
        && report.head_hash.as_deref() != Some(h.as_str())
    {
        report.ok = false;
        report.issues.push(VerifyIssue {
            index: events.len(),
            seq: report.last_seq,
            problem: "bundle head_hash does not match its last record (records removed from the end?)".into(),
        });
    }
    Ok(report)
}
