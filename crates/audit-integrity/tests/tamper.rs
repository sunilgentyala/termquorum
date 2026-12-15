//! Tamper-detection tests for the audit log and bundles.

use std::io::Write;

use serde_json::Value;
use termquorum_audit::{AuditLog, AuditSigner, Bundle, EventDraft, verify_path};

fn make_log(dir: &std::path::Path, n: usize) -> (AuditLog, String) {
    let signer = AuditSigner::generate().unwrap();
    let pk = signer.public_key_hex();
    let mut log = AuditLog::open(&dir.join("audit"), signer, "tester").unwrap();
    for i in 0..n {
        log.append(
            EventDraft::new("command.decision")
                .agent("agent-1")
                .command(&format!("echo {i} DB_PASSWORD=hunter2"))
                .decision("ALLOW")
                .risk("LOW")
                .evidence("index", i as u64),
        )
        .unwrap();
    }
    (log, pk)
}

fn load_bundle(p: &std::path::Path) -> Bundle {
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn save_bundle(p: &std::path::Path, b: &Bundle) {
    std::fs::write(p, serde_json::to_string(b).unwrap()).unwrap();
}

#[test]
fn intact_bundle_verifies_with_pinned_key() {
    let dir = tempfile::tempdir().unwrap();
    let (log, pk) = make_log(dir.path(), 5);
    let out = dir.path().join("bundle.json");
    log.export(&out).unwrap();
    let r = verify_path(&out, Some(&pk)).unwrap();
    assert!(r.ok, "{r:?}");
    assert_eq!(r.events, 5);
    assert_eq!(r.first_seq, Some(1));
    assert_eq!(r.last_seq, Some(5));
    assert!(r.key_pinned);
}

#[test]
fn secrets_are_redacted_in_records() {
    let dir = tempfile::tempdir().unwrap();
    let (log, _) = make_log(dir.path(), 1);
    let raw = std::fs::read_to_string(log.path()).unwrap();
    assert!(!raw.contains("hunter2"));
    assert!(raw.contains("[REDACTED]"));
}

#[test]
fn raw_log_verifies_using_sibling_public_key() {
    let dir = tempfile::tempdir().unwrap();
    let (log, _) = make_log(dir.path(), 3);
    let r = verify_path(log.path(), None).unwrap();
    assert!(r.ok, "{r:?}");
    assert!(!r.key_pinned);
    assert!(!r.warnings.is_empty());
}

#[test]
fn edited_field_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let (log, pk) = make_log(dir.path(), 4);
    let out = dir.path().join("b.json");
    log.export(&out).unwrap();
    let mut b = load_bundle(&out);
    b.events[1]["decision"] = Value::from("DENY");
    save_bundle(&out, &b);
    let r = verify_path(&out, Some(&pk)).unwrap();
    assert!(!r.ok);
    assert!(r.issues.iter().any(|i| i.seq == Some(2) && i.problem.contains("hash")), "{:?}", r.issues);
}

#[test]
fn edit_with_recomputed_hash_fails_signature_and_chain() {
    let dir = tempfile::tempdir().unwrap();
    let (log, pk) = make_log(dir.path(), 4);
    let out = dir.path().join("b.json");
    log.export(&out).unwrap();
    let mut b = load_bundle(&out);
    b.events[1]["decision"] = Value::from("DENY");
    let h = termquorum_audit::canonical::event_hash(&b.events[1]);
    b.events[1]["hash"] = Value::from(h);
    save_bundle(&out, &b);
    let r = verify_path(&out, Some(&pk)).unwrap();
    assert!(!r.ok);
    assert!(r.issues.iter().any(|i| i.problem.contains("signature")));
    assert!(r.issues.iter().any(|i| i.seq == Some(3) && i.problem.contains("prev_hash")));
}

#[test]
fn deleted_record_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let (log, pk) = make_log(dir.path(), 5);
    let out = dir.path().join("b.json");
    log.export(&out).unwrap();
    let mut b = load_bundle(&out);
    b.events.remove(2);
    b.event_count -= 1;
    save_bundle(&out, &b);
    let r = verify_path(&out, Some(&pk)).unwrap();
    assert!(!r.ok);
    assert!(r.issues.iter().any(|i| i.problem.contains("expected seq 3")));
}

#[test]
fn reordered_records_are_detected() {
    let dir = tempfile::tempdir().unwrap();
    let (log, pk) = make_log(dir.path(), 5);
    let out = dir.path().join("b.json");
    log.export(&out).unwrap();
    let mut b = load_bundle(&out);
    b.events.swap(1, 2);
    save_bundle(&out, &b);
    assert!(!verify_path(&out, Some(&pk)).unwrap().ok);
}

#[test]
fn tail_truncation_is_detected_by_head_hash_in_bundle() {
    let dir = tempfile::tempdir().unwrap();
    let (log, pk) = make_log(dir.path(), 5);
    let out = dir.path().join("b.json");
    log.export(&out).unwrap();
    let mut b = load_bundle(&out);
    b.events.pop();
    save_bundle(&out, &b);
    let r = verify_path(&out, Some(&pk)).unwrap();
    assert!(!r.ok);
    assert!(r.issues.iter().any(|i| i.problem.contains("head_hash")));
}

#[test]
fn resigned_bundle_fails_against_pinned_key() {
    // An attacker re-signs every record with their own key and swaps the
    // bundle's public key. Pinning the original key catches it.
    let dir = tempfile::tempdir().unwrap();
    let (_log, pk) = make_log(dir.path(), 3);
    let other_dir = tempfile::tempdir().unwrap();
    let (forged, _) = make_log(other_dir.path(), 3);
    let out = dir.path().join("forged.json");
    forged.export(&out).unwrap();
    let pinned = verify_path(&out, Some(&pk)).unwrap();
    assert!(!pinned.ok);
    let unpinned = verify_path(&out, None).unwrap();
    assert!(unpinned.ok, "internally consistent without a pin");
    assert!(!unpinned.key_pinned);
}

#[test]
fn reopen_continues_the_chain() {
    let dir = tempfile::tempdir().unwrap();
    let signer_path = dir.path().join("audit.key");
    {
        let s = AuditSigner::load_or_create(&signer_path).unwrap();
        let mut log = AuditLog::open(&dir.path().join("audit"), s, "u").unwrap();
        log.append(EventDraft::new("daemon.started")).unwrap();
        log.append(EventDraft::new("session.created").session("s1")).unwrap();
    }
    let s = AuditSigner::load_or_create(&signer_path).unwrap();
    let pk = s.public_key_hex();
    let mut log = AuditLog::open(&dir.path().join("audit"), s, "u").unwrap();
    let ev = log.append(EventDraft::new("daemon.started")).unwrap();
    assert_eq!(ev.seq, 3);
    let r = verify_path(log.path(), Some(&pk)).unwrap();
    assert!(r.ok, "{r:?}");
    assert_eq!(r.events, 3);
}

#[test]
fn torn_final_record_is_removed_and_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let audit_dir = dir.path().join("audit");
    let key = dir.path().join("audit.key");
    {
        let mut log = AuditLog::open(&audit_dir, AuditSigner::load_or_create(&key).unwrap(), "u").unwrap();
        log.append(EventDraft::new("a")).unwrap();
        let mut f = std::fs::OpenOptions::new().append(true).open(log.path()).unwrap();
        f.write_all(br#"{"seq":2,"kind":"half"#).unwrap();
    }
    let s = AuditSigner::load_or_create(&key).unwrap();
    let pk = s.public_key_hex();
    let log = AuditLog::open(&audit_dir, s, "u").unwrap();
    let all = log.read_all().unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[1].kind, "audit.torn_record_removed");
    assert!(verify_path(log.path(), Some(&pk)).unwrap().ok);
}

#[test]
fn damaged_last_record_refuses_to_open() {
    let dir = tempfile::tempdir().unwrap();
    let audit_dir = dir.path().join("audit");
    let key = dir.path().join("audit.key");
    let path = {
        let mut log = AuditLog::open(&audit_dir, AuditSigner::load_or_create(&key).unwrap(), "u").unwrap();
        log.append(EventDraft::new("a")).unwrap();
        log.path().to_path_buf()
    };
    let text = std::fs::read_to_string(&path).unwrap().replace("\"kind\":\"a\"", "\"kind\":\"b\"");
    std::fs::write(&path, text).unwrap();
    assert!(AuditLog::open(&audit_dir, AuditSigner::load_or_create(&key).unwrap(), "u").is_err());
}

#[test]
fn empty_input_is_not_ok() {
    let dir = tempfile::tempdir().unwrap();
    let (log, pk) = make_log(dir.path(), 0);
    let out = dir.path().join("b.json");
    log.export(&out).unwrap();
    assert!(!verify_path(&out, Some(&pk)).unwrap().ok);
}
