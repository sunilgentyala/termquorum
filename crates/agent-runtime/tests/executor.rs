//! Executor tests with real processes (Unix only; the Windows path is
//! covered by the Windows CI job once it runs).
#![cfg(unix)]

use std::sync::Arc;
use std::time::Duration;

use termquorum_agents::executor::{ExecError, ExecLimits, run};
use tokio::sync::Notify;

fn limits(secs: u64, cap: usize) -> ExecLimits {
    ExecLimits { timeout: Duration::from_secs(secs), max_output_bytes: cap }
}

#[tokio::test]
async fn runs_without_a_shell() {
    let dir = tempfile::tempdir().unwrap();
    // `;` and `$(...)` are arguments, not shell syntax.
    let out = run("echo", &["a;".into(), "$(id)".into()], dir.path(), &[], &limits(10, 4096), Arc::new(Notify::new())).await.unwrap();
    assert!(out.success);
    assert_eq!(out.output.trim(), "a; $(id)");
    assert!(out.resolved_path.is_absolute());
}

#[tokio::test]
async fn environment_is_scrubbed() {
    // SAFETY: set before any child is spawned in this test process.
    unsafe { std::env::set_var("TQ_TEST_SECRET_SHOULD_NOT_LEAK", "x") };
    let dir = tempfile::tempdir().unwrap();
    let out = run("env", &[], dir.path(), &[("ONLY_THIS".into(), "1".into())], &limits(10, 65536), Arc::new(Notify::new())).await.unwrap();
    assert!(out.output.contains("ONLY_THIS=1"));
    assert!(out.output.contains("TERMQUORUM=1"));
    assert!(!out.output.contains("TQ_TEST_SECRET_SHOULD_NOT_LEAK"));
}

#[tokio::test]
async fn exit_codes_and_redaction() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(
        "sh",
        &["-c".into(), "echo password=hunter2hunter2; exit 7".into()],
        dir.path(),
        &[],
        &limits(10, 4096),
        Arc::new(Notify::new()),
    )
    .await
    .unwrap();
    assert_eq!(out.exit_code, Some(7));
    assert!(!out.success);
    assert!(!out.output.contains("hunter2"), "output: {}", out.output);
}

#[tokio::test]
async fn timeout_kills_the_process_group() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("survived");
    let script = format!("(sleep 2; touch {}) & sleep 30", marker.display());
    let out = run("sh", &["-c".into(), script], dir.path(), &[], &limits(1, 4096), Arc::new(Notify::new())).await.unwrap();
    assert!(out.timed_out);
    assert!(!out.success);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!marker.exists(), "background child outlived the timeout");
}

#[tokio::test]
async fn cancel_stops_the_command() {
    let dir = tempfile::tempdir().unwrap();
    let cancel = Arc::new(Notify::new());
    let c2 = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        c2.notify_one();
    });
    let out = run("sleep", &["30".into()], dir.path(), &[], &limits(60, 4096), cancel).await.unwrap();
    assert!(out.cancelled);
    assert!(out.duration_ms < 10_000);
}

#[tokio::test]
async fn output_is_capped() {
    let dir = tempfile::tempdir().unwrap();
    let out = run("head", &["-c".into(), "100000".into(), "/dev/zero".into()], dir.path(), &[], &limits(10, 1000), Arc::new(Notify::new()))
        .await
        .unwrap();
    assert!(out.success);
    assert!(out.output_truncated);
    assert!(out.output.len() <= 1000 * 3);
}

#[tokio::test]
async fn missing_and_bad_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let e = run("definitely-not-a-real-program-tq", &[], dir.path(), &[], &limits(5, 10), Arc::new(Notify::new())).await;
    assert!(matches!(e, Err(ExecError::NotFound(_))));
    let e = run("echo", &[], &dir.path().join("missing"), &[], &limits(5, 10), Arc::new(Notify::new())).await;
    assert!(matches!(e, Err(ExecError::BadCwd(_))));
}
