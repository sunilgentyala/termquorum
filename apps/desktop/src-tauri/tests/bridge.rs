//! The desktop bridge against a real in-process daemon over the local IPC
//! endpoint. No webview is involved; these tests cover the Rust side of the
//! app. Unix only for now, like the daemon tests.

#![cfg(unix)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use termquorum_agents::registry::{AgentRecord, AgentRegistry};
use termquorum_credentials::MemoryStore;
use termquorum_desktop::bridge::{Bridge, BridgeEvent, allowed};
use termquorum_protocol::*;

struct Harness {
    _dir: tempfile::TempDir,
    paths: Paths,
    agent_token: String,
}

async fn start() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::under(dir.path().to_path_buf());
    paths.ensure().unwrap();
    let mut reg = AgentRegistry::default();
    let mut rec = AgentRecord::new("builder", "custom");
    rec.environments = vec![EnvironmentClass::Development];
    let agent_token = reg.add(rec).unwrap();
    reg.save(&paths.agents_file()).unwrap();
    let daemon = termquorum_daemon::Daemon::open(paths.clone(), Some(Arc::new(MemoryStore::default()))).unwrap();
    tokio::spawn(termquorum_daemon::server::serve(daemon));
    for _ in 0..100 {
        if endpoint::connect(&paths).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Harness { _dir: dir, paths, agent_token }
}

type Seen = Arc<Mutex<Vec<BridgeEvent>>>;

fn bridge(paths: &Paths) -> (Bridge, Seen) {
    let seen: Seen = Arc::default();
    let s2 = seen.clone();
    let b = Bridge::new(paths.clone(), false, Arc::new(move |e| s2.lock().unwrap().push(e)));
    (b, seen)
}

fn output_text(seen: &Seen, session: &str) -> String {
    let mut out = String::new();
    for e in seen.lock().unwrap().iter() {
        if let BridgeEvent::Daemon { event: Event::Output { session_id, data_b64 } } = e
            && session_id == session
        {
            out.push_str(&String::from_utf8_lossy(&base64::engine::general_purpose::STANDARD.decode(data_b64).unwrap()));
        }
    }
    out
}

async fn wait_for(seen: &Seen, session: &str, needle: &str, scrollback: &str) {
    for _ in 0..200 {
        if format!("{scrollback}{}", output_text(seen, session)).contains(needle) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never saw {needle:?}; got {:?}", output_text(seen, session));
}

#[test]
fn webview_cannot_reach_agent_or_admin_requests() {
    let spec = ExecSpec {
        executable: "echo".into(),
        args: vec![],
        cwd: None,
        target: "local".into(),
        environment: EnvironmentClass::Development,
        env: vec![],
        timeout_secs: None,
    };
    assert!(!allowed(&Request::AgentRun { agent_id: "a".into(), agent_token: "t".into(), spec: spec.clone() }));
    assert!(!allowed(&Request::Shutdown));
    assert!(!allowed(&Request::Hello { token: "x".into(), client: "x".into(), protocol: 1 }));
    assert!(allowed(&Request::ListSessions));
    assert!(allowed(&Request::PolicyCheck { agent_id: None, spec }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_daemon_and_no_autostart_reports_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let (b, _) = bridge(&Paths::under(dir.path().to_path_buf()));
    let e = b.connect().await.unwrap_err();
    assert_eq!(e.code, "daemon_unavailable");
    assert!(!b.is_connected().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sessions_input_and_output_flow_through_the_bridge() {
    let h = start().await;
    let (b, seen) = bridge(&h.paths);
    let status = b.connect().await.unwrap();
    assert_eq!(status.protocol, PROTOCOL_VERSION);
    assert!(seen.lock().unwrap().iter().any(|e| matches!(e, BridgeEvent::Connection { connected: true, .. })));

    let info: SessionInfo = serde_json::from_value(
        b.call(Request::CreateSession(CreateSession {
            command: Some(vec!["/bin/sh".into()]),
            name: Some("bridge".into()),
            cols: 80,
            rows: 24,
            ..Default::default()
        }))
        .await
        .unwrap(),
    )
    .unwrap();
    let attached: AttachResult = serde_json::from_value(b.call(Request::Attach { session_id: info.id.clone() }).await.unwrap()).unwrap();
    let scrollback =
        String::from_utf8_lossy(&base64::engine::general_purpose::STANDARD.decode(attached.scrollback_b64).unwrap()).to_string();

    // Typed text goes to the real shell, and the shell's answer comes back as events.
    b.input(info.id.clone(), "echo via-bridge-$((6*7))\n".into()).await.unwrap();
    wait_for(&seen, &info.id, "via-bridge-42", &scrollback).await;

    b.call(Request::Resize { session_id: info.id.clone(), cols: 100, rows: 30 }).await.unwrap();
    b.call(Request::Stop { session_id: info.id.clone() }).await.unwrap();

    // A relative export path is refused before it reaches the daemon.
    let e = b.call(Request::AuditExport { path: "audit.json".into() }).await.unwrap_err();
    assert_eq!(e.code, "invalid_request");
    let e = b.call(Request::Shutdown).await.unwrap_err();
    assert_eq!(e.code, "invalid_request");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn votes_are_bound_to_the_digest_that_was_shown() {
    let h = start().await;
    let (b, _) = bridge(&h.paths);
    b.connect().await.unwrap();

    // An agent asks to delete a file; policy holds it for human approval.
    let work = tempfile::tempdir().unwrap();
    let victim = work.path().join("victim.txt");
    std::fs::write(&victim, "x").unwrap();
    let (agent, _ev) = Client::connect(&h.paths, "agent").await.unwrap();
    let job: JobInfo = agent
        .call(Request::AgentRun {
            agent_id: "builder".into(),
            agent_token: h.agent_token.clone(),
            spec: ExecSpec {
                executable: "rm".into(),
                args: vec![victim.display().to_string()],
                cwd: Some(work.path().display().to_string()),
                target: "local".into(),
                environment: EnvironmentClass::Development,
                env: vec![],
                timeout_secs: Some(10),
            },
        })
        .await
        .unwrap();
    assert_eq!(job.status, JobStatus::WaitingForApproval);
    let approval_id = job.approval_id.unwrap();
    let shown: ApprovalInfo =
        serde_json::from_value(b.call(Request::GetApproval { approval_id: approval_id.clone() }).await.unwrap()).unwrap();

    let e = b.vote(approval_id.clone(), "0".repeat(64), VoteDecision::Approve).await.unwrap_err();
    assert_eq!(e.code, "denied");
    assert!(victim.exists());

    let after = b.vote(approval_id.clone(), shown.request_digest.clone(), VoteDecision::Approve).await.unwrap();
    assert_eq!(after.status, ApprovalStatus::Approved);
    for _ in 0..100 {
        if !victim.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!victim.exists(), "approved job should have run once");

    let e = b.vote(approval_id, shown.request_digest, VoteDecision::Approve).await.unwrap_err();
    assert_eq!(e.code, "denied");
}
