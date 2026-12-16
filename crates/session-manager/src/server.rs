//! The IPC server: accepts local connections, authenticates them and
//! dispatches requests to the [`Daemon`].

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine;
use interprocess::local_socket::traits::tokio::Listener as _;
use subtle::ConstantTimeEq;
use termquorum_protocol::endpoint::{self, Stream};
use termquorum_protocol::*;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::{Daemon, err};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// Refuse to start a second daemon for the same user.
pub async fn already_running(paths: &Paths) -> bool {
    matches!(tokio::time::timeout(Duration::from_secs(2), endpoint::connect(paths)).await, Ok(Ok(_)))
}

/// Run the daemon until a `Shutdown` request arrives.
pub async fn serve(daemon: Arc<Daemon>) -> Result<()> {
    if already_running(&daemon.paths).await {
        anyhow::bail!("another TermQuorum daemon is already running for this user");
    }
    let listener = endpoint::listen(&daemon.paths).context("open the local IPC endpoint")?;
    tracing::info!("termquorumd listening");

    let ticker = {
        let d = daemon.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(1));
            loop {
                iv.tick().await;
                d.tick();
            }
        })
    };

    loop {
        tokio::select! {
            conn = listener.accept() => {
                match conn {
                    Ok(stream) => {
                        let d = daemon.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_connection(d, stream).await {
                                tracing::debug!(error = %e, "connection ended");
                            }
                        });
                    }
                    Err(e) => tracing::warn!(error = %e, "accept failed"),
                }
            }
            _ = daemon.shutdown.notified() => break,
        }
    }
    ticker.abort();
    let _ = daemon.audit(termquorum_audit::EventDraft::new("daemon.stopped"));
    #[cfg(unix)]
    let _ = std::fs::remove_file(daemon.paths.socket_path());
    Ok(())
}

async fn handle_connection(daemon: Arc<Daemon>, stream: Stream) -> Result<()> {
    endpoint::check_peer(&stream).context("peer check")?;
    let stream = Arc::new(stream);
    let (tx, mut rx) = mpsc::channel::<ServerMessage>(1024);

    let writer_stream = stream.clone();
    let writer = tokio::spawn(async move {
        let mut w: &Stream = &writer_stream;
        while let Some(msg) = rx.recv().await {
            if write_frame(&mut w, &msg).await.is_err() {
                break;
            }
        }
    });

    let mut reader: &Stream = &stream;
    // First frame: Hello with the token.
    let first: ClientMessage = tokio::time::timeout(Duration::from_secs(10), read_frame(&mut reader)).await.context("hello timeout")??;
    let client_name = match first.request {
        Request::Hello { token, client, protocol } => {
            let ok: bool = token.as_bytes().ct_eq(daemon.token.as_bytes()).into();
            if !ok {
                let _ = tx.send(resp(first.id, Err(err(ErrorCode::Unauthorized, "IPC token not accepted")))).await;
                drop(tx);
                let _ = writer.await;
                anyhow::bail!("bad token");
            }
            if protocol != PROTOCOL_VERSION {
                let _ = tx
                    .send(resp(
                        first.id,
                        Err(err(
                            ErrorCode::InvalidRequest,
                            format!("protocol {protocol} is not supported; the daemon speaks {PROTOCOL_VERSION}"),
                        )),
                    ))
                    .await;
                drop(tx);
                let _ = writer.await;
                anyhow::bail!("protocol mismatch");
            }
            let _ = tx.send(resp(first.id, ok_json(&daemon.status()))).await;
            client
        }
        _ => {
            let _ = tx.send(resp(first.id, Err(err(ErrorCode::Unauthorized, "send hello first")))).await;
            drop(tx);
            let _ = writer.await;
            anyhow::bail!("no hello");
        }
    };
    tracing::debug!(client = %client_name, "client connected");

    // Global events (not session output) go to every client.
    let global = {
        let mut sub = daemon.events.subscribe();
        let tx = tx.clone();
        tokio::spawn(async move {
            loop {
                match sub.recv().await {
                    Ok(Event::Output { .. }) => {}
                    Ok(ev) => {
                        if tx.send(ServerMessage::Event { event: ev }).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
        })
    };

    let mut attached: HashMap<String, JoinHandle<()>> = HashMap::new();
    loop {
        let msg: ClientMessage = match read_frame(&mut reader).await {
            Ok(m) => m,
            Err(FrameError::Closed) => break,
            Err(e) => {
                tracing::debug!(error = %e, "bad frame");
                break;
            }
        };
        let id = msg.id;
        let result = dispatch(&daemon, msg.request, &tx, &mut attached).await;
        if tx.send(resp(id, result)).await.is_err() {
            break;
        }
    }
    for (sid, h) in attached.drain() {
        if !h.is_finished() {
            h.abort();
            if let Ok(s) = daemon.session(&sid) {
                s.detach();
            }
        }
    }
    global.abort();
    drop(tx);
    let _ = writer.await;
    Ok(())
}

fn resp(id: u64, r: Result<serde_json::Value, ErrorBody>) -> ServerMessage {
    match r {
        Ok(v) => ServerMessage::Response { id, result: Some(v), error: None },
        Err(e) => ServerMessage::Response { id, result: None, error: Some(e) },
    }
}

fn ok_json<T: serde::Serialize>(v: &T) -> Result<serde_json::Value, ErrorBody> {
    serde_json::to_value(v).map_err(|e| err(ErrorCode::Internal, e.to_string()))
}

async fn dispatch(
    d: &Arc<Daemon>,
    req: Request,
    tx: &mpsc::Sender<ServerMessage>,
    attached: &mut HashMap<String, JoinHandle<()>>,
) -> Result<serde_json::Value, ErrorBody> {
    match req {
        Request::Hello { .. } => Err(err(ErrorCode::InvalidRequest, "already authenticated")),
        Request::Status => ok_json(&d.status()),
        Request::ListProfiles => {
            let profiles: Vec<ProfileInfo> = termquorum_terminal_core::discover_profiles();
            ok_json(&profiles)
        }
        Request::ListSessions => ok_json(&d.list_sessions()),
        Request::CreateSession(c) => ok_json(&d.create_local_session(c)?),
        Request::Attach { session_id } => {
            let s = d.session(&session_id)?;
            if attached.get(&session_id).is_some_and(|h| !h.is_finished()) {
                return Err(err(ErrorCode::InvalidRequest, "already attached on this connection"));
            }
            let (snapshot, mut rx) = s.attach();
            let tx2 = tx.clone();
            let sid = session_id.clone();
            let s2 = s.clone();
            let h = tokio::spawn(async move {
                loop {
                    let next = tokio::select! {
                        r = rx.recv() => r,
                        _ = s2.kicked() => {
                            s2.detach();
                            let _ = tx2.send(ServerMessage::Event { event: Event::Detached { session_id: sid.clone() } }).await;
                            return;
                        }
                    };
                    match next {
                        Ok(chunk) => {
                            let ev = Event::Output { session_id: sid.clone(), data_b64: B64.encode(&chunk) };
                            if tx2.send(ServerMessage::Event { event: ev }).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            let note = format!("\r\n[termquorum: {n} output chunks were dropped for this view]\r\n");
                            let ev = Event::Output { session_id: sid.clone(), data_b64: B64.encode(note) };
                            if tx2.send(ServerMessage::Event { event: ev }).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
            attached.insert(session_id, h);
            ok_json(&AttachResult { session: s.info(), scrollback_b64: B64.encode(snapshot) })
        }
        Request::Detach { session_id } => {
            if let Some(h) = attached.remove(&session_id)
                && !h.is_finished()
            {
                h.abort();
                if let Ok(s) = d.session(&session_id) {
                    s.detach();
                }
            }
            Ok(serde_json::Value::Null)
        }
        Request::DetachAll { session_id } => {
            d.session(&session_id)?.detach_all();
            Ok(serde_json::Value::Null)
        }
        Request::Input { session_id, data_b64 } => {
            let s = d.session(&session_id)?;
            let data = B64.decode(data_b64).map_err(|_| err(ErrorCode::InvalidRequest, "input is not base64"))?;
            s.write(data).await.map_err(|e| err(ErrorCode::InvalidRequest, e.to_string()))?;
            Ok(serde_json::Value::Null)
        }
        Request::Resize { session_id, cols, rows } => {
            let s = d.session(&session_id)?;
            s.resize(cols, rows).await.map_err(|e| err(ErrorCode::InvalidRequest, e.to_string()))?;
            Ok(serde_json::Value::Null)
        }
        Request::Stop { session_id } => {
            d.stop_session(&session_id).await?;
            Ok(serde_json::Value::Null)
        }
        Request::Rename { session_id, name } => {
            let name = name.trim();
            if name.is_empty() || name.chars().count() > 80 {
                return Err(err(ErrorCode::InvalidRequest, "name must be 1 to 80 characters"));
            }
            d.rename_session(&session_id, name)?;
            Ok(serde_json::Value::Null)
        }
        Request::Remove { session_id } => {
            d.remove_session(&session_id)?;
            Ok(serde_json::Value::Null)
        }
        Request::ListHosts => ok_json(&d.list_hosts()),
        Request::AddHost { host } => {
            d.add_host(host)?;
            Ok(serde_json::Value::Null)
        }
        Request::RemoveHost { name } => {
            d.remove_host(&name)?;
            Ok(serde_json::Value::Null)
        }
        Request::ScanHostKey { name } => ok_json(&d.scan_host_key(&name).await?),
        Request::TrustHostKey { name, fingerprint_sha256 } => ok_json(&d.trust_host_key(&name, &fingerprint_sha256).await?),
        Request::ConnectHost { name, cols, rows, restorable } => ok_json(&d.connect_host(&name, cols, rows, restorable).await?),
        Request::ListRestorable => ok_json(&d.list_restorable()),
        Request::Restore { names } => ok_json(&d.restore(&names).await?),
        Request::Forget { name } => {
            d.forget_restorable(&name)?;
            Ok(serde_json::Value::Null)
        }
        Request::ListAgents => {
            let _ = d.reload_agents();
            ok_json(&d.list_agents())
        }
        Request::AgentRun { agent_id, agent_token, spec } => ok_json(&d.agent_run(&agent_id, &agent_token, spec)?),
        Request::ListJobs => ok_json(&d.list_jobs()),
        Request::JobStatus { job_id } => ok_json(&d.job(&job_id)?),
        Request::CancelJob { job_id } => ok_json(&d.cancel_job(&job_id)?),
        Request::PolicyCheck { agent_id, spec } => ok_json(&d.policy_check(agent_id.as_deref(), &spec)?),
        Request::HookCheck(h) => ok_json(&d.hook_check(h)?),
        Request::ListApprovals => ok_json(&d.list_approvals()),
        Request::GetApproval { approval_id } => ok_json(&d.approval(&approval_id)?),
        Request::SubmitVote(v) => ok_json(&d.submit_vote(v)?),
        Request::AuditTail { limit } => ok_json(&d.audit_tail(limit)?),
        Request::AuditExport { path } => ok_json(&d.audit_export(&path)?),
        Request::AuditVerify => ok_json(&d.audit_verify()?),
        Request::Shutdown => {
            d.shutdown.notify_one();
            Ok(serde_json::Value::Null)
        }
    }
}
