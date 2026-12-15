//! Async client for the daemon, used by the CLI and the desktop app.

use crate::{
    ClientMessage, ErrorBody, ErrorCode, Event, FrameError, PROTOCOL_VERSION, Paths, Request, ServerMessage, endpoint, read_frame,
    write_frame,
};
use serde::de::DeserializeOwned;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, oneshot};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("the TermQuorum daemon is not running or not reachable: {0}")]
    Connect(std::io::Error),
    #[error("cannot read the IPC token: {0}")]
    Token(std::io::Error),
    #[error("{0}")]
    Frame(#[from] FrameError),
    #[error("{}: {}", code_str(.0.code), .0.message)]
    Remote(ErrorBody),
    #[error("connection closed by the daemon")]
    Closed,
    #[error("unexpected response: {0}")]
    Decode(#[from] serde_json::Error),
}

fn code_str(c: ErrorCode) -> &'static str {
    match c {
        ErrorCode::Unauthorized => "unauthorized",
        ErrorCode::NotFound => "not found",
        ErrorCode::InvalidRequest => "invalid request",
        ErrorCode::Denied => "denied",
        ErrorCode::Limit => "limit reached",
        ErrorCode::HostKeyUnknown => "host key unknown",
        ErrorCode::HostKeyMismatch => "host key mismatch",
        ErrorCode::Internal => "internal error",
    }
}

impl ClientError {
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            ClientError::Remote(b) => Some(b.code),
            _ => None,
        }
    }
}

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<serde_json::Value, ErrorBody>>>>>;

/// Aborts the background reader when the last [`Client`] clone is dropped,
/// which releases the stream and closes the connection.
struct ReaderGuard(tokio::task::JoinHandle<()>);

impl Drop for ReaderGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A connected, authenticated client. Cheap to clone. The connection closes
/// when the last clone is dropped.
#[derive(Clone)]
pub struct Client {
    _reader: Arc<ReaderGuard>,
    stream: Arc<endpoint::Stream>,
    write_lock: Arc<tokio::sync::Mutex<()>>,
    next_id: Arc<AtomicU64>,
    pending: Pending,
}

impl Client {
    /// Connect using the default paths and the token on disk.
    pub async fn connect_default(client_name: &str) -> Result<(Self, mpsc::UnboundedReceiver<Event>), ClientError> {
        let paths = Paths::resolve().map_err(ClientError::Connect)?;
        Self::connect(&paths, client_name).await
    }

    /// Connect, authenticate, and return the client plus a stream of pushed events.
    pub async fn connect(paths: &Paths, client_name: &str) -> Result<(Self, mpsc::UnboundedReceiver<Event>), ClientError> {
        let token = crate::paths::read_token(paths).map_err(ClientError::Token)?;
        let stream = endpoint::connect(paths).await.map_err(ClientError::Connect)?;
        let stream = Arc::new(stream);
        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        let (event_tx, event_rx) = mpsc::unbounded_channel();

        let reader_stream = stream.clone();
        let reader_pending = pending.clone();
        let reader_task = tokio::spawn(async move {
            let mut reader: &endpoint::Stream = &reader_stream;
            loop {
                let msg: Result<ServerMessage, _> = read_frame(&mut reader).await;
                match msg {
                    Ok(ServerMessage::Response { id, result, error }) => {
                        let tx = reader_pending.lock().expect("pending lock").remove(&id);
                        if let Some(tx) = tx {
                            let value = match error {
                                Some(e) => Err(e),
                                None => Ok(result.unwrap_or(serde_json::Value::Null)),
                            };
                            let _ = tx.send(value);
                        }
                    }
                    Ok(ServerMessage::Event { event }) => {
                        if event_tx.send(event).is_err() {
                            // Nobody is listening for events; keep serving responses.
                        }
                    }
                    Err(_) => {
                        // Fail every outstanding request so callers do not hang.
                        reader_pending.lock().expect("pending lock").clear();
                        break;
                    }
                }
            }
        });

        let client = Client {
            _reader: Arc::new(ReaderGuard(reader_task)),
            stream,
            write_lock: Arc::new(tokio::sync::Mutex::new(())),
            next_id: Arc::new(AtomicU64::new(1)),
            pending,
        };
        client.call_raw(Request::Hello { token, client: client_name.to_string(), protocol: PROTOCOL_VERSION }).await?;
        Ok((client, event_rx))
    }

    /// Send a request and wait for its raw JSON result.
    pub async fn call_raw(&self, request: Request) -> Result<serde_json::Value, ClientError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().expect("pending lock").insert(id, tx);
        {
            let _guard = self.write_lock.lock().await;
            let mut writer: &endpoint::Stream = &self.stream;
            if let Err(e) = write_frame(&mut writer, &ClientMessage { id, request }).await {
                self.pending.lock().expect("pending lock").remove(&id);
                return Err(e.into());
            }
        }
        match rx.await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(ClientError::Remote(e)),
            Err(_) => Err(ClientError::Closed),
        }
    }

    /// Send a request and decode the typed result.
    pub async fn call<T: DeserializeOwned>(&self, request: Request) -> Result<T, ClientError> {
        let v = self.call_raw(request).await?;
        Ok(serde_json::from_value(v)?)
    }
}
