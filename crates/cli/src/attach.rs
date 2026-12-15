//! Interactive attach: this terminal becomes a view of a daemon session.
//!
//! Keystrokes are forwarded as bytes. Press Ctrl+] to detach; the session
//! keeps running in the daemon.

use std::io::{IsTerminal, Read, Write};
use std::time::Duration;

use base64::Engine;
use termquorum_protocol::*;
use tokio::sync::mpsc;

use crate::{Result, exit, fail, rpc_err};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
/// Ctrl+] (group separator), the detach key.
const DETACH_BYTE: u8 = 0x1d;

struct RawGuard {
    #[cfg(windows)]
    saved: Option<(u32, u32)>,
}

impl RawGuard {
    fn enable() -> Result<Self> {
        crossterm::terminal::enable_raw_mode()?;
        #[cfg(windows)]
        {
            Ok(Self { saved: win::enable_vt() })
        }
        #[cfg(not(windows))]
        {
            Ok(Self {})
        }
    }
}

impl Drop for RawGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Some(s) = self.saved {
            win::restore(s);
        }
        let _ = crossterm::terminal::disable_raw_mode();
    }
}

#[cfg(windows)]
mod win {
    //! Ask the Windows console for VT input and output so arrow keys and
    //! colors pass through unchanged.
    use windows_sys::Win32::System::Console::{
        ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE,
        STD_OUTPUT_HANDLE, SetConsoleMode,
    };

    pub fn enable_vt() -> Option<(u32, u32)> {
        // SAFETY: console handles from GetStdHandle; modes are plain integers.
        unsafe {
            let hin = GetStdHandle(STD_INPUT_HANDLE);
            let hout = GetStdHandle(STD_OUTPUT_HANDLE);
            let (mut min, mut mout) = (0u32, 0u32);
            if GetConsoleMode(hin, &mut min) == 0 || GetConsoleMode(hout, &mut mout) == 0 {
                return None;
            }
            SetConsoleMode(hin, min | ENABLE_VIRTUAL_TERMINAL_INPUT);
            SetConsoleMode(hout, mout | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            Some((min, mout))
        }
    }

    pub fn restore((min, mout): (u32, u32)) {
        // SAFETY: as above.
        unsafe {
            SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), min);
            SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), mout);
        }
    }
}

enum Ended {
    Detached,
    Exited(SessionState, Option<i32>),
    Lost,
}

pub async fn attach(c: &Client, mut events: mpsc::UnboundedReceiver<Event>, session_id: &str) -> Result<i32> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err(fail(exit::USAGE, "attach needs an interactive terminal"));
    }
    let a: AttachResult = c.call(Request::Attach { session_id: session_id.to_string() }).await.map_err(rpc_err)?;
    eprintln!("[attached to {}; press Ctrl+] to detach]\r", a.session.name);
    let guard = RawGuard::enable()?;
    let mut stdout = std::io::stdout();
    stdout.write_all(&B64.decode(&a.scrollback_b64).unwrap_or_default())?;
    stdout.flush()?;

    if a.session.state.is_finished() {
        drop(guard);
        eprintln!("\r\n[session has ended: {:?}]", a.session.state);
        return Ok(exit::OK);
    }

    // Keyboard: a blocking thread, since console input is not async everywhere.
    let (key_tx, mut key_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin();
        let mut buf = [0u8; 1024];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if key_tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut size = crossterm::terminal::size().unwrap_or((a.session.cols, a.session.rows));
    let _ = c.call::<serde_json::Value>(Request::Resize { session_id: session_id.to_string(), cols: size.0, rows: size.1 }).await;
    let mut resize_tick = tokio::time::interval(Duration::from_millis(250));

    let ended = loop {
        tokio::select! {
            ev = events.recv() => match ev {
                Some(Event::Output { session_id: s, data_b64 }) if s == session_id => {
                    if let Ok(bytes) = B64.decode(data_b64) {
                        stdout.write_all(&bytes)?;
                        stdout.flush()?;
                    }
                }
                Some(Event::SessionState { session_id: s, state, exit_code }) if s == session_id && (state.is_finished() || state == SessionState::Disconnected) => {
                    break Ended::Exited(state, exit_code);
                }
                Some(Event::Detached { session_id: s }) if s == session_id => break Ended::Detached,
                Some(_) => {}
                None => break Ended::Lost,
            },
            keys = key_rx.recv() => match keys {
                Some(bytes) => {
                    if let Some(pos) = bytes.iter().position(|b| *b == DETACH_BYTE) {
                        if pos > 0 {
                            let _ = c.call::<serde_json::Value>(Request::Input { session_id: session_id.to_string(), data_b64: B64.encode(&bytes[..pos]) }).await;
                        }
                        let _ = c.call::<serde_json::Value>(Request::Detach { session_id: session_id.to_string() }).await;
                        break Ended::Detached;
                    }
                    if let Err(e) = c.call::<serde_json::Value>(Request::Input { session_id: session_id.to_string(), data_b64: B64.encode(&bytes) }).await {
                        drop(guard);
                        return Err(rpc_err(e));
                    }
                }
                None => {
                    let _ = c.call::<serde_json::Value>(Request::Detach { session_id: session_id.to_string() }).await;
                    break Ended::Detached;
                }
            },
            _ = resize_tick.tick() => {
                if let Ok(now) = crossterm::terminal::size()
                    && now != size {
                        size = now;
                        let _ = c.call::<serde_json::Value>(Request::Resize { session_id: session_id.to_string(), cols: size.0, rows: size.1 }).await;
                    }
            }
        }
    };
    drop(guard);
    match ended {
        Ended::Detached => {
            eprintln!(
                "\r\n[detached; the session keeps running. Reattach with: termquorum session attach {}]",
                &session_id[..8.min(session_id.len())]
            );
            Ok(exit::OK)
        }
        Ended::Exited(state, code) => {
            eprintln!("\r\n[session ended: {state:?}{}]", code.map(|c| format!(", exit code {c}")).unwrap_or_default());
            Ok(exit::OK)
        }
        Ended::Lost => Err(fail(exit::DAEMON_UNAVAILABLE, "lost the connection to the daemon; the session may still be running")),
    }
}
