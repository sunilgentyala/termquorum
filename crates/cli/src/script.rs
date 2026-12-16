//! Scripting commands: send input to a session, read its screen and
//! scrollback, wait for it, and stream daemon events.
//!
//! These commands are for the human user's own scripts. They use the same
//! per-user IPC token as `session attach`, so they have the same reach: any
//! session the user owns. Agent execution still goes through QuorumGuard
//! (`agent run` and the hooks); nothing here gives an agent a way around it.

use std::io::Write;
use std::time::Duration;

use base64::Engine;
use termquorum_protocol::*;
use tokio::sync::mpsc;

use crate::output::print_json;
use crate::{Result, exit, fail, rpc_err};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// Bytes for a named key, such as `enter`, `ctrl+c` or `up`.
pub fn key_bytes(name: &str) -> Option<Vec<u8>> {
    let n = name.trim().to_ascii_lowercase();
    let fixed: Option<&[u8]> = match n.as_str() {
        "enter" | "return" => Some(b"\r"),
        "tab" => Some(b"\t"),
        "esc" | "escape" => Some(b"\x1b"),
        "backspace" | "bs" => Some(b"\x7f"),
        "space" => Some(b" "),
        "up" => Some(b"\x1b[A"),
        "down" => Some(b"\x1b[B"),
        "right" => Some(b"\x1b[C"),
        "left" => Some(b"\x1b[D"),
        "home" => Some(b"\x1b[H"),
        "end" => Some(b"\x1b[F"),
        "delete" | "del" => Some(b"\x1b[3~"),
        "pageup" => Some(b"\x1b[5~"),
        "pagedown" => Some(b"\x1b[6~"),
        _ => None,
    };
    if let Some(f) = fixed {
        return Some(f.to_vec());
    }
    let rest = n.strip_prefix("ctrl+").or_else(|| n.strip_prefix("ctrl-")).or_else(|| n.strip_prefix("c-"))?;
    let mut chars = rest.chars();
    let c = chars.next()?;
    if chars.next().is_some() {
        return None;
    }
    match c {
        'a'..='z' => Some(vec![(c as u8) - b'a' + 1]),
        '[' => Some(vec![0x1b]),
        '\\' => Some(vec![0x1c]),
        ']' => Some(vec![0x1d]),
        '^' => Some(vec![0x1e]),
        '_' => Some(vec![0x1f]),
        '@' | ' ' => Some(vec![0x00]),
        _ => None,
    }
}

/// Remove terminal control sequences so captured output can be searched.
/// Keeps printable text, tabs and line breaks; turns CRLF and lone CR into LF.
pub fn strip_ansi(input: &[u8]) -> String {
    let text = String::from_utf8_lossy(input);
    let mut out = String::with_capacity(text.len());
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\x1b' => match it.next() {
                // CSI: parameters and intermediates, then one final byte.
                Some('[') => {
                    for d in it.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&d) {
                            break;
                        }
                    }
                }
                // OSC, DCS, SOS, PM, APC: run to BEL or ESC \.
                Some(']') | Some('P') | Some('X') | Some('^') | Some('_') => {
                    while let Some(d) = it.next() {
                        if d == '\x07' {
                            break;
                        }
                        if d == '\x1b' && it.peek() == Some(&'\\') {
                            it.next();
                            break;
                        }
                    }
                }
                // Two-byte sequences with an intermediate, such as ESC ( B.
                Some('(') | Some(')') | Some('*') | Some('+') | Some('#') | Some('%') => {
                    it.next();
                }
                _ => {}
            },
            '\r' => {
                if it.peek() != Some(&'\n') {
                    out.push('\n');
                }
            }
            '\n' | '\t' => out.push(c),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Keep the last `n` lines of a text.
pub fn last_lines(text: &str, n: usize) -> String {
    let trimmed = text.trim_end_matches('\n');
    let lines: Vec<&str> = trimmed.split('\n').collect();
    let start = lines.len().saturating_sub(n);
    let mut s = lines[start..].join("\n");
    s.push('\n');
    s
}

async fn input(c: &Client, session_id: &str, bytes: &[u8]) -> Result<()> {
    let _: serde_json::Value =
        c.call(Request::Input { session_id: session_id.to_string(), data_b64: B64.encode(bytes) }).await.map_err(rpc_err)?;
    Ok(())
}

/// `session send`: type text, from the argument or from stdin.
pub async fn send(c: &Client, s: &SessionInfo, text: Option<String>, submit: bool) -> Result<i32> {
    if s.state.is_finished() {
        return Err(fail(exit::ERROR, format!("session {} has ended", s.name)));
    }
    let mut bytes = match text {
        Some(t) => t.into_bytes(),
        None => {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut std::io::stdin(), &mut buf)?;
            buf
        }
    };
    if submit {
        bytes.push(b'\r');
    }
    input(c, &s.id, &bytes).await?;
    Ok(exit::OK)
}

/// `session send-key`: press named keys in order.
pub async fn send_keys(c: &Client, s: &SessionInfo, keys: &[String]) -> Result<i32> {
    if s.state.is_finished() {
        return Err(fail(exit::ERROR, format!("session {} has ended", s.name)));
    }
    let mut bytes = Vec::new();
    for k in keys {
        let b = key_bytes(k).ok_or_else(|| fail(exit::USAGE, format!("unknown key {k:?}; try enter, tab, esc, up, ctrl+c")))?;
        bytes.extend(b);
    }
    input(c, &s.id, &bytes).await?;
    Ok(exit::OK)
}

/// Read the session's buffered output without staying attached.
async fn snapshot(c: &Client, session_id: &str) -> Result<(SessionInfo, Vec<u8>)> {
    let a: AttachResult = c.call(Request::Attach { session_id: session_id.to_string() }).await.map_err(rpc_err)?;
    let _: serde_json::Value = c.call(Request::Detach { session_id: session_id.to_string() }).await.map_err(rpc_err)?;
    Ok((a.session, B64.decode(a.scrollback_b64).unwrap_or_default()))
}

/// `session capture`: print the screen and scrollback.
pub async fn capture(c: &Client, s: &SessionInfo, raw: bool, lines: Option<usize>, json: bool) -> Result<i32> {
    let (_, bytes) = snapshot(c, &s.id).await?;
    if raw {
        let mut out = std::io::stdout();
        out.write_all(&bytes)?;
        out.flush()?;
        return Ok(exit::OK);
    }
    let mut text = strip_ansi(&bytes);
    if let Some(n) = lines {
        text = last_lines(&text, n);
    }
    if json {
        print_json(&serde_json::json!({ "session_id": s.id, "name": s.name, "text": text }));
    } else {
        print!("{text}");
        if !text.ends_with('\n') {
            println!();
        }
    }
    Ok(exit::OK)
}

/// Exit code for a finished session: its own code when it fits, else 1.
fn exit_for(state: SessionState, code: Option<i32>) -> i32 {
    match (state, code) {
        (SessionState::Completed, _) => exit::OK,
        (_, Some(c)) if (1..=255).contains(&c) => c,
        _ => exit::ERROR,
    }
}

/// `session wait`: wait until the session ends, or until text appears.
pub async fn wait(
    c: &Client,
    mut events: mpsc::UnboundedReceiver<Event>,
    s: &SessionInfo,
    for_text: Option<String>,
    timeout: Option<f64>,
    json: bool,
) -> Result<i32> {
    let deadline = timeout.map(|t| tokio::time::Instant::now() + Duration::from_secs_f64(t.max(0.0)));
    let report = |what: &str, state: SessionState, code: Option<i32>| {
        if json {
            print_json(&serde_json::json!({ "session_id": s.id, "result": what, "state": state, "exit_code": code }));
        }
    };

    if let Some(needle) = for_text {
        // Attach so new output arrives as events; check what is buffered first.
        let a: AttachResult = c.call(Request::Attach { session_id: s.id.clone() }).await.map_err(rpc_err)?;
        let mut seen = strip_ansi(&B64.decode(&a.scrollback_b64).unwrap_or_default());
        let result = loop {
            if seen.contains(&needle) {
                break Ok(("found", a.session.state, None));
            }
            if seen.len() > 4 * 1024 * 1024 {
                let cut = seen.len() - needle.len().max(1) * 4;
                let cut = (cut..seen.len()).find(|i| seen.is_char_boundary(*i)).unwrap_or(seen.len());
                seen.drain(..cut);
            }
            let ev = match deadline {
                Some(d) => match tokio::time::timeout_at(d, events.recv()).await {
                    Ok(e) => e,
                    Err(_) => break Err("timeout"),
                },
                None => events.recv().await,
            };
            match ev {
                Some(Event::Output { session_id, data_b64 }) if session_id == s.id => {
                    seen.push_str(&strip_ansi(&B64.decode(data_b64).unwrap_or_default()));
                }
                Some(Event::SessionState { session_id, state, exit_code }) if session_id == s.id && state.is_finished() => {
                    // The last output may still be in flight; give it a moment.
                    let grace = tokio::time::Instant::now() + Duration::from_millis(300);
                    while let Ok(Some(ev)) = tokio::time::timeout_at(grace, events.recv()).await {
                        if let Event::Output { session_id, data_b64 } = ev
                            && session_id == s.id
                        {
                            seen.push_str(&strip_ansi(&B64.decode(data_b64).unwrap_or_default()));
                        }
                    }
                    if seen.contains(&needle) {
                        break Ok(("found", state, exit_code));
                    }
                    break Ok(("ended", state, exit_code));
                }
                Some(_) => {}
                None => break Err("lost"),
            }
        };
        let _ = c.call::<serde_json::Value>(Request::Detach { session_id: s.id.clone() }).await;
        return match result {
            Ok(("found", state, code)) => {
                report("found", state, code);
                Ok(exit::OK)
            }
            Ok((_, state, code)) => {
                report("ended", state, code);
                Err(fail(exit::NOT_FOUND, format!("session {} ended without printing {needle:?}", s.name)))
            }
            Err("timeout") => {
                report("timeout", a.session.state, None);
                Err(fail(exit::TIMEOUT, format!("timed out waiting for {needle:?}")))
            }
            Err(_) => Err(fail(exit::DAEMON_UNAVAILABLE, "lost the connection to the daemon")),
        };
    }

    // Wait for the session to finish. Check the current state after
    // subscribing, so an exit between the two is not missed.
    let current: SessionInfo = {
        let list: Vec<SessionInfo> = c.call(Request::ListSessions).await.map_err(rpc_err)?;
        list.into_iter().find(|x| x.id == s.id).ok_or_else(|| fail(exit::NOT_FOUND, "the session is gone"))?
    };
    if current.state.is_finished() {
        report("ended", current.state, current.exit_code);
        return Ok(exit_for(current.state, current.exit_code));
    }
    loop {
        let ev = match deadline {
            Some(d) => match tokio::time::timeout_at(d, events.recv()).await {
                Ok(e) => e,
                Err(_) => {
                    report("timeout", current.state, None);
                    return Err(fail(exit::TIMEOUT, format!("session {} is still running", s.name)));
                }
            },
            None => events.recv().await,
        };
        match ev {
            Some(Event::SessionState { session_id, state, exit_code }) if session_id == s.id && state.is_finished() => {
                report("ended", state, exit_code);
                return Ok(exit_for(state, exit_code));
            }
            Some(_) => {}
            None => return Err(fail(exit::DAEMON_UNAVAILABLE, "lost the connection to the daemon")),
        }
    }
}

fn event_line(e: &Event) -> Option<String> {
    Some(match e {
        Event::Output { .. } => return None,
        Event::SessionState { session_id, state, exit_code } => format!(
            "session {} {:?}{}",
            crate::output::short(session_id),
            state,
            exit_code.map(|c| format!(" exit {c}")).unwrap_or_default()
        ),
        Event::SessionsChanged => "sessions changed".into(),
        Event::Detached { session_id } => format!("session {} detached", crate::output::short(session_id)),
        Event::ApprovalsChanged => "approvals changed".into(),
        Event::JobsChanged => "jobs changed".into(),
        Event::AuditAppended { seq } => format!("audit event {seq}"),
    })
}

/// `events`: print daemon events as they happen, one per line, until
/// interrupted or `--count` events have been printed.
pub async fn events(mut rx: mpsc::UnboundedReceiver<Event>, json: bool, count: Option<usize>) -> Result<i32> {
    let mut n = 0usize;
    while let Some(e) = rx.recv().await {
        if matches!(e, Event::Output { .. }) {
            continue;
        }
        if json {
            match serde_json::to_string(&e) {
                Ok(s) => println!("{s}"),
                Err(err) => eprintln!("termquorum: cannot encode event: {err}"),
            }
        } else if let Some(line) = event_line(&e) {
            println!("{line}");
        }
        let _ = std::io::stdout().flush();
        n += 1;
        if count.is_some_and(|c| n >= c) {
            return Ok(exit::OK);
        }
    }
    Err(fail(exit::DAEMON_UNAVAILABLE, "lost the connection to the daemon"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_map_to_bytes() {
        assert_eq!(key_bytes("enter").unwrap(), b"\r");
        assert_eq!(key_bytes("Ctrl+C").unwrap(), vec![3]);
        assert_eq!(key_bytes("ctrl+]").unwrap(), vec![0x1d]);
        assert_eq!(key_bytes("up").unwrap(), b"\x1b[A");
        assert!(key_bytes("ctrl+cc").is_none());
        assert!(key_bytes("f13").is_none());
    }

    #[test]
    fn strips_color_titles_and_cursor_moves() {
        let raw = b"\x1b]0;title\x07\x1b[1;32mok\x1b[0m done\r\n\x1b[2K\x1b[?25lnext\x1b(B\rline";
        assert_eq!(strip_ansi(raw), "ok done\nnext\nline");
    }

    #[test]
    fn strips_string_terminated_osc() {
        assert_eq!(strip_ansi(b"a\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\b"), "alinkb");
    }

    #[test]
    fn keeps_the_last_lines() {
        assert_eq!(last_lines("a\nb\nc\n", 2), "b\nc\n");
        assert_eq!(last_lines("a", 5), "a\n");
    }
}
