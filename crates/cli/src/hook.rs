//! `termquorum hook <kind>`: the pre-execution hook an AI coding agent calls
//! before it runs a shell command.
//!
//! The hook never starts the daemon and never prompts. When the daemon cannot
//! be reached, or anything else goes wrong, it blocks the command (fails
//! closed) and says why.

use std::io::{Read, Write};
use std::time::Duration;

use termquorum_agents::hooks::{HookInput, HookKind, HookOutput, fail_closed, parse_input, pass, render_verdict};
use termquorum_protocol::*;

const MAX_INPUT: u64 = 1024 * 1024;

pub fn run(kind: &str, paths: Option<Paths>) -> i32 {
    let Some(kind) = HookKind::parse(kind) else {
        eprintln!("termquorum hook: unknown agent kind {kind:?}; expected claude-code, codex or gemini-cli");
        return 2;
    };
    let out = decide(kind, paths);
    let _ = std::io::stdout().write_all(out.stdout.as_bytes());
    let _ = std::io::stderr().write_all(out.stderr.as_bytes());
    out.exit_code
}

fn decide(kind: HookKind, paths: Option<Paths>) -> HookOutput {
    let mut raw = String::new();
    if let Err(e) = std::io::stdin().take(MAX_INPUT).read_to_string(&mut raw) {
        return fail_closed(kind, &format!("could not read the hook input: {e}"));
    }
    let input = match parse_input(kind, &raw) {
        Ok(i) => i,
        Err(e) => return fail_closed(kind, &e),
    };
    let (command, cwd) = match input {
        HookInput::NotShell { .. } => return pass(),
        HookInput::Command { command, cwd } => (command, cwd),
    };
    let environment = match std::env::var("TERMQUORUM_ENVIRONMENT") {
        Ok(v) => match v.parse::<EnvironmentClass>() {
            Ok(e) => e,
            Err(e) => return fail_closed(kind, &format!("TERMQUORUM_ENVIRONMENT: {e}")),
        },
        Err(_) => EnvironmentClass::Development,
    };
    let Some(paths) = paths else {
        return fail_closed(kind, "cannot determine the TermQuorum directories");
    };
    let check = HookCheck {
        agent_kind: kind.as_str().to_string(),
        agent_token: std::env::var("TERMQUORUM_AGENT_TOKEN").ok().filter(|t| !t.is_empty()),
        command,
        cwd,
        environment,
        session_id: std::env::var("TERMQUORUM_SESSION_ID").ok().filter(|t| !t.is_empty()),
    };
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => return fail_closed(kind, &format!("runtime: {e}")),
    };
    let result = rt.block_on(async move {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (c, _ev) = Client::connect(&paths, "hook").await?;
            c.call::<HookVerdict>(Request::HookCheck(check)).await
        })
        .await
    });
    match result {
        Ok(Ok(v)) => render_verdict(kind, &v),
        Ok(Err(e)) => fail_closed(kind, &e.to_string()),
        Err(_) => fail_closed(kind, "the TermQuorum daemon did not answer within 10 seconds"),
    }
}
