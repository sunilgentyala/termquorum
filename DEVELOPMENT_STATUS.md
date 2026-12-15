# Development status

Last updated: 2026-12-15, for version 0.1.0 (not yet released).

This file says exactly what works, what was tested where, and what is missing. If anything here disagrees with another document, this file is the one to trust; please report the mismatch.

## Where testing has happened

| Platform | What ran | Result |
| --- | --- | --- |
| Linux x86_64 (Ubuntu 24.04, cloud container) | Full Rust test suite, UI tests, lint and type checks, `cargo deny`, a release build of the Linux `.deb`, and the desktop app driven by hand under a virtual display | Passed (details below) |
| Windows | `cargo check` of the daemon and CLI for the `x86_64-pc-windows-gnu` target, from Linux | Compiles. Nothing has run on Windows yet. |
| macOS | Nothing yet | Not tested |

The CI workflows run the full suite on `windows-latest`, `macos-latest` and `ubuntu-latest`, but they have not run yet because the repository has not been pushed. Until they do, TermQuorum must not be described as working on Windows or macOS.

## Test results (Linux, 2026-12-15)

| Suite | Result |
| --- | --- |
| `cargo test --workspace --locked` | 147 passed, 0 failed, 0 ignored |
| `cargo clippy --workspace --all-targets -- -D warnings` | Clean |
| `cargo fmt --all --check` | Clean |
| `cargo deny check` (advisories, bans, licenses, sources) | Clean, with three documented advisory exceptions in `deny.toml` |
| Desktop: `npm run lint`, `npm run typecheck`, `npm test` | Clean; 11 UI tests passed |
| `npm run build` (Vite production build) | Succeeded |
| `tauri build` for Linux | Produced `TermQuorum_0.1.0_amd64.deb` with the app, `termquorumd` and `termquorum` |

The 147 Rust tests break down as: QuorumGuard 51 (engine rules, shell analysis, approvals), audit 19 (including 13 tamper tests), terminal core 14, privacy 12, CLI 8, daemon 6, credentials 4, desktop bridge 4, agents 17 (including 7 executor tests), protocol 8, SSH 4. The two SSH end-to-end tests ran against a real OpenSSH server on a loopback port and passed (they skip only when `sshd` is missing, and did not skip here).

### Checked by hand on Linux

With the real daemon and real shells, under a virtual display:

- Shell output in a tab, split panes right and down (nested), pane focus and resizing.
- An agent's `rm -rf build` was held for approval, appeared in the approvals inspector live, was approved by signing in the app, and then ran once; a second request was rejected in the app and never ran.
- The audit viewer verified the chain (14 records), matching `termquorum audit verify`.
- Closing the app left the daemon and sessions running; reopening reattached with scrollback (same process id).
- Command palette search, light theme, persisted settings.
- CLI: every README example was re-run on 2026-12-15, including `policy check` outputs, an agent job held for approval and then run, a Claude Code hook allowing and blocking commands, and the example workflow building and testing this repository.

Not checked by hand: typing non-ASCII text (the automation tool could not type it), clipboard paste from other apps, screen readers.

## 0.1.0 acceptance criteria

| Criterion | Status |
| --- | --- |
| Working Windows desktop application | Built for Linux and exercised there. The Windows build runs in CI once pushed; not yet run on Windows. |
| Actual PowerShell and Command Prompt sessions | Implemented (profile discovery and ConPTY through `portable-pty`); not yet run on Windows. |
| Multiple tabs and split panes | Done (Linux) |
| Session creation and termination | Done (Linux) |
| Reattachment after client disconnect | Done (Linux) |
| Basic SSH connectivity | Done (Linux, against a real OpenSSH server) |
| Secure local credential handling | Implemented: OS credential store through `keyring`, DPAPI or `0600` key files. Tests cover the in-memory store and protected key files; no OS keychain (Secret Service, Credential Manager, Keychain) has been exercised yet. |
| Agent execution interface | Done: `agent run`, jobs, workflows, hooks |
| Basic deterministic QuorumGuard | Done |
| Human approval for restricted operations | Done |
| Verifiable audit records | Done |
| Automated Windows build | Workflow written; has not run |
| Reproducible tests | Done: locked dependencies, `--locked` builds, isolated test homes |
| Installation documentation | Done (build from source; installers unpublished) |
| Honest feature and limitation matrix | README and this file |

## Completed

- Phase 1: research and design documents; workspace; terminal core; desktop shell.
- Phase 2: daemon, IPC, sessions, reattach, split panes, SSH.
- Phase 3: agent registry, structured jobs, hooks, workflows.
- Phase 4: QuorumGuard, approvals, executor, audit chain.
- CI, security scanning and packaging workflows (not yet run).

## In progress

- First run of CI on GitHub, which needs an authorized push.
- Testing on a Windows PC and a Mac.

## Planned

- Saved workspaces, bookmarks, desktop notifications, font family choice.
- WaitingForInput detection.
- SFTP, jump hosts, port forwarding, host import and export, verified PowerShell Remoting and WinRM.
- Secure MCP gateway, optional AI copilot and provider configuration, applying prompt-injection heuristics to agent input.
- Sandboxed execution (today REQUIRE_SANDBOX_EXECUTION refuses).
- Workflow runner inside the daemon.
- Terminal Time Machine replay in the desktop app (CLI replay exists).
- Windows Event Log, optional Windows service, toast notifications, MSIX, WinGet submission, ARM64 builds.
- Signed installers; audit key rotation; external anchoring of the audit head hash.
- Cedar policy evaluation; enterprise connector SDK.

## Known defects and gaps

- WaitingForInput is never reported.
- The workflow runner stops starting new steps if the CLI process exits.
- Ctrl+click on a link in the desktop app copies it instead of opening it (by design for now).
- The desktop app runs with Tauri's `freezePrototype` off, because turning it on broke rendering; the bridge allowlist does not depend on it.
- Prompt-injection heuristics exist with tests but are not yet applied anywhere in the request path.
- Playwright is installed for the desktop app, but no browser end-to-end tests exist yet; the desktop UI was checked by hand. Fuzzing is not set up; property tests (proptest) cover audit canonical JSON, secret redaction and the injection scanner; the shell analyzer has example-based tests only.

## Platform limitations

- Windows-specific code paths (named pipe ACL, Job Objects, DPAPI, Credential Manager, WSL and Git Bash discovery, ConPTY) compile but have never run.
- The NSIS installer installs per user without administrator rights; the MSI installs per machine and needs administrator rights.
- Installers are unsigned, so Windows SmartScreen and macOS Gatekeeper will warn.
- Sessions do not survive a reboot or a daemon stop.

## Security limitations

- Same-user processes can read the IPC token and agent tokens, and can rewrite the audit log together with its key; the log is tamper-evident, not tamper-proof.
- Hooks only mediate agents that call them.
- Shell string analysis is conservative but cannot fully predict an interactive shell.
- Secret redaction is pattern based.
- Three unmaintained-crate advisories (`zvariant`, `zvariant_derive`, `zbus_names`) are accepted in `deny.toml` because they come in through the Linux Secret Service backend and have no maintained replacement in that dependency chain yet.

## Next tasks

1. Push to GitHub (after the maintainer's approval) and get CI green on Windows, macOS and Linux.
2. Build and test on a Windows 11 PC: PowerShell 7, Windows PowerShell, Command Prompt, WSL, Git Bash, Credential Manager, named pipe access from a second user account.
3. Build and test on a Mac.
4. Record the results here, then decide on signed installers.

## GitHub repository topics

To set on the repository when it is published: `terminal`, `windows-terminal`, `rust`, `tauri`, `agentic-ai`, `multi-agent-systems`, `cybersecurity`, `ssh`, `powershell`, `conpty`, `terminal-multiplexer`, `mcp`, `ai-agents`, `zero-trust`, `execution-integrity`, `prompt-injection`, `devops`, `aiops`, `cross-platform`, `open-source`.
