# Development status

Last updated: 2026-12-15, for version 0.1.0 (not yet released).

This file says exactly what works, what was tested where, and what is missing. If anything here disagrees with another document, this file is the one to trust; please report the mismatch.

## Where testing has happened

| Platform | What ran | Result |
| --- | --- | --- |
| Linux x86_64 (Ubuntu 24.04, cloud container) | Full Rust test suite, UI tests, lint and type checks, `cargo deny`, a release build of the Linux `.deb`, and the desktop app driven by hand under a virtual display | Passed (details below) |
| Windows 11 Pro x64 (10.0.26300), the maintainer's PC, commit `94b4960` | Rust tests, release build, UI tests, NSIS installer build, and the CLI used by hand to attach to sessions | 115 Rust tests and 11 UI tests passed; the installer built. Hand use found three input bugs, fixed in `bf68159` (see below). The desktop app was not run by hand. |
| macOS 27.2.1 on Apple silicon (arm64), the maintainer's Mac mini, commit `ea03ae7` | Rust tests, UI tests, app bundle build and launch, `codesign` and Gatekeeper checks | 147 Rust tests and 11 UI tests passed; the app built and launched. The bundle failed `codesign --verify --deep --strict`; fixed in `1ab17bf` (see below). |
| GitHub Actions: `ubuntu-latest`, `windows-latest`, `macos-latest`, commit `bf68159` | Format, clippy, Rust tests, desktop lint, type check, UI tests and bridge tests on all three; macOS also builds the app bundle and verifies its signature | All jobs passed: 150 Rust tests on Linux and macOS, 124 on Windows, plus 4 desktop bridge tests and 11 UI tests on each |

The fixes below were made after the Windows PC and Mac mini runs and are covered by CI, but have not yet been re-checked by hand on those two machines.

### Found on real hardware and fixed

- **Windows: first key lost.** Typing `ping` in a new session ran `ing`. ConPTY asks the terminal for the cursor position when a session starts and waits for the answer; with no terminal attached yet, it consumed the first key. The daemon now answers that first request itself (fixed in `bf68159`; Windows test `first_keystrokes_reach_cmd`).
- **Windows: Ctrl+C did not stop commands** such as `ping -t`. The CLI and the desktop app started the daemon with `CREATE_NEW_PROCESS_GROUP`, which turns off Ctrl+C for the daemon and every shell it starts. The flag is gone, and the PTY layer turns Ctrl+C handling back on before it starts a shell (`bf68159`; Windows test `ctrl_c_stops_a_running_command`).
- **Windows: Ctrl+] did not detach** from `termquorum session attach`. ConPTY's request for "win32-input-mode" reached Windows Terminal, which then sent keys as escape sequences. The daemon now removes that request from session output (`bf68159`; Windows test `win32_input_mode_request_is_not_passed_on`).
- **Windows: `termquorum daemon start | Out-Null` hung** until the daemon stopped, because the daemon inherited the CLI's piped standard handles. They are now made non-inheritable while the daemon starts (`bf68159`; no automated test yet).
- **Windows: torn audit record recovery failed** with "Access is denied", because an append-only file handle cannot be truncated on Windows (found by CI; fixed in `ea03ae7`).
- **Windows: the default policy version changed** when Git checked files out with CRLF line endings. The version hash now reads CRLF as LF, and `.gitattributes` checks text out with LF everywhere (found by CI; fixed in `94b4960`).
- **macOS: the app bundle's signature was incomplete.** Only the executables carried the linker's automatic ad-hoc signature, so `codesign --verify --deep --strict` failed. The bundle is now signed ad hoc (`signingIdentity` `"-"`) and CI verifies it strictly (`1ab17bf`). This is an ad-hoc signature, not a Developer ID signature, and the app is not notarized, so Gatekeeper still rejects it; CI prints that result.

The three Windows input tests pass with the fixes in CI. They were not run against the code before the fixes, so they have not been shown to fail on the old behavior.

## Test results (Linux, 2026-12-15, commit `bf68159`)

| Suite | Result |
| --- | --- |
| `cargo test --workspace --locked` | 154 passed, 0 failed, 0 ignored |
| `cargo clippy --workspace --all-targets -- -D warnings` | Clean |
| `cargo fmt --all --check` | Clean |
| `cargo deny check` (advisories, bans, licenses, sources) | Clean, with three documented advisory exceptions in `deny.toml` |
| Desktop: `npm run lint`, `npm run typecheck`, `npm test` | Clean; 11 UI tests passed |
| `npm run build` (Vite production build) | Succeeded |
| `tauri build` for Linux | Produced `TermQuorum_0.1.0_amd64.deb` with the app, `termquorumd` and `termquorum` |

The 154 Rust tests break down as: QuorumGuard 52 (engine rules, shell analysis, approvals), audit 19 (including 13 tamper tests), terminal core 20, privacy 12, CLI 8, daemon 6, credentials 4, desktop bridge 4, agents 17 (including 7 executor tests), protocol 8, SSH 4. The two SSH end-to-end tests ran against a real OpenSSH server on a loopback port and passed (they skip only when `sshd` is missing, and did not skip here). Plain `cargo test` runs 150, because the desktop crate is not a default workspace member; its 4 bridge tests run with `--workspace` or `-p termquorum-desktop`.

On Windows, 29 tests that need Unix (PTY round trips, the daemon and CLI end-to-end tests, the agent executor tests and the SSH tests) are not compiled, and 3 Windows-only PTY tests run instead. Porting those integration tests to Windows is a next task.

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
| Working Windows desktop application | Builds and passes its tests on Windows in CI, and the NSIS installer built on a Windows 11 PC. Not yet used by hand on Windows. |
| Actual PowerShell and Command Prompt sessions | Implemented (ConPTY through `portable-pty`). Used through the CLI on a Windows 11 PC, which found the input bugs listed above; Command Prompt sessions are exercised by Windows CI tests. |
| Multiple tabs and split panes | Done (Linux) |
| Session creation and termination | Done (Linux) |
| Reattachment after client disconnect | Done (Linux) |
| Basic SSH connectivity | Done (Linux, against a real OpenSSH server) |
| Secure local credential handling | Implemented: OS credential store through `keyring`, DPAPI or `0600` key files. Tests cover the in-memory store and protected key files; no OS keychain (Secret Service, Credential Manager, Keychain) has been exercised yet. |
| Agent execution interface | Done: `agent run`, jobs, workflows, hooks |
| Basic deterministic QuorumGuard | Done |
| Human approval for restricted operations | Done |
| Verifiable audit records | Done |
| Automated Windows build | Done: CI builds and tests on `windows-latest` |
| Reproducible tests | Done: locked dependencies, `--locked` builds, isolated test homes |
| Installation documentation | Done (build from source; installers unpublished) |
| Honest feature and limitation matrix | README and this file |

## Completed

- Phase 1: research and design documents; workspace; terminal core; desktop shell.
- Phase 2: daemon, IPC, sessions, reattach, split panes, SSH.
- Phase 3: agent registry, structured jobs, hooks, workflows.
- Phase 4: QuorumGuard, approvals, executor, audit chain.
- CI and security scanning workflows, passing on Windows, macOS and Linux. The packaging workflow has not run.

## In progress

- Re-checking the Windows input fixes and the macOS signature on the maintainer's PC and Mac mini.
- Using the desktop app by hand on Windows and macOS.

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

- Windows-specific code paths now run in CI and on one Windows 11 PC, but named pipe access from a second user account, DPAPI, Credential Manager, WSL and Git Bash discovery have not been exercised.
- The NSIS installer installs per user without administrator rights; the MSI installs per machine and needs administrator rights.
- Installers are not signed with a publisher certificate. The macOS app has an ad-hoc signature only and is not notarized, so Gatekeeper rejects it; Windows SmartScreen will warn.
- Sessions do not survive a reboot or a daemon stop.

## Security limitations

- Same-user processes can read the IPC token and agent tokens, and can rewrite the audit log together with its key; the log is tamper-evident, not tamper-proof.
- Hooks only mediate agents that call them.
- Shell string analysis is conservative but cannot fully predict an interactive shell.
- Secret redaction is pattern based.
- Three unmaintained-crate advisories (`zvariant`, `zvariant_derive`, `zbus_names`) are accepted in `deny.toml` because they come in through the Linux Secret Service backend and have no maintained replacement in that dependency chain yet.

## Next tasks

1. Re-check on the Windows 11 PC: Ctrl+C, Ctrl+], the first typed key, and `daemon start` in a pipe; then use the desktop app with PowerShell 7, Windows PowerShell, Command Prompt, WSL and Git Bash, plus Credential Manager and named pipe access from a second user account.
2. Re-check the app signature on the Mac mini and use the desktop app by hand there.
3. Port the Unix-only integration tests (daemon, CLI, executor, PTY) to Windows.
4. Record the results here, then decide on signed installers.

## GitHub repository topics

To set on the repository when it is published: `terminal`, `windows-terminal`, `rust`, `tauri`, `agentic-ai`, `multi-agent-systems`, `cybersecurity`, `ssh`, `powershell`, `conpty`, `terminal-multiplexer`, `mcp`, `ai-agents`, `zero-trust`, `execution-integrity`, `prompt-injection`, `devops`, `aiops`, `cross-platform`, `open-source`.
