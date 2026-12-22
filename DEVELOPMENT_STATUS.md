# Development status

Last updated: 2026-12-22, for version 0.1.1. 0.1.1 changes only the desktop app's copy and paste keys; they were checked with unit tests and a browser run against the mock backend. The rest of this page records the 0.1.0 checks.

This file says exactly what works, what was tested where, and what is missing. If anything here disagrees with another document, this file is the one to trust; please report the mismatch.

## Where testing has happened

| Platform | What ran | Result |
| --- | --- | --- |
| Linux x86_64 (Ubuntu 24.04, cloud container) | Full Rust test suite, UI tests, lint and type checks, `cargo deny`, a release build of the Linux `.deb`, and the desktop app driven by hand under a virtual display | Passed (details below) |
| Windows 11 Pro x64 (10.0.26300), the maintainer's PC, commit `94b4960` | Rust tests, release build, UI tests, NSIS installer build, and the CLI used by hand to attach to sessions | 115 Rust tests and 11 UI tests passed; the installer built. Hand use found three input bugs, fixed in `bf68159` (see below). The desktop app was not run by hand. |
| macOS 27.2.1 on Apple silicon (arm64), the maintainer's Mac mini, commit `ea03ae7` | Rust tests, UI tests, app bundle build and launch, `codesign` and Gatekeeper checks | 147 Rust tests and 11 UI tests passed; the app built and launched. The bundle failed `codesign --verify --deep --strict`; fixed in `1ab17bf` (see below). |
| GitHub Actions: `ubuntu-latest`, `windows-latest`, `macos-latest`, commit `bf68159` | Format, clippy, Rust tests, desktop lint, type check, UI tests and bridge tests on all three; macOS also builds the app bundle and verifies its signature | All jobs passed: 150 Rust tests on Linux and macOS, 124 on Windows, plus 11 UI tests on each and 4 desktop bridge tests on Linux and macOS (the bridge tests are Unix only) |

The fixes below were made after those first runs. Both machines were then re-checked at commit `0f461f9`:

| Re-check at `0f461f9` | What ran | Result |
| --- | --- | --- |
| Windows 11 Pro PC | Rust tests, release build, UI tests, sidecars and NSIS installer; live tests in PowerShell and Command Prompt, compared with the old `94b4960` binaries | 124 Rust tests passed, including the three new Windows terminal tests; 11 UI tests passed; the installer built. Ctrl+C now stops `ping -t` (the old build kept running). Ctrl+] now detaches, both at an idle prompt and during `ping -t`, and reattach shows the scrollback (the old build did not detach). `daemon start` with piped output returns in under a second (the old build hung). Typing `ping` straight after start arrived intact 32 of 32 times with both the old and new builds, so the lost key did not reproduce through the CLI on this PC; run directly against the terminal layer, the first-keystroke test failed on the old code in both shells (ConPTY printed its cursor request and the command never ran) and passes on the new code. |
| Mac mini (macOS 27.2.1, arm64) | Rust tests, release build, UI tests, `tauri build`, signature checks, app launch; scripted terminal sessions in zsh 5.9 and bash 3.2.57 | 154 Rust tests (150 plus 4 desktop bridge tests) and 11 UI tests passed. `codesign --verify --deep --strict` passed for the bundle and for each of its three executables; Gatekeeper (`spctl`) still rejects the app, as expected for an ad-hoc signature without notarization. The rebuilt app launches. Keys sent straight after `session create -a` arrived intact, Ctrl+C stopped `sleep 30` and `ping`, Ctrl+] detached, reattach kept the scrollback, `audit verify` passed, and `daemon start` with piped output returned at once. |

Limits of these re-checks: keys were injected by scripts (into classic console windows on Windows, and through a scripted pseudoterminal on the Mac), not typed on a real keyboard, and Ctrl+] has not been tried by hand in Windows Terminal. The desktop app was not launched on the Windows PC, so its Ctrl+C fix (in the app's own daemon launcher) has not been checked live; on the Mac the app was launched but not used by clicking through it. In Command Prompt, typing `exit` after interrupting `ping` reports the session as failed with code -1073741510 (the Windows "ended by Ctrl+C" status), which seems to be Command Prompt carrying the Ctrl+C code into its own exit; this is not yet investigated.

### Found on real hardware and fixed

- **Windows: first key lost.** Typing `ping` in a new session ran `ing`. ConPTY asks the terminal for the cursor position when a session starts and waits for the answer; with no terminal attached yet, it consumed the first key. The daemon now answers that first request itself (fixed in `bf68159`; Windows test `first_keystrokes_reach_cmd`).
- **Windows: Ctrl+C did not stop commands** such as `ping -t`. The CLI and the desktop app started the daemon with `CREATE_NEW_PROCESS_GROUP`, which turns off Ctrl+C for the daemon and every shell it starts. The flag is gone, and the PTY layer turns Ctrl+C handling back on before it starts a shell (`bf68159`; Windows test `ctrl_c_stops_a_running_command`).
- **Windows: Ctrl+] did not detach** from `termquorum session attach`. ConPTY's request for "win32-input-mode" reached Windows Terminal, which then sent keys as escape sequences. The daemon now removes that request from session output (`bf68159`; Windows test `win32_input_mode_request_is_not_passed_on`).
- **Windows: `termquorum daemon start | Out-Null` hung** until the daemon stopped, because the daemon inherited the CLI's piped standard handles. They are now made non-inheritable while the daemon starts (`bf68159`; no automated test yet).
- **Windows: torn audit record recovery failed** with "Access is denied", because an append-only file handle cannot be truncated on Windows (found by CI; fixed in `ea03ae7`).
- **Windows: the default policy version changed** when Git checked files out with CRLF line endings. The version hash now reads CRLF as LF, and `.gitattributes` checks text out with LF everywhere (found by CI; fixed in `94b4960`).
- **macOS: the app bundle's signature was incomplete.** Only the executables carried the linker's automatic ad-hoc signature, so `codesign --verify --deep --strict` failed. The bundle is now signed ad hoc (`signingIdentity` `"-"`) and CI verifies it strictly (`1ab17bf`). This is an ad-hoc signature, not a Developer ID signature, and the app is not notarized, so Gatekeeper still rejects it; CI prints that result.

The three Windows input tests pass with the fixes in CI and on the Windows PC. On the PC, the first-keystroke test was also run against the code before the fix and failed there, so it does catch the original bug; the other two were not run against the old code, though the live comparison above shows the old behavior they guard against.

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

### Control plane additions (Linux, 2026-12-16)

The managed policy, scripting commands and restorable sessions were added after the comparison with Rex in [docs/CONTROL_PLANE.md](docs/CONTROL_PLANE.md).

| Check | Result |
| --- | --- |
| `cargo test --workspace --locked` | 170 passed, 0 failed, 0 ignored (16 new: 9 managed policy unit tests, 1 engine test, 4 key and text helpers, 1 daemon restore test, 1 CLI scripting test) |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Clean on Linux, and clean when checked for `x86_64-pc-windows-gnu` (compiled, not run) |
| By hand with a temporary home | `session send`, `send-key ctrl+c`, `wait --for-text`, `wait --timeout` (exit 9), `capture`, `events`; a restorable session restored as a new process after `daemon stop` and `daemon start --restore`; driving `python3` with the scripting example in `docs/CLI.md` |

GitHub Actions at `d2bcf7a`, all passed:

| Workflow | Result |
| --- | --- |
| CI | 166 Rust tests on Linux and macOS and 136 on Windows (the Unix-only daemon, CLI, executor and PTY tests do not run there); 11 UI tests on all three; 4 desktop bridge tests on Linux and macOS |
| Security | `cargo deny`, `npm audit`, gitleaks secret scan over the full history and SBOM passed. CodeQL is skipped while the repository is private. |
| Package | Installers built on all three. Each was then installed on a clean runner and started: the Linux `.deb` with `apt`, the per-user NSIS installer on Windows with `/S`, and the macOS app copied from the DMG (after `codesign --verify --deep --strict`). `termquorum version` and `termquorumd --version` ran from the installed copy, and the desktop app was still running 15 seconds after start on all three (Linux under a virtual display). That is a launch check, not hands-on use. |
| PyPI | Wheels built for Linux x86_64 (manylinux 2.28), Windows x86_64, macOS arm64 and macOS x86_64. Each except macOS x86_64 was installed into a fresh virtual environment and ran `termquorum version`, `termquorumd --version` and a policy check. Nothing was published. |
| Container | Image built, runs as a non-root user and evaluates a policy check. Nothing was pushed. |

### Release state (2026-12-16)

| Item | State |
| --- | --- |
| Repository | Public since 2026-12-16 |
| Security workflow after going public | `cargo deny`, `npm audit`, gitleaks, SBOM and CodeQL (Rust, JavaScript and TypeScript, Actions) all passed |
| Website | Deployed by the Pages workflow to `https://sunilgentyala.com/termquorum/` |
| Tag `v0.1.0` | Points at `e655eb5`, tagged by Sunil Gentyala |
| GitHub release | The `Package` workflow built the installers from the tag, and the pre-release was published on 2026-12-16. Installers have no publisher signature. |
| Container | `ghcr.io/sunilgentyala/termquorum:0.1.0` pushed from the tag after the build, non-root and policy checks passed. A new GHCR package starts private. |
| PyPI | 0.1.0 wheels for four platforms were published on 2026-12-16 at https://pypi.org/project/termquorum/. The Windows wheel was installed from PyPI on the maintainer's Windows 11 PC and ran `termquorum version`, `termquorumd --version` and a policy check. |

Not yet done: the Windows owner check for the managed policy file has been compiled but not run against a real managed policy on Windows, and no managed policy has been installed on the Windows PC or the Mac mini. The desktop app has still not been used by hand on Windows or macOS.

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
| Installation documentation | Done (build from source, and unsigned installers on the v0.1.0 pre-release) |
| Honest feature and limitation matrix | README and this file |

## Completed

- Phase 1: research and design documents; workspace; terminal core; desktop shell.
- Phase 2: daemon, IPC, sessions, reattach, split panes, SSH.
- Phase 3: agent registry, structured jobs, hooks, workflows.
- Phase 4: QuorumGuard, approvals, executor, audit chain.
- CI and security scanning workflows, passing on Windows, macOS and Linux. The packaging workflow has not run.
- Control plane additions: managed policy, scripting commands and restorable sessions (Linux; see above).

## In progress

- Using the desktop app by hand on Windows and macOS, including its Ctrl+C fix on Windows.
- Trying Ctrl+] by hand in Windows Terminal.

## Planned

- Managed policy from macOS configuration profiles and Windows Group Policy registry keys; programs reporting their own restart command; WaitingForInput detection through a program status protocol.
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
- Running processes do not survive a reboot or a daemon stop. Sessions marked restorable are started again as new processes; nothing starts the daemon at login unless the user sets that up.

## Security limitations

- Same-user processes can read the IPC token and agent tokens, and can rewrite the audit log together with its key; the log is tamper-evident, not tamper-proof.
- Hooks only mediate agents that call them.
- Shell string analysis is conservative but cannot fully predict an interactive shell.
- Secret redaction is pattern based.
- Three unmaintained-crate advisories (`zvariant`, `zvariant_derive`, `zbus_names`) are accepted in `deny.toml` because they come in through the Linux Secret Service backend and have no maintained replacement in that dependency chain yet.

## Next tasks

1. On the Windows 11 PC, use the desktop app by hand with PowerShell 7, Windows PowerShell, Command Prompt, WSL and Git Bash, try Ctrl+] in Windows Terminal with a real keyboard, and exercise Credential Manager and named pipe access from a second user account.
2. Use the desktop app by hand on the Mac mini.
3. Look into the Command Prompt exit code after an interrupted command.
4. Port the Unix-only integration tests (daemon, CLI, executor, PTY) to Windows.
5. Record the results here, then decide on signed installers.

## GitHub repository About and topics

About description (Settings is not reachable from this build environment, so the maintainer sets it):

> One Terminal. Many Agents. Trusted Execution. Open-source, Windows-first terminal where AI agent commands pass a deterministic policy engine, risky ones wait for signed human approval, and every decision lands in a signed audit log.

Website: `https://sunilgentyala.com/termquorum/`

## GitHub repository topics

To set on the repository when it is published: `terminal`, `windows-terminal`, `rust`, `tauri`, `agentic-ai`, `multi-agent-systems`, `cybersecurity`, `ssh`, `powershell`, `conpty`, `terminal-multiplexer`, `mcp`, `ai-agents`, `zero-trust`, `execution-integrity`, `prompt-injection`, `devops`, `aiops`, `cross-platform`, `open-source`.
