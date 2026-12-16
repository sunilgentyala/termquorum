# TermQuorum Technical Research

Status: research baseline for version 0.1.0.
Research window: 2026-12-15. Every external source below lists the date it was accessed. Version numbers were read from the crates.io and npm registries on that date and are pinned in `Cargo.lock` and `apps/desktop/package-lock.json`.

This document records what was verified, what was decided, and what remains open. Where a source did not state something, this document says so instead of filling the gap.

## 1. Technology versions (verified 2026-12-15)

Registry lookups were made with `cargo search`, the crates.io API and `npm view` on 2026-12-15.

| Component | Version chosen | Why this version | License |
| --- | --- | --- | --- |
| Rust toolchain | 1.97.0 (stable) | Current stable in the build environment; edition 2024 | MIT OR Apache-2.0 |
| tokio | 1.x (1.54 line) | Async runtime for the daemon, IPC and SSH | MIT |
| portable-pty | 0.9.0 | ConPTY on Windows and openpty on Unix behind one API; maintained in the WezTerm repository | MIT |
| russh | 0.66.x | Pure Rust SSH client; last release 2026-12-05 | Apache-2.0 |
| interprocess | 2.4.x | Named pipes on Windows and Unix domain sockets behind one local-socket API | MIT OR Apache-2.0 |
| ed25519-dalek | see `Cargo.lock` | Ed25519 signatures for audit events | BSD-3-Clause |
| sha2 | see `Cargo.lock` | SHA-256 hash chain | MIT OR Apache-2.0 |
| keyring | 4.2.0 (`v1` feature) | Windows Credential Manager, macOS Keychain, Linux Secret Service | MIT OR Apache-2.0 |
| clap | 4.6.x | CLI parsing | MIT OR Apache-2.0 |
| Tauri | 2.13.1 (crate), CLI 2.13.1, `@tauri-apps/api` 2.13.0 | Latest stable 2.x. The 3.0 line is still alpha and was not used. | MIT OR Apache-2.0 |
| React | 19.x | UI | MIT |
| Vite | see `package-lock.json` | Frontend build | MIT |
| Tailwind CSS | 4.x | Styling | MIT |
| @xterm/xterm | 6.0.0 | Terminal renderer in the webview | MIT |
| Vitest / Playwright | see `package-lock.json` | Frontend unit tests (Vitest); Playwright is installed for browser tests, none written yet in 0.1.0 | MIT / Apache-2.0 |

Rule followed: stable releases only. Pre-release lines (Tauri 3 alphas, `russh-keys` betas) were excluded.

## 2. Windows ConPTY

Source: Microsoft Learn, "Creating a Pseudoconsole session", https://learn.microsoft.com/en-us/windows/console/creating-a-pseudoconsole-session (page last updated 2022-09-20; accessed 2026-12-15). Also "CreatePseudoConsole function", https://learn.microsoft.com/en-us/windows/console/createpseudoconsole (accessed 2026-12-15).

What the documentation requires, and how TermQuorum follows it:

| Documented requirement | TermQuorum approach |
| --- | --- |
| Two pipes, synchronous I/O, no `OVERLAPPED` | Delegated to `portable-pty`, which creates the pipes and the pseudoconsole |
| `STARTUPINFOEX` with `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`, then `CreateProcessW` with `EXTENDED_STARTUPINFO_PRESENT` | Done inside `portable-pty`'s ConPTY backend |
| Service input and output on separate threads to avoid deadlock | One blocking reader thread per session, writes on the caller's thread |
| `ResizePseudoConsole` on size changes | Exposed as `Session::resize` and the `Resize` IPC request |
| `ClosePseudoConsole` terminates attached processes and may emit a final frame, so keep draining | The reader thread keeps reading until EOF after a stop request |
| Closing while the child starts can produce error `0xc0000142` | Stop requests wait for the spawn call to return before closing |

ConPTY alone does not guarantee that grandchildren end when a session ends, because a child can detach from the console. TermQuorum therefore also assigns each session's root process to a Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (see `crates/terminal-core/src/windows_job.rs`). Job Objects are documented at https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects (accessed 2026-12-15).

## 3. Terminal multiplexing implementations

| Product | Documented model | Source (accessed 2026-12-15) |
| --- | --- | --- |
| tmux | "tmux is a terminal multiplexer"; programs "keep running in the background" after detach and can be reattached from another terminal. The wiki page does not list platforms or a license. | https://github.com/tmux/tmux/wiki |
| WezTerm | Multiplexing "domains": Unix domains (documented as working on all systems including Windows), SSH domains (needs a compatible WezTerm on the remote host), and TLS domains that reconnect automatically. WSL integration through Unix domains "only works with WSL 1". | https://wezterm.org/multiplexing.html |
| Superlogical Rex | Sessions run on a "Rex Server" so they "keep going when you disconnect"; native SSH and Tailscale support; a `rex` CLI that can run, wait on, capture and send input to panes; programs can tell Rex how to restart after "a server update, a crash or a reboot". Native apps on Mac, iPhone, iPad and Windows; server on Linux, FreeBSD and Windows. | https://www.superlogical.com/rex |

Design lessons taken: a long-lived per-user server process that owns the PTYs is the established way to make sessions survive client disconnects. TermQuorum uses the same shape (the `termquorumd` daemon). Rex's documented "restart command" idea is a reminder that surviving a reboot means re-running a command, not resuming a process; TermQuorum's documentation keeps those two things separate.

Rex re-checked on 2026-12-16 (pages listed in [CONTROL_PLANE.md](CONTROL_PLANE.md#6-sources-rex)). Its device policy is an administrator-owned file, macOS profile or registry key in which the strictest value wins and an untrusted file turns remote features off; its documentation says the server "trusts a caller based only on how they connect" and lists full authentication and authorization as planned. Lessons taken into 0.1.0: scripting commands for panes (`session send`, `send-key`, `capture`, `wait`, `events`), an administrator-owned managed policy with the same "strictest wins, untrusted means off" rule applied to agent governance, and restorable sessions that start again as new processes after a daemon restart.

## 4. SSH, PowerShell Remoting, WinRM and WSL

**SSH.** TermQuorum uses `russh` (pure Rust, Apache-2.0, repository https://github.com/warp-tech/russh, release 0.66.1 on 2026-12-05 per crates.io, accessed 2026-12-15). Pure Rust avoids shipping a C SSH library on Windows. Host keys are checked against the user's `~/.ssh/known_hosts` and TermQuorum's own known-hosts file. There is no option to skip verification.

**PowerShell Remoting.** Microsoft documents two transports (https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/ssh-remoting-in-powershell, accessed 2026-12-15):

- SSH-based remoting needs PowerShell 6 or later on both ends plus an sshd `Subsystem powershell` entry, and uses `-HostName`, `-UserName` and `-KeyFilePath`. Authentication is handled by SSH. JEA endpoint configuration is not supported over SSH.
- WinRM-based remoting is primarily Windows, supports JEA, and handles authentication in PowerShell and WinRM.

TermQuorum 0.1.0 does not reimplement either protocol. A PowerShell Remoting or WinRM connection profile starts a local `pwsh` (or Windows PowerShell) process in a real PTY and runs `Enter-PSSession` with the profile's parameters. PowerShell then performs authentication and certificate checks itself. This is honest about what is and is not ours, and avoids writing a WS-Management client.

**WSL.** Microsoft documents `wsl --list --verbose` (also `wsl -l -v`), the `--quiet` option to list names only, and `wsl --distribution <Distribution Name> --user <User Name>` (https://learn.microsoft.com/en-us/windows/wsl/basic-commands, page dated 2025-12-01, accessed 2026-12-15). TermQuorum discovers distributions with `wsl.exe --list --quiet` and launches them with `wsl.exe --distribution <name>`. The page does not state the output encoding of `wsl.exe`; in practice the list output is UTF-16LE, so the parser accepts UTF-16LE and falls back to UTF-8. This is an engineering assumption that the Windows CI job is meant to confirm.

## 5. AI agent orchestration and agent CLIs

The three agent CLIs named in the specification all document a pre-tool hook that can block a shell command before it runs. This is the most reliable integration point, because it is enforced by the agent itself before execution, and it gives TermQuorum the exact command text.

| Agent | Hook | Command field | Deny format | Source (accessed 2026-12-15) |
| --- | --- | --- | --- | --- |
| Claude Code | `PreToolUse`, matcher `Bash` | `tool_input.command` | `hookSpecificOutput` with `permissionDecision: "deny"` and `permissionDecisionReason`; exit code 2 also blocks | https://code.claude.com/docs/en/hooks.md |
| OpenAI Codex | `PreToolUse`, matcher `Bash`; configured in `hooks.json` or `config.toml`; hooks must be reviewed and trusted before they run | `tool_input.command` | Same `hookSpecificOutput` shape, or `{"decision": "block", "reason": ...}`; exit code 2 blocks | https://learn.chatgpt.com/docs/hooks.md (redirected from developers.openai.com/codex/hooks.md) |
| Gemini CLI | `BeforeTool`, matcher `run_shell_command` | `tool_input.command` | `{"decision": "deny", "reason": ...}`; exit code 2 blocks | https://geminicli.com/docs/hooks/reference.md and https://geminicli.com/docs/tools/shell |

Consequences for the design:

1. TermQuorum ships `termquorum hook <agent>` adapters that read the agent's hook JSON, send the command to QuorumGuard, and print the agent's own deny format. If QuorumGuard needs a human, the adapter waits for an approval made in TermQuorum, bound to the exact command.
2. A hook decision is enforced by the agent process, not by TermQuorum. If the agent is modified or the hook is removed, TermQuorum cannot see the command. The threat model records this.
3. For agents that TermQuorum runs itself, the stronger path is the structured execution API, where TermQuorum spawns the program and the agent never gets a shell.

General-purpose orchestration frameworks (LangGraph, AutoGen, CrewAI and similar) were not adopted. TermQuorum needs a small DAG runner with policy hooks at every step, and depending on a Python framework would cut against the single Rust daemon design. This is a scope decision, not a judgment of those frameworks.

## 6. Model Context Protocol

The current revision is **2026-07-28** (changelog: https://modelcontextprotocol.io/specification/2026-07-28/changelog.md, accessed 2026-12-15). Changes that matter for a gateway:

- Protocol-level sessions and the `Mcp-Session-Id` header were removed; the `initialize` handshake was removed. Each request carries its protocol version and client capabilities in `_meta`.
- Servers must implement `server/discover`.
- Server-initiated requests (sampling, elicitation, roots) were replaced by the Multi Round-Trip Request pattern (`resultType: "input_required"`).
- Roots, Sampling and Logging are deprecated. The HTTP+SSE transport is deprecated in favor of Streamable HTTP.
- Authorization clarifications: clients must validate `iss` (RFC 9207) and must key stored credentials by issuer.

Implication: the MCP gateway is Phase 5 in the roadmap. Building it against a revision that just removed sessions means the gateway should be stateless per request, which also simplifies per-call policy checks. Local stdio servers come first, as the specification requests. Tool descriptions and tool annotations are treated as untrusted input regardless of revision.

## 7. Security risks of autonomous terminal execution

Primary references:

- OWASP GenAI Security Project, "LLM01:2025 Prompt Injection", https://genai.owasp.org/llmrisk/llm01-prompt-injection/ (accessed 2026-12-15).
- Microsoft Learn, ConPTY and Job Objects pages cited above, for process lifetime behavior.

Risks that shaped QuorumGuard:

1. **Indirect prompt injection.** Text in terminal output, files, web pages, logs or MCP results can carry instructions. An agent that reads it may act on it. Defense: such data never changes policy; policy is loaded from files the user controls and evaluated deterministically.
2. **Shell string ambiguity.** A command string passed to a shell can hide execution in substitutions (`$(...)`, backticks), pipelines, redirections, aliases, functions, `eval`, nested shells (`bash -c`, `powershell -EncodedCommand`, `cmd /c`), and interpreter one-liners (`python -c`). Static inspection of a string cannot prove what a shell will do. QuorumGuard therefore prefers structured `{executable, args}` requests and treats any shell metacharacter or nested interpreter in a restricted mode as "ambiguous", which fails closed.
3. **Approval substitution and replay.** An approval must cover exactly the operation that was reviewed. QuorumGuard hashes a canonical form of the request and binds approvals to that digest, the policy version and an expiry, and consumes each approval once.
4. **Terminal escape sequences.** Remote output can contain OSC sequences (clipboard writes, hyperlinks, title changes). xterm.js is configured without clipboard write access from OSC 52, and output shown to AI providers passes through redaction.
5. **Audit tampering.** A hash chain plus signatures detects edits, but anyone holding the signing key on a compromised host can rewrite history. This is tamper-evident, not tamper-proof.

## 8. Rust terminal and networking libraries considered

| Need | Chosen | Alternatives considered | Reason |
| --- | --- | --- | --- |
| PTY | `portable-pty` | `conpty` crate, `windows` crate direct calls, `nix::pty` | One API for ConPTY and Unix PTY, large user base through WezTerm. Its last release is 2025-02-11, so maintenance pace is slower; it is isolated behind `terminal-core` so it can be replaced. |
| Local IPC | `interprocess` | `tokio` named pipes plus `tokio::net::UnixListener` | One type for both platforms and supports a custom security descriptor on Windows pipes. |
| SSH | `russh` | `ssh2` (libssh2 binding), `openssh` (wraps the system client) | Pure Rust and async; no C library to ship on Windows. |
| Signatures | `ed25519-dalek` | `ring`, `aws-lc-rs` | Small, widely reviewed, no C build step. |
| Policy | In-house deterministic rules (TOML) | Cedar (`cedar-policy`, Apache-2.0, Rust), OPA (Go, Rego) | See section 10. |
| Secrets | `keyring` | Direct `windows-sys` Credential Manager calls | Covers all three desktop platforms with one API. |

## 9. Dependency licensing and maintenance

Policy: only permissive licenses compatible with Apache-2.0 distribution (MIT, Apache-2.0, BSD, ISC, Zlib, Unicode-3.0, MPL-2.0 for unmodified use). The allowed list lives in `deny.toml` and is enforced by `cargo deny check licenses` in CI. Copyleft licenses such as GPL and AGPL are rejected.

## 10. Policy engine evaluation: Cedar and OPA

Sources: Cedar repository https://github.com/cedar-policy/cedar and CNCF project page https://www.cncf.io/projects/cedar/ (both accessed 2026-12-15).

- **Cedar** is a Rust library under Apache-2.0 that evaluates principal, action, resource and context. It would embed cleanly.
- **OPA** is written in Go. Embedding it in a Rust daemon means running a sidecar or compiling Rego to WebAssembly, which adds a second runtime.

Decision for 0.1.0: a small in-house rule engine with TOML policies. QuorumGuard's hard part is not authorization logic; it is normalizing a command and classifying its risk, which neither engine does. The in-house engine is fully deterministic, has no dynamic code, and fits in one reviewable module. Cedar remains the preferred option for role-based authorization of who may approve what, and is scheduled for evaluation in the roadmap. This choice is recorded in `docs/ARCHITECTURE.md` as ADR-004.

## 11. Evaluation of sunilgentyala/aegis-integrity

Inspected by cloning https://github.com/sunilgentyala/aegis-integrity at commit `3f6da70a0639a0a446dd73eac80819b16279baa4` (committed 2026-12-14; inspected 2026-12-15).

What the repository actually is: "AEGIS Academic Integrity Checker", a Python package (version 3.7.0 per its README) that checks academic papers for invented citations, plagiarism against a user-supplied corpus, and related signals. It ships a CLI (`aegis analyze`), an MCP server (`aegis/mcp_server.py`), and tests.

License: GNU Affero General Public License v3.0 or later from v3.4.0; releases up to v3.3.2 were MIT (per its `NOTICE` and `LICENSE-MIT-historical.txt`).

Findings:

- It has no execution audit log, hash chain, signature scheme or verification command. Those would all have to be written for TermQuorum regardless.
- Its domain (document integrity) does not overlap with execution integrity.
- Linking or bundling AGPL code into an Apache-2.0 product would impose AGPL obligations on distributors.

Decision: no code integration. TermQuorum's audit layer is implemented independently in `crates/audit-integrity`. A possible future link is documentation-level only, for example verifying a TermQuorum audit bundle that is cited in a paper checked by AEGIS. Nothing in TermQuorum depends on AEGIS.

## 12. Technical gaps observed

These are gaps relative to the TermQuorum specification, stated from the documentation each product publishes. They are not claims that the products are deficient for their own goals.

- None of the documentation reviewed for tmux, WezTerm, Windows Terminal, Warp or Rex describes deterministic, per-command policy enforcement for AI agents bound to an exact reviewed command, or a signed, verifiable audit trail of agent executions. Absence from documentation is not proof of absence; see `docs/COMPETITIVE_ANALYSIS.md`.
- WezTerm documents that its Unix-domain WSL integration only works with WSL 1.
- Agent CLIs each implement their own approval prompts; there is no shared, cross-agent policy layer in their documentation. Their hook systems make one possible, which TermQuorum uses.

## 13. Open research items

- Confirm `wsl.exe --list --quiet` encoding on current Windows builds in CI.
- Confirm named-pipe security descriptor behavior under Windows Server 2022 and 2025 in CI.
- Measure ConPTY throughput on real Windows hardware before publishing any benchmark.
- Re-evaluate Cedar for approver role mapping (roadmap Phase 4.5).
