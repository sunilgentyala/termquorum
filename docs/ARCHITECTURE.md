# TermQuorum Architecture

Version: 0.1.0 design. Status of each component is tracked in `DEVELOPMENT_STATUS.md`; this file describes the design, including parts that are planned.

## 1. Goals and non-goals

Goals for 0.1.0:

- Real terminal sessions backed by real processes (ConPTY on Windows, a Unix PTY elsewhere).
- Sessions owned by a per-user background process so they survive the desktop window closing.
- A hard boundary between unrestricted human terminals and policy-managed agent execution.
- Deterministic policy decisions, approvals bound to the exact reviewed operation, and a signed, hash-chained audit trail.

Non-goals for 0.1.0:

- Network-reachable daemon. The daemon listens only on a local named pipe or Unix socket.
- Surviving a host reboot. A reboot ends every process; TermQuorum can only restore recorded history.
- Controlling what a human types in an unrestricted shell.

## 2. Component overview

```mermaid
flowchart LR
  subgraph Clients
    UI["Desktop app<br/>(Tauri 2, React, xterm.js)"]
    CLI["termquorum CLI"]
    HOOK["Agent hook adapters<br/>(Claude Code, Codex, Gemini CLI)"]
  end
  subgraph Daemon["termquorumd (per user)"]
    IPC["IPC server<br/>named pipe or Unix socket<br/>+ token handshake"]
    SM["Session manager<br/>PTY sessions, scrollback,<br/>attach and detach"]
    SSH["SSH manager<br/>russh, known hosts"]
    QG["QuorumGuard<br/>normalize, classify,<br/>policy, approvals"]
    EX["Structured executor<br/>no shell, scrubbed env,<br/>timeouts, Job Objects"]
    AUD["Audit integrity<br/>SHA-256 chain + Ed25519"]
    REG["Agent registry<br/>and job tracker"]
  end
  OS[("OS: ConPTY / PTY,<br/>Credential Manager / Keychain")]
  UI --> IPC
  CLI --> IPC
  HOOK --> IPC
  IPC --> SM
  IPC --> QG
  IPC --> REG
  SM --> SSH
  SM --> OS
  QG --> EX
  QG --> AUD
  EX --> AUD
  EX --> OS
```

## 3. Repository layout

The layout follows the specification, adjusted to what 0.1.0 actually needs. Crates that would have been empty in 0.1.0 were not created.

| Path | Crate or package | Purpose |
| --- | --- | --- |
| `crates/protocol` | `termquorum-protocol` | IPC frame codec, request, response and event types, endpoint naming, client helper |
| `crates/terminal-core` | `termquorum-terminal-core` | PTY spawn through `portable-pty` (ConPTY or Unix PTY), shell profile discovery, Windows Job Objects, scrollback ring buffer |
| `crates/privacy` | `termquorum-privacy` | Secret pattern detection and redaction |
| `crates/audit-integrity` | `termquorum-audit` | Audit events, canonical JSON, hash chain, signatures, bundles, verification |
| `crates/quorumguard` | `termquorum-quorumguard` | Request normalization, shell analysis, risk classification, policy evaluation, approvals, structured executor |
| `crates/credential-store` | `termquorum-credentials` | OS keychain backed secret storage, DPAPI helpers on Windows |
| `crates/ssh-manager` | `termquorum-ssh` | Connection profiles, known-hosts verification, SSH client sessions |
| `crates/agent-runtime` | `termquorum-agents` | Agent registry, agent identity tokens, hook adapters |
| `crates/session-manager` | `termquorum-daemon` | The `termquorumd` binary: sessions, IPC server, jobs, approvals, audit writer |
| `crates/cli` | `termquorum-cli` | The `termquorum` binary |
| `apps/desktop` | `termquorum-desktop` (npm) and `src-tauri` (Rust) | Desktop application |
| `policies/` | | Example QuorumGuard policies |
| `packaging/windows` | | WinGet manifest template, packaging notes |

Deviation from the proposed structure: the specification lists separate `windows-conpty` and `unix-pty` crates and a separate `policy-engine` crate. `portable-pty` already unifies ConPTY and Unix PTYs, and the policy engine is tightly coupled to QuorumGuard's normalization, so these were merged into `terminal-core` and `quorumguard` to avoid empty layers. The TypeScript `packages/` folder was not created because 0.1.0 has one frontend; shared types live in `apps/desktop/src/lib/types.ts`.

## 4. Processes and trust boundaries

```mermaid
flowchart TB
  subgraph User["Same OS user account"]
    direction TB
    D["termquorumd"]
    A["Desktop app"]
    C["CLI"]
    AG["AI agent process<br/>(Claude Code, Codex, ...)"]
  end
  R[("Remote hosts")]
  P[("AI providers")]
  A -- "pipe/socket + token" --> D
  C -- "pipe/socket + token" --> D
  AG -- "hook adapter or agent token" --> D
  D -- "SSH (verified host key)" --> R
  AG -. "agent's own network use,<br/>not mediated" .-> P
```

Boundaries:

1. **IPC boundary.** The daemon accepts connections only from the local machine. On Windows the pipe is created with a security descriptor that grants access only to the current user and SYSTEM, and with remote clients rejected. On Unix the socket lives in a directory with mode `0700`. Every connection must then present the per-user token stored in `ipc.token` (mode `0600` on Unix; on Windows it sits in the user's profile, which is not readable by other standard users by default).
2. **Agent boundary.** An agent that wants managed execution authenticates with its own agent token. Tokens are stored only as SHA-256 hashes in `agents.toml` and compared in constant time. An agent token cannot approve anything.
3. **Reviewer boundary.** Approvals are Ed25519 signatures made with a reviewer key. The daemon checks each signature against the public keys registered in the policy file. Two approvals count as two reviewers only if they come from two distinct registered keys.
4. **Human terminal boundary.** Interactive sessions the user opens are unrestricted. QuorumGuard does not inspect them, and the UI labels them as such. Only agent jobs and hook-checked agent commands are policy-managed.
5. **Administrator boundary.** A managed policy file, owned by root or Administrators at a fixed machine-wide path, sits above each user's policy. The daemon checks the file's owner and permissions before trusting it; a file that fails the check or does not parse puts TermQuorum in lockdown (agents denied, SSH refused, sessions recorded). See [CONTROL_PLANE.md](CONTROL_PLANE.md#managed-policy).

## 5. Session engine

Each session is one of:

- **Local**: a shell profile (PowerShell 7, Windows PowerShell, Command Prompt, WSL distribution, Git Bash, or a custom executable on Windows; the login shell, bash, zsh or fish on Unix) running in a PTY.
- **SSH**: an interactive shell channel on a remote host, bridged into the same session model.
- **Command**: an arbitrary profile command line, such as `pwsh -NoExit -Command Enter-PSSession ...` for PowerShell Remoting.

The daemon owns the PTY master and a bounded scrollback ring buffer (default 2 MiB per session, configurable). Clients attach and receive the buffered bytes followed by live output. Several clients can attach to one session at once. A client disconnect only detaches; the process keeps running.

Session states and how each is detected:

| State | Meaning | Detection in 0.1.0 |
| --- | --- | --- |
| Running | Process alive and produced output recently | Default while alive |
| Idle | Process alive, no output for 30 seconds | Timer (fixed in 0.1.0) |
| WaitingForInput | Process is blocked on input | Not detected automatically in 0.1.0; reserved |
| WaitingForApproval | An agent job in this session waits on QuorumGuard | Set by the job tracker |
| Completed | Exited with status 0 | Exit status |
| Failed | Exited non-zero, spawn failed, or SSH failed | Exit status or error |
| Disconnected | Remote transport lost while the session object remains | SSH channel closed without exit status |
| Terminated | Stopped by a user request | Stop request |

Four recovery notions are kept separate:

1. **Reconnecting to a surviving process.** Supported while the daemon runs: close the window, reopen, reattach.
2. **Restoring terminal history.** Supported from the in-memory buffer while the daemon runs, and from an optional recording file after it stops.
3. **Restarting an interrupted application.** A profile can be relaunched; this starts a new process, not the old one. A session created with `--restorable` (or an SSH connection opened with `--restorable`) is saved in `restorable-sessions.json` in the data directory: its name, profile or command, working folder, environment class, recording choice and host. `session restore`, `daemon start --restore` or `restore_on_start = true` in `config.toml` starts each saved session again as a new process. Running sessions are skipped; a session you stop or remove is forgotten. The file holds command lines, so commands with secrets in their arguments should not be made restorable.
4. **Application-level checkpoint and recovery.** Only possible when an application implements it. TermQuorum does not claim to checkpoint arbitrary processes, and nothing survives a host reboot.

## 6. IPC protocol

Frames are a 4-byte big-endian length followed by a UTF-8 JSON document, with a 16 MiB frame limit. The first frame from a client must be `Hello { token, client }`. Requests carry a numeric id; responses echo it. Events (session output, state changes, approval changes) are pushed without an id. Terminal bytes travel base64-encoded. Types are defined in `crates/protocol/src/types.rs`, framing in `frame.rs`.

## 7. QuorumGuard

The control plane (who can drive sessions) and the governance plane (whether an agent may act) are described together, with a comparison to Rex, in [CONTROL_PLANE.md](CONTROL_PLANE.md).

QuorumGuard is the enforcement path for every managed agent execution. Its steps map one to one to the specification:

| Step | Implementation |
| --- | --- |
| 1. Authenticate the agent | Agent token hashed and compared in constant time against the registry |
| 2. Identify the operation | `ExecRequest`: executable, args, cwd, target, environment class, optional raw shell string |
| 3. Normalize | Executable basename lowercased, Windows extensions stripped, cwd made absolute and checked, shell strings analyzed |
| 4. Validate permissions | Agent's allowed environments and executables from `agents.toml` |
| 5. Environment policy | Per-class settings in the policy file (development, testing, staging, production, restricted) |
| 5a. Managed policy | The administrator's managed policy, if present: agents or programs off, minimum decision per environment class. It can only make the decision stricter. |
| 6. Risk | Deterministic rules produce LOW, MEDIUM, HIGH or CRITICAL with reasons |
| 7. Independent review | `REQUIRE_INDEPENDENT_REVIEW` needs approvals from distinct registered reviewer keys |
| 8. Human approval | `REQUIRE_APPROVAL` needs at least one human reviewer signature |
| 9. Bind approval | Each approval signs the request digest, policy version, approval id and expiry |
| 10. Least-privilege execution | Direct spawn with no shell, scrubbed environment, timeout, output cap, Job Object on Windows, process group on Unix |
| 11. Record | Decision event and result event appended to the audit log |
| 12. Evidence | Each event is hash-chained and signed; bundles verify offline |

Decisions: `ALLOW`, `DENY`, `REQUIRE_APPROVAL`, `REQUIRE_INDEPENDENT_REVIEW`, `REQUIRE_SANDBOX_EXECUTION`. TermQuorum 0.1.0 has no sandbox, so `REQUIRE_SANDBOX_EXECUTION` is enforced as a refusal with that reason. It is never silently downgraded to `ALLOW`.

Shell strings: a raw command string (for example from an agent hook) is parsed for pipelines, redirection, command substitution, variable expansion, globbing, command separators, nested shells and interpreter one-liners. Any of these makes the request "ambiguous". In `production` and `restricted` the default for ambiguous requests is `DENY`; elsewhere it is `REQUIRE_APPROVAL`. This is a deliberate limit: **an arbitrary interactive shell cannot be reliably controlled by inspecting command strings**, so QuorumGuard only promises enforcement for structured requests and for the single command string a hook hands it.

## 8. Approvals

An approval request records: request id, agent id, target, executable and args, cwd, policy version, environment class, the request digest, the required strategy, and an expiry. A reviewer approves by signing

```
termquorum-approval/1 | approval_id | request_digest | decision | reviewer | issued_at
```

with their Ed25519 key. The daemon verifies the signature, checks the reviewer is registered, rejects duplicates from the same key, and evaluates the strategy:

- `single`: one human approval.
- `two_independent`: two human approvals from distinct keys.
- `majority`: more than half of the registered human reviewers.
- `role`: at least one approval from a reviewer holding a listed role.

Every strategy has a time limit. AI reviewers may be registered with `kind = "agent"`; their signatures are recorded but never counted toward a quorum. Execution consumes the approval: a second execution with the same approval fails, as does execution after expiry or with any field changed, because the digest would differ.

## 9. Execution integrity

Each audit event has: `event_id`, `seq`, `session_id`, `agent_id`, `user`, `target_host`, `timestamp`, `kind`, `decision`, `risk`, `command` (redacted), `exit_status`, `evidence` (references such as the request digest and approval ids), `prev_hash`, `hash`, `signature`.

- `hash = SHA-256(canonical JSON of the event without hash and signature)`.
- `signature = Ed25519("termquorum-audit/1\n" + hash in lowercase hex)` with the installation's audit key. The context prefix keeps audit signatures from being valid in any other protocol.
- `prev_hash` of event n equals `hash` of event n minus 1; the first event uses 64 zeros.

Canonical JSON sorts object keys, has no insignificant whitespace, and is produced by TermQuorum's own serializer so it does not depend on `serde_json` feature flags.

Storage is an append-only JSON Lines file with an fsync after each append. `termquorum audit export` writes a bundle (events, public key, head hash). `termquorum audit verify <bundle>` recomputes every hash, checks every link and signature, and with `--public-key` pins the expected key. Without a pinned key a bundle only proves internal consistency.

This is **tamper-evident, not tamper-proof**. A user or process with write access to the log and the signing key can produce a new, valid history. Exporting bundles to a separate system, or anchoring the head hash externally, limits that window. External anchoring is planned.

## 10. Credentials

Secrets (SSH passwords, key passphrases) go to the OS store through the `keyring` crate: Windows Credential Manager, macOS Keychain, or the Secret Service on Linux. The audit signing key is a file; on Windows it is encrypted with DPAPI (`CryptProtectData`, current user scope); on Unix it is written with mode `0600`. Secrets are wrapped in `zeroize` types in memory where the library allows.

## 11. Privacy

Before an agent command or argument list lands in the audit log, a job listing or a session recording, it passes through `termquorum-privacy`, which detects common secret formats (private key blocks, cloud access keys, tokens, bearer headers, password assignments, connection strings) and sensitive environment variable names. Detection is pattern based and will miss secrets that match no pattern. The original, unredacted job specification is kept in daemon memory only while the job waits for approval, so the approved command runs exactly as requested.

The same crate has prompt-injection heuristics (`scan_for_injection`) with adversarial tests. In 0.1.0 they are not yet applied to agent input, because TermQuorum does not pass text to AI providers; they are the groundwork for the planned copilot and MCP gateway. 0.1.0 makes no AI provider calls.

## 12. Architecture decision records

- **ADR-001: Daemon owns sessions.** A separate `termquorumd` process owns PTYs so the UI can close without killing shells. Consequence: an extra process and an IPC surface that must be secured.
- **ADR-002: Local IPC only in 0.1.0.** No TCP listener. Multi-device access is deferred until an authenticated, encrypted transport is designed and reviewed.
- **ADR-003: Structured execution first.** Agents get `{executable, args}` execution, not a shell. Shell strings are accepted only for analysis from hooks and fail closed when ambiguous in strict environments.
- **ADR-004: In-house deterministic policy rules.** Cedar was evaluated and deferred; OPA was rejected for 0.1.0 because it adds a Go runtime. See `docs/RESEARCH.md` section 10.
- **ADR-005: Reviewer keys.** Approvals are signatures, so quorum counts keys, not claimed names.
- **ADR-006: No AEGIS code integration.** The repository's domain and AGPL license do not fit. See `docs/RESEARCH.md` section 11.
- **ADR-007: portable-pty for ConPTY.** Avoids hand-written ConPTY FFI in 0.1.0; isolated behind `terminal-core`.

## 13. Notes on the 0.1.0 implementation

- **Hook approvals.** When a hook command needs approval, the daemon creates an approval bound to the exact command string, directory, agent and policy version. After approval, the next hook check of that same command in that same directory is allowed once and the approval is consumed. The hook never starts the daemon and fails closed when it cannot reach it.
- **Desktop bridge.** The web view reaches the daemon only through Rust commands with an allowlist. It cannot send `Hello`, `AgentRun`, `HookCheck`, `SubmitVote` or `Shutdown`. To vote, the bridge fetches the approval again, checks that its request digest matches the one the reviewer saw, and signs in Rust with the reviewer key; the key never reaches JavaScript.
- **Workflows.** The workflow runner (a dependency graph of agent jobs) runs in the CLI process and submits each step as an ordinary agent job. If the CLI exits, steps already submitted finish, but no new steps start. Moving the runner into the daemon is planned.
- **SSH scope.** Interactive shell channels with strict known-hosts checking and agent, key file or password authentication. SFTP, jump hosts and port forwarding are planned.
- **Detach.** Closing the desktop app detaches every pane (`DetachAll`); sessions keep running in the daemon.
- **Same-user limit.** All of TermQuorum runs as the signed-in user. The IPC token and pipe ACL keep other local users out; they do not separate processes of the same user from each other.
- **Time.** Timestamps are UTC, RFC 3339 with milliseconds, produced with the `jiff` crate.
- **Tests.** Adversarial tests (injection strings, evasion forms, replayed or altered approvals, tampered audit bundles) live inside each crate's `tests/` directory rather than in a shared top-level folder.
