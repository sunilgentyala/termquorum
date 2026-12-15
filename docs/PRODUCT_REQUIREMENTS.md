# TermQuorum Product Requirements

Product: TermQuorum. Tagline: One Terminal. Many Agents. Trusted Execution.
Author: Sunil Gentyala. License: Apache License 2.0.

Priority key: **P0** is required for 0.1.0 (from the specification's acceptance criteria), **P1** is targeted for 0.2, **P2** is later. Status is not tracked here; see `DEVELOPMENT_STATUS.md`.

## 1. Users

- **Infrastructure engineer** on Windows who works across PowerShell, WSL and SSH hosts and wants sessions that survive closing the window.
- **Security-conscious team lead** who lets AI coding agents run commands and needs a deterministic gate, approvals and evidence.
- **Auditor** who receives an audit bundle and needs to verify it offline.

## 2. Functional requirements

### 2.1 Terminal (P0 unless marked)

| ID | Requirement |
| --- | --- |
| TERM-1 | Real PTY-backed processes: ConPTY on Windows, Unix PTY on Linux and macOS. No simulated output. |
| TERM-2 | Windows profiles: PowerShell 7, Windows PowerShell, Command Prompt, WSL distributions, Git Bash, custom executables. Profiles appear only when the executable is found. |
| TERM-3 | Multiple tabs, horizontal and vertical splits, resizable panes. |
| TERM-4 | Session naming, searchable scrollback, keyboard shortcuts, command palette. |
| TERM-5 | Unicode, true color, custom font family and size, light and dark themes. |
| TERM-6 | Copy and paste, export of pane output to a text file. |
| TERM-7 (P1) | Tab groups and saved workspaces, session bookmarks. |
| TERM-8 (P1) | Desktop notifications for approvals and session exit. |
| TERM-9 (P1) | Accessibility: screen reader mode in xterm.js, focus order, contrast checks. |

### 2.2 Sessions (P0)

| ID | Requirement |
| --- | --- |
| SESS-1 | Sessions owned by a per-user daemon; closing the UI detaches without ending processes. |
| SESS-2 | Reattach from the UI or `termquorum session attach <id>` with scrollback replay. |
| SESS-3 | Create, list, rename, stop sessions from UI and CLI. |
| SESS-4 | States: Running, Idle, WaitingForInput, WaitingForApproval, Completed, Failed, Disconnected, Terminated. |
| SESS-5 | Limits: maximum sessions, scrollback size, frame size. |
| SESS-6 | Documentation separates reconnecting, history restore, restart and application checkpointing. |

### 2.3 Remote connections

| ID | Requirement | Priority |
| --- | --- | --- |
| CONN-1 | SSH with key, agent and password authentication; strict known-host verification with no bypass | P0 |
| CONN-2 | Connection profiles with groups, tags, favorites, environment class, search; import and export as TOML | P0 |
| CONN-3 | Credentials in the OS credential store | P0 |
| CONN-4 | PowerShell Remoting and WinRM profiles launched through local PowerShell | P1 |
| CONN-5 | WSL profiles | P0 on Windows |
| CONN-6 | Jump hosts, port forwarding, SFTP | P1 |
| CONN-7 | RDP and Kubernetes exec | P2 |

### 2.4 Agents (P0 unless marked)

| ID | Requirement |
| --- | --- |
| AGT-1 | Agent registry: id, kind, allowed environments, allowed and denied executables, max runtime, approval requirement, workspace, declared token and cost limits. |
| AGT-2 | Agent authentication by per-agent token. |
| AGT-3 | Structured execution API (`termquorum agent run`) gated by QuorumGuard, with job status and cancellation. |
| AGT-4 | Hook adapters for Claude Code, Codex and Gemini CLI that route each shell command through QuorumGuard. |
| AGT-5 (P1) | Provider abstraction for OpenAI, Anthropic, Gemini, Ollama and OpenAI-compatible local endpoints, used by the copilot. |
| AGT-6 (P2) | DAG workflow engine with dependencies, parallelism, timeouts, cancellation and human steps. |
| AGT-7 | TermQuorum runs with no AI provider configured. |

### 2.5 QuorumGuard (P0)

| ID | Requirement |
| --- | --- |
| QG-1 | Twelve-step pipeline as defined in `docs/ARCHITECTURE.md` section 7. |
| QG-2 | Risk levels LOW, MEDIUM, HIGH, CRITICAL from deterministic rules. |
| QG-3 | Decisions ALLOW, DENY, REQUIRE_APPROVAL, REQUIRE_INDEPENDENT_REVIEW, REQUIRE_SANDBOX_EXECUTION. |
| QG-4 | Ambiguous or unknown operations fail closed in restricted modes. |
| QG-5 | Approvals bound to request digest, policy version and expiry; single use. |
| QG-6 | Approval strategies: single, two independent, majority, role-based, all time-limited. Human approval authoritative; AI agreement never counts as proof. |
| QG-7 | `termquorum policy check` evaluates a request without executing it. |

### 2.6 Audit (P0)

| ID | Requirement |
| --- | --- |
| AUD-1 | Event fields as listed in the specification section 11. |
| AUD-2 | Append-only storage, SHA-256 chain, Ed25519 signatures. |
| AUD-3 | `termquorum audit export` and `termquorum audit verify <bundle>` with clear failure reporting. |
| AUD-4 | Tamper tests for edit, delete, reorder, insert and signature swap. |
| AUD-5 (P2) | Optional external anchoring of the chain head. |

### 2.7 Privacy (P0 basic, P1 full)

| ID | Requirement |
| --- | --- |
| PRIV-1 | Redaction of common secret formats in audit records and AI-bound text. |
| PRIV-2 | Configurable extra patterns. |
| PRIV-3 (P1) | Provider-specific consent, retention periods, encrypted recordings. |

### 2.8 Later modules

MCP gateway (P1), AI copilot (P1), terminal time machine replay (P1, recording format in P0 if feasible), enterprise connector SDK (P2), command center view (P0 basic), MSIX packaging (P2), Windows Event Log (P1), background Windows service (P2).

## 3. Non-functional requirements

| ID | Requirement |
| --- | --- |
| NFR-1 | No administrator rights for routine use; elevation only by the user, explicitly, through the OS. |
| NFR-2 | No network listener by default. |
| NFR-3 | Every UI control works or is absent. |
| NFR-4 | Reproducible builds from lockfiles; pinned CI actions. |
| NFR-5 | Honest documentation: no planned feature described as complete. |
| NFR-6 | Windows support claims backed by Windows CI or a real Windows run. |

## 4. 0.1.0 acceptance criteria (from the specification)

1. Working Windows desktop application.
2. Actual PowerShell terminal execution.
3. Command Prompt support.
4. Multiple terminal tabs.
5. Working split panes.
6. Session creation and termination.
7. Session reattachment after client disconnection.
8. Basic SSH connectivity.
9. Secure local credential handling.
10. Agent execution interface.
11. Basic deterministic QuorumGuard policy enforcement.
12. Human approval for restricted operations.
13. Verifiable execution audit records.
14. Automated Windows build.
15. Reproducible tests.
16. Installation documentation.
17. Honest feature and limitation matrix.
