# Implementation Roadmap

Each phase must build and pass its tests on its own before the next starts. Current progress is in `DEVELOPMENT_STATUS.md`; this file is the plan.

## Phase 1: Foundation

- Research, architecture, threat model and requirements documents.
- Cargo workspace with pinned toolchain and lockfile.
- `terminal-core`: PTY spawn through ConPTY or Unix PTY, shell profile discovery, Windows Job Objects, scrollback buffer.
- Tauri 2 desktop shell with React, TypeScript, Vite, Tailwind and xterm.js.
- Local shell sessions and terminal tabs.
- GitHub Actions: format, lint, tests on Windows, Linux and macOS, Windows installer build.

Exit test: a real shell starts in a tab on each platform's CI runner, and its output round-trips through the PTY in an automated test.

## Phase 2: Session management

- `termquorumd` daemon with authenticated local IPC (named pipe or Unix socket plus token).
- Session create, list, attach, detach, stop, rename; reattach with scrollback.
- Split panes in the UI.
- Connection profiles (`hosts.toml`), SSH sessions with strict host verification, credentials in the OS store.

Exit test: kill the client, reconnect, and read output that was produced while detached. SSH test against a local sshd with a known host key, plus a rejection test for a changed host key.

## Phase 3: AI integration

- Agent registry with per-agent tokens.
- Structured job execution and job status tracking.
- Hook adapters for Claude Code, Codex and Gemini CLI.
- Provider abstraction (deferred to 0.2 if Phase 4 would slip).

Exit test: an agent token runs an allowed command; a wrong token is rejected; hook adapters produce each agent's documented deny format.

## Phase 4: Security core

- QuorumGuard normalization, shell analysis, risk rules, policy file, decisions.
- Approval requests, reviewer keys, strategies, replay and expiry protection.
- Structured executor with scrubbed environment, timeout and output cap.
- Audit chain, signatures, export, verify, tamper tests.
- Approval UI in the inspector.

Exit test: adversarial suite passes; a HIGH-risk request blocks until a signed human approval; replay fails; edited audit bundle fails verification.

Version 0.1.0 is cut when Phases 1 to 4 pass on Linux and macOS locally and on Windows in CI, and `DEVELOPMENT_STATUS.md` reflects the results.

## Phase 4.5 (0.2)

- Cedar evaluation for reviewer roles and agent permissions.
- PowerShell Remoting and WinRM profiles verified on Windows.
- Desktop notifications, saved workspaces, bookmarks.
- AI provider abstraction and copilot (explain command, explain error) with redaction and per-provider consent.

## Phase 5: Advanced capabilities

- MCP gateway for local stdio servers against MCP revision 2026-07-28, with tool allowlists, per-agent scopes, rate limits and audit.
- DAG workflow engine.
- Terminal time machine replay UI over recorded sessions.
- Connector SDK with a mocked Docker or Kubernetes connector first.

## Phase 6: Production hardening

- Signed MSI (requires a code signing certificate owned by the maintainer), MSIX, WinGet submission.
- ARM64 Windows build validated on ARM64 hardware.
- Windows Event Log source registered by the installer.
- Reproducible benchmarks published with hardware and methodology.
- External security review. None has been performed as of 0.1.0.
