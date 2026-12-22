# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] 2026-12-22

### Fixed

- Desktop app: `Ctrl+V` pastes and `Ctrl+C` copies selected text on Windows and Linux. With nothing selected, `Ctrl+C` still interrupts. Before, only the right-click menu and `Ctrl+Shift+C` / `Ctrl+Shift+V` were bound.

## [0.1.0] 2026-12-16

First version. CI passes on Windows, macOS and Linux; see [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) for what was tested where.

### Added

- `termquorumd`, a per-user daemon that owns terminal sessions so they keep running when the window closes, with authenticated local IPC (named pipe on Windows, Unix socket elsewhere).
- Real PTY sessions through ConPTY or Unix PTYs, shell profile discovery (PowerShell 7, Windows PowerShell, Command Prompt, WSL, Git Bash, login shell, bash, zsh, fish), scrollback, reattach, session states, redacted asciicast recordings and replay.
- Desktop app (Tauri 2, React, xterm.js) with tabs, nested split panes, command palette, find, dark and light themes, host management, an approvals inspector and an audit viewer.
- SSH sessions with strict known-hosts verification, agent, key and password authentication, and secrets in the OS credential store.
- Agent registry with hashed per-agent tokens, executable allowlists and workspace confinement; structured agent jobs; DAG workflows; pre-execution hooks for Claude Code, Codex and Gemini CLI.
- QuorumGuard: deterministic normalization, shell analysis, risk levels, five decisions, TOML policy with environment classes.
- Signed quorum approvals with Ed25519 reviewer keys, single use, expiry and request binding.
- Signed, SHA-256 hash-chained audit log with export and offline verification.
- Managed policy: an administrator-owned, machine-wide policy file that can turn agents or SSH off, block programs, force session recording and set a minimum decision per environment class. It only tightens, and a file with the wrong owner or that does not parse puts TermQuorum in lockdown. `termquorum policy managed` shows its state.
- Scripting commands: `session send`, `session send-key`, `session capture`, `session wait` and `events`.
- Restorable sessions: `--restorable` on `session create` and `host connect`; `session restore`, `session restorable`, `session forget`, `daemon start --restore` and `restore_on_start` start saved sessions again as new processes after the daemon restarts.
- `termquorum` CLI covering sessions, hosts, agents, workflows, policy, approvals, reviewers, audit, hooks and replay, with JSON output and exit codes.
- CI for Windows, macOS and Linux; dependency, license, secret and CodeQL scanning; SBOM; an installer packaging workflow (no publisher signature).
- Documentation: research, architecture, control plane and governance (with a comparison to Rex), threat model, requirements, roadmap, CLI reference.

### Fixed before release

- Windows: the first key typed in a new session was lost.
- Windows: Ctrl+C did not stop commands in sessions started by a daemon that the CLI or desktop app launched.
- Windows: Ctrl+] did not detach from `termquorum session attach` in Windows Terminal.
- Windows: `termquorum daemon start` hung when its output was piped.
- Windows: recovering a torn final audit record failed with "Access is denied".
- Windows: the default policy version depended on the checkout's line endings.
- macOS: the app bundle's signature was incomplete and failed `codesign --verify --deep --strict`; the bundle is now signed ad hoc.
