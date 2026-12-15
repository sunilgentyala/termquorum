# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] (not yet released)

First version. Testing so far ran on Linux only; see [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md).

### Added

- `termquorumd`, a per-user daemon that owns terminal sessions so they keep running when the window closes, with authenticated local IPC (named pipe on Windows, Unix socket elsewhere).
- Real PTY sessions through ConPTY or Unix PTYs, shell profile discovery (PowerShell 7, Windows PowerShell, Command Prompt, WSL, Git Bash, login shell, bash, zsh, fish), scrollback, reattach, session states, redacted asciicast recordings and replay.
- Desktop app (Tauri 2, React, xterm.js) with tabs, nested split panes, command palette, find, dark and light themes, host management, an approvals inspector and an audit viewer.
- SSH sessions with strict known-hosts verification, agent, key and password authentication, and secrets in the OS credential store.
- Agent registry with hashed per-agent tokens, executable allowlists and workspace confinement; structured agent jobs; DAG workflows; pre-execution hooks for Claude Code, Codex and Gemini CLI.
- QuorumGuard: deterministic normalization, shell analysis, risk levels, five decisions, TOML policy with environment classes.
- Signed quorum approvals with Ed25519 reviewer keys, single use, expiry and request binding.
- Signed, SHA-256 hash-chained audit log with export and offline verification.
- `termquorum` CLI covering sessions, hosts, agents, workflows, policy, approvals, reviewers, audit, hooks and replay, with JSON output and exit codes.
- CI for Windows, macOS and Linux; dependency, license, secret and CodeQL scanning; SBOM; unsigned installer packaging workflow.
- Documentation: research, architecture, threat model, requirements, roadmap, CLI reference.
