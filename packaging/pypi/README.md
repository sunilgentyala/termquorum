# TermQuorum command line tools

**One Terminal. Many Agents. Trusted Execution.**

This package installs the TermQuorum command line tools:

- `termquorum`, the CLI for sessions, SSH hosts, agents, policy checks, approvals and the audit log
- `termquorumd`, the per-user daemon that owns terminal sessions so they keep running when a window closes

AI agents run commands only through QuorumGuard, a deterministic policy engine. Risky commands wait for a signed human approval, and every decision lands in a signed, hash-chained audit log that can be verified offline.

```sh
pip install termquorum
termquorum doctor
termquorum policy check --env production -- git push --force
termquorum audit verify
```

The desktop app is distributed separately as installers on the project's releases page. This package has no Python API, collects no telemetry and makes no network connections of its own.

TermQuorum 0.1.0 is pre-release software and has had no external security audit. Read the [documentation](https://github.com/sunilgentyala/termquorum#readme), the [limitations](https://github.com/sunilgentyala/termquorum#limitations) and the [security policy](https://github.com/sunilgentyala/termquorum/blob/main/SECURITY.md) before relying on it.

Licensed under the Apache License 2.0. Copyright 2026 Sunil Gentyala.
