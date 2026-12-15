# Contributing to TermQuorum

Thanks for your interest in TermQuorum. Bug reports, documentation fixes, tests and code are all welcome.

## Before you start

- For anything larger than a small fix, open an issue first so we can agree on the approach.
- Security problems go through [SECURITY.md](SECURITY.md), not public issues.
- Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

You need Rust (the repository pins the version in `rust-toolchain.toml`; rustup installs it for you), a C/C++ toolchain, and Node.js 22 for the desktop app. Platform details are in the README under [Install](README.md#install).

```bash
cargo build
cargo test                       # all crates except the desktop app
cd apps/desktop && npm ci && npm test
```

Use `TERMQUORUM_HOME=/tmp/tq-dev` (or any empty directory) so experiments never touch your real configuration, keys or audit log.

## Checks a pull request must pass

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo deny check

cd apps/desktop
npm run lint
npm run typecheck
npm test
```

CI runs the same checks on Windows, macOS and Linux.

## Guidelines

- **Tests with every change.** New behavior needs a test; a bug fix needs a test that fails without it. Security-relevant code (QuorumGuard, approvals, audit, IPC, the desktop bridge) needs adversarial cases too.
- **Honest documentation.** Do not describe planned work as done. If something was tested only on Linux, say so. Update [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) and [CHANGELOG.md](CHANGELOG.md) when behavior changes.
- **No secrets.** Never commit credentials, tokens, keys or local configuration files.
- **Dependencies.** Prefer the standard library and existing dependencies. A new crate or npm package needs a reason in the pull request, a compatible license (see `deny.toml`), and a pinned version.
- **Security defaults stay on.** Do not add options that skip SSH host verification, TLS validation, approvals or audit.
- **Writing style.** Plain US English. Do not use long dashes (the em dash or en dash characters); use commas, colons, semicolons or separate sentences.
- **Original work.** Do not copy code, branding or interface designs from other products.

## Commits and pull requests

- Keep commits focused, with a short imperative subject line.
- Fill in the pull request template: what a user sees before and after, how you tested it, and on which platforms.
- By contributing, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE).
