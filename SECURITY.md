# Security policy

TermQuorum is a security tool, so reports about it are especially welcome. Thank you for taking the time to report responsibly.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x (pre-release) | Yes |

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it privately through GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Include:

- the version or commit you tested,
- your operating system and shell,
- steps to reproduce, and what you expected instead,
- the impact as you understand it.

The maintainer aims to acknowledge reports within 7 days. This is a single-maintainer project, so please allow reasonable time for a fix before public disclosure; 90 days is the default, and we can agree on something shorter or longer together. You will be credited in the release notes unless you prefer not to be.

## What counts as a vulnerability

Examples that are in scope:

- an agent command that QuorumGuard should have blocked or held for approval but allowed,
- an approval that can be replayed, reused, or applied to a different command, directory, agent, target or policy version,
- audit records that can be changed without `termquorum audit verify` reporting it, given the limits below,
- another local user reaching the daemon's pipe or socket, its token, or a user's credentials,
- the desktop web view reaching a daemon request outside the bridge allowlist,
- SSH connecting to a host whose key is unknown or has changed,
- secrets written to the audit log or recordings in plain text when they match a documented redaction pattern.

## Known limits (not vulnerabilities on their own)

These are documented design limits. Reports that show they are worse than described are still welcome.

- **Same-user attacker.** Anything running as your OS user can read your files, talk to the daemon with your token, and rewrite the audit log and its key. The audit chain is tamper-evident against later edits by someone without the key, not tamper-proof.
- **Agents that skip the hook.** Hooks and `agent run` constrain commands that go through TermQuorum. An agent running as your user can run programs some other way.
- **Shell strings.** QuorumGuard analyzes shell strings conservatively, but no string inspection can fully predict what an interactive shell will do. Structured execution is the reliable path.
- **Pattern-based privacy.** Secret redaction and prompt-injection heuristics will miss some inputs.
- **No publisher signature.** 0.1.1 installers are not signed with a publisher certificate. The macOS app carries only an ad-hoc signature and is not notarized.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the full model.

## Our own practices

- Dependencies are pinned through `Cargo.lock` and `package-lock.json`; `cargo deny` and `npm audit` run in CI, and GitHub Actions are pinned to full commit SHAs.
- CI runs secret scanning (gitleaks) and CodeQL.
- SSH host verification and TLS certificate validation are never disabled as a convenience.
- No telemetry: TermQuorum sends nothing anywhere on its own.
