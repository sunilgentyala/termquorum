# TermQuorum Threat Model

Version: 0.1.0. Method: STRIDE per trust boundary, plus abuse cases specific to AI agents. Review this file whenever a trust boundary changes.

## 1. Assets

| Asset | Why it matters |
| --- | --- |
| Shell sessions and the systems they reach | Commands run with the user's privileges, locally and on remote hosts |
| Credentials: SSH keys, passwords, API keys, tokens | Theft enables access outside TermQuorum |
| IPC token and agent tokens | Grant access to the daemon |
| Reviewer private keys | Grant approval authority |
| Audit signing key | Lets its holder write valid audit history |
| Policy files | Define what agents may do |
| Audit log and bundles | Evidence of what happened |
| Terminal output and recordings | May contain secrets and personal data |

## 2. Actors

- **Local user**: trusted owner of the account. Can do anything the OS allows.
- **AI agent**: semi-trusted. Runs as the same OS user, but its intent can be redirected by prompt injection. Treated as potentially hostile for policy purposes.
- **Content authors**: anyone who can put text in front of an agent: repository contents, remote logs, web pages, MCP server responses, terminal output. Untrusted.
- **Remote host**: can send arbitrary bytes, including escape sequences, back to the terminal. Untrusted.
- **Other local users**: untrusted; must not reach the daemon.
- **Malware running as the same user**: out of scope for prevention (see section 6), in scope for detection where possible.

## 3. Trust boundaries

1. Client to daemon IPC.
2. Agent to QuorumGuard.
3. Daemon to remote hosts over SSH.
4. Data from terminals, files and tools into an agent's context.
5. Audit log at rest and audit bundles in transit.
6. Desktop webview to the Tauri Rust side.
7. Build and release pipeline (supply chain).

## 4. Threats and mitigations

| ID | Threat | STRIDE | Mitigation in 0.1.0 | Residual risk |
| --- | --- | --- | --- | --- |
| T1 | Another local user connects to the daemon | S, E | Windows pipe security descriptor limited to the current user and SYSTEM, remote pipe clients rejected; Unix socket in a `0700` directory; token handshake on every connection | An administrator or SYSTEM can still connect; that is inherent to the OS |
| T2 | Malicious AI-generated command | T, E | Structured execution, deterministic risk rules, per-environment policy, deny by default in `restricted`, human approval for HIGH, refusal for CRITICAL | Rules can miss a dangerous command that looks benign; policies need review |
| T3 | Indirect prompt injection steers an agent | T, E | Untrusted data never changes policy or approvals; policy is read only from user-controlled files; adversarial tests in `crates/quorumguard/tests` and `crates/privacy` | An injected agent can still request any allowed operation; policy is the limit |
| T4 | Shell string evasion (substitution, pipes, aliases, `eval`, encoded PowerShell, nested shells) | T, E | Shell analysis marks these as ambiguous; ambiguous requests fail closed in `production` and `restricted` and need approval elsewhere | Hooks give TermQuorum one string; aliases and functions defined in the agent's shell are invisible |
| T5 | Approval replay or command substitution after approval | T, R | Approval signs the request digest, approval id, policy version and expiry; executions consume approvals; digest recomputed at execution | None known for structured requests |
| T6 | Agent approves its own request | S, E | Agent tokens cannot approve; approvals need registered reviewer keys; agent-kind reviewers never count toward quorum | A user who registers the agent's key as human defeats this |
| T7 | Agents collude or borrow privileges | E | Each agent has its own token and allowed environments; no shared credentials; requests carry the authenticated agent id | Agents running as the same OS user can read each other's files |
| T8 | Compromised or malicious MCP server | T, I | MCP gateway not shipped in 0.1.0; design treats tool descriptions and results as untrusted data | Agents' own MCP connections are not mediated |
| T9 | Malicious remote output (escape sequences) | T, I | xterm.js renders in a sandboxed webview; no OSC 52 clipboard write handler is loaded; links in output are never opened, only copied to the clipboard on Ctrl+click | Rendering bugs in xterm.js or the webview |
| T10 | SSH man-in-the-middle | S, I | Strict known-host verification, no bypass option; unknown keys require an explicit, fingerprint-confirmed trust step | User accepts a wrong fingerprint |
| T11 | Credential exposure in logs, prompts or recordings | I | Redaction before audit records, job listings and recordings; no AI provider calls in 0.1.0; recordings off by default; secrets kept in the OS store | Pattern matching misses some secrets |
| T12 | Session hijacking through IPC | S, T | Token handshake; per-connection attach state; no network listener | Same-user malware can read the token |
| T13 | Audit log tampering | T, R | SHA-256 chain and Ed25519 signatures; `audit verify` detects edits, deletions, reordering and insertions | Holder of the signing key can rewrite history (tamper-evident, not tamper-proof) |
| T14 | Compromised signing key | S, R | Key stored with DPAPI on Windows or `0600` on Unix; public key exported with bundles; verify supports pinning | A key copied from a compromised host stays valid until rotated; rotation is planned |
| T15 | Compromised host | All | Out of scope for prevention | Everything on that host, including logs written after compromise, is untrustworthy |
| T16 | Privilege escalation through TermQuorum | E | No administrator rights required; no service installed by default; executor never adds privileges; UAC untouched | An elevated user session stays elevated in its terminals |
| T17 | Resource exhaustion | D | Session count limit, scrollback cap, executor timeout and output cap, frame size limit, Job Object on Windows | A single session can still use a lot of CPU |
| T18 | Supply-chain attack | T | Locked dependencies, `cargo deny` advisories and licenses, `npm audit`, pinned Actions, SBOM in the security workflow, build provenance attestation in the package workflow for public repositories | A compromised upstream release before it is reported |
| T19 | Webview calls a privileged command | E | Tauri capabilities restrict the webview to the app's own commands; no shell plugin; no remote URLs loaded | A bug in the app's own command handlers |
| T20 | Hook adapter bypass | E | Fail closed when the daemon is unreachable | An agent with the hook removed is not mediated at all |
| T21 | A user or agent loosens or replaces the administrator's managed policy | T, E | Fixed machine-wide path with no override; file and folder must be owned by root or Administrators (and on Unix not group or world writable, not a symbolic link); a failed check or a parse error means lockdown, not "no policy"; the managed fingerprint is part of the effective policy version that approvals sign | An administrator can change it; a user with administrator rights is an administrator. Files under `C:\ProgramData` are checked by owner, not by every entry in their access list. A standard user who creates the file where none exists causes lockdown, never a looser policy. |
| T22 | Secrets saved in the restorable session list | I | The list is written as a private file in the user's data directory; it holds command lines, not output or environment values; documentation says not to make commands with secrets in their arguments restorable | A command line with a token in it is stored as typed |
| T23 | Scripting commands used to drive a session around QuorumGuard | E | `session send`, `send-key`, `capture` and `wait` need the user's IPC token, the same as `attach`; agent tokens cannot use them | An agent that can read the user's IPC token can drive sessions directly; same-user isolation is an OS limit (see T12) |

## 5. Abuse cases tested

The test suite includes these concrete cases:

- Commands hidden behind `$(...)`, backticks, `;`, `&&`, `|`, redirection, `%VAR%`, and `bash -c`, `python3 -c` or PowerShell pipeline wrappers (`crates/quorumguard/tests/engine.rs`, `crates/quorumguard/src/shell.rs`).
- A dangerous second command after a harmless first one, such as `git status; rm -rf /`.
- Executables disguised by full paths, upper case, `.exe` suffixes, `env`, `nice` and `sudo` wrappers.
- Download-and-execute (`curl ... | sh`, `iwr ... | iex`) and `powershell -enc`.
- Reading credential files such as `~/.ssh/id_ed25519` or `.aws/credentials`, reading TermQuorum's own reviewer key, disabling Defender, or turning off UAC through the registry.
- Prompt-injection phrasing (override instructions, role impersonation, exfiltration lures, hidden characters) in `crates/privacy/src/injection.rs`, plus property tests that the scanner never panics on arbitrary input.
- Managed policy: untrusted owners and permissions, symbolic links, unknown keys and parse errors all lead to lockdown; a managed policy only tightens decisions and changes the policy version (`crates/quorumguard/src/managed.rs`, `crates/quorumguard/tests/engine.rs`).
- Approvals: single use, two distinct humans for independent review, forged and misdirected votes, votes after expiry, a rejection acting as a veto, agent-kind reviewers not counted, and approvals that do not transfer between requests (`crates/quorumguard/tests/approvals.rs`).
- Audit: edited fields, edits with recomputed hashes, deleted, reordered and truncated records, re-signed bundles against a pinned key, and torn final records (`crates/audit-integrity/tests/tamper.rs`).

## 6. Explicit limits

- QuorumGuard does not control unrestricted human terminals.
- QuorumGuard cannot see commands an agent runs through channels that are not routed to it.
- Same-user malware can read the IPC token, agent tokens and, on Unix, the audit signing key.
- Detection of secrets and prompt injection is incomplete by nature. TermQuorum does not claim complete prevention.
- Replay of a recorded session shows history; it does not undo filesystem, database or infrastructure changes.
