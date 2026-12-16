# Control plane and governance architecture

TermQuorum separates two things that most terminals treat as one:

- **The control plane** decides who can start, see, drive and resume terminal sessions. It is the daemon, its local IPC endpoint, the CLI, the desktop app and the scripting commands.
- **The governance plane** decides whether an AI agent may run a given command, who must approve it, and how that decision is proven later. It is QuorumGuard, the layered policies, signed quorum approvals and the signed audit chain.

The two planes meet in one daemon, but they answer different questions and have different trust rules. Being able to drive a session does not give anyone the right to run agent commands without review, and an agent token gives no access to sessions at all.

This document describes both planes as built in 0.1.0 and compares them with Superlogical Rex, the terminal with the closest control plane design. Everything said here about TermQuorum is implemented unless marked **Planned**. Everything said about Rex comes from Rex's public documentation, read on 2026-12-15 and 2026-12-16; sources are listed at the end. Absence from Rex's documentation is not proof that Rex lacks a feature.

## 1. The two planes

```mermaid
flowchart TB
  subgraph CP["Control plane (who can drive sessions)"]
    direction LR
    UI["Desktop app"]
    CLI["CLI and scripts<br/>send, capture, wait, events"]
    IPC["Local IPC<br/>named pipe or Unix socket<br/>owner-only + token"]
    SM["Session manager<br/>PTYs, scrollback,<br/>restore"]
    UI --> IPC
    CLI --> IPC
    IPC --> SM
  end
  subgraph GP["Governance plane (whether an agent may act)"]
    direction LR
    AG["Agent<br/>(own token)"]
    MP["Managed policy<br/>(administrator)"]
    UP["User policy"]
    QG["QuorumGuard<br/>strictest decision wins"]
    AP["Signed quorum<br/>approvals"]
    EX["Structured executor"]
    AU["Signed, hash-chained<br/>audit log"]
    AG --> QG
    MP --> QG
    UP --> QG
    QG --> AP
    AP --> EX
    QG --> AU
    EX --> AU
  end
  IPC -. "agent requests are handed to" .-> QG
  SM -. "session events recorded in" .-> AU
```

### Control plane

| Element | What it does | Trust rule |
| --- | --- | --- |
| `termquorumd` | Per-user daemon that owns every PTY and SSH channel, the scrollback, recordings and the saved restore list | Runs as the user; never as a shared or elevated account |
| Local IPC | Named pipe (Windows) or Unix socket (macOS, Linux) | The pipe's security descriptor admits only the user and SYSTEM and rejects remote clients; the socket's folder is mode `0700`. Every connection must also present the per-user token in `ipc.token`. There is no network listener. |
| CLI and desktop app | Create, attach, detach, rename, stop, remove sessions; hosts; approvals; audit | Same user, same token |
| Scripting commands | `session send`, `session send-key`, `session capture`, `session wait`, `events` | Same user, same token. They give scripts the same reach as `session attach`, no more. |
| Session restore | `--restorable` sessions are saved with how they were started; `session restore` or `daemon start --restore` starts them again | A restore always starts a **new process**. A session the user stops on purpose is not brought back. |

### Governance plane

| Element | What it does |
| --- | --- |
| Agent identity | Each agent has its own token, stored only as a SHA-256 hash. A token can submit requests and nothing else: it cannot attach to sessions, approve, or read the audit key. |
| Managed policy | A machine-wide file owned by an administrator. It can turn agents or SSH off, block programs, force session recording and set a minimum decision for each environment class. |
| User policy | The user's `policy.toml`: risk lists, path rules, deny and sandbox rules, decisions per environment class. |
| QuorumGuard | Deterministic evaluation. For each request it takes the **strictest** of the agent's own limits, the user policy and the managed policy. No AI model takes part. |
| Quorum approvals | Ed25519 signatures from registered reviewer keys, bound to the exact request digest and effective policy version, single use, with expiry. Agent reviewers can sign, but only human keys count toward a quorum. |
| Audit chain | Every decision, approval, execution, session start and restore is appended to a SHA-256 hash chain signed with Ed25519, exportable and verifiable offline. |

## 2. Policy layers

```text
  managed-policy.toml   set by an administrator, machine-wide      can only tighten
          |
  policy.toml           set by the user                            decides within the managed floor
          |
  agents.toml           per agent: environments, allowed and       can only tighten
                        denied programs, workspace, require approval
          |
  request               executable, arguments, working folder,
                        environment class
```

Rules for combining them:

1. Each layer produces a decision: `ALLOW`, `REQUIRE_APPROVAL`, `REQUIRE_INDEPENDENT_REVIEW`, `REQUIRE_SANDBOX_EXECUTION` or `DENY`.
2. The final decision is the strictest of them. No layer can loosen another.
3. The effective policy version is the user policy's version plus the managed policy's fingerprint (`default-2026.12.1+e78ea68ce71e~managed.3f9a0c21d4b7`). Approvals sign this version, so changing either policy voids approvals made under the old one.

### Managed policy

Where it lives (fixed; no flag, environment variable or setting can point elsewhere or turn it off):

| Platform | Path | Required owner |
| --- | --- | --- |
| Linux and other Unix | `/etc/termquorum/managed-policy.toml` | root, file and folder not writable by group or others, not a symbolic link |
| macOS | `/Library/Application Support/TermQuorum/managed-policy.toml` | root, same rules |
| Windows | `%ProgramData%\TermQuorum\managed-policy.toml` | Administrators, SYSTEM or TrustedInstaller, for the file and its folder |

What it can set (see [policies/managed-policy.example.toml](../policies/managed-policy.example.toml)):

| Key | Effect |
| --- | --- |
| `managed_by` | Name shown to users in every refusal, such as "Example University IT" |
| `allow_agents = false` | Every agent request and hook check is denied |
| `allow_ssh = false` | SSH connections are refused |
| `record_sessions = true` | Every session is recorded (redacted) for replay and review |
| `deny_executables` | Programs no agent may run on this machine, anywhere in a pipeline |
| `[minimum_decision]` | A floor per environment class, such as `production = "require_independent_review"` |

**Fail closed.** If the file exists but its owner or permissions are wrong, or it does not parse, TermQuorum enters lockdown: agent requests are denied, SSH is refused and sessions are recorded, and every refusal names the file and the problem. `termquorum policy managed` shows the state without needing the daemon and exits 1 in lockdown. The daemon writes the managed policy's state into its `daemon.started` audit record.

How organizations deploy it: any tool that can place a root- or Administrator-owned file works, such as Group Policy file preferences, Intune, Jamf, Ansible or a configuration management agent. TermQuorum does not read macOS configuration profiles or the Windows registry for this. **Planned**: reading the same settings from a macOS configuration profile and from Windows Group Policy registry keys.

## 3. Governance flow for one agent command

```mermaid
sequenceDiagram
  participant A as Agent (own token)
  participant D as termquorumd
  participant Q as QuorumGuard
  participant R as Reviewers (Ed25519 keys)
  participant X as Executor
  participant L as Audit chain
  A->>D: run git push (environment: production)
  D->>Q: authenticate agent, normalize request
  Q->>Q: agent limits, user policy, managed policy: strictest wins
  Q->>L: decision record (signed, chained)
  Q-->>R: REQUIRE_INDEPENDENT_REVIEW, digest bound to policy version
  R->>D: two signatures from two distinct human keys
  D->>X: run exactly the approved request, no shell, scrubbed environment
  X->>L: result record (signed, chained)
```

## 4. Compared with Rex

Rex and TermQuorum share one design decision: a long-lived per-user process owns the terminals so sessions keep running when a window closes. Beyond that they aim at different problems. Rex's documentation puts its weight on fast native clients on many devices, remote access, and an automation API that agents can use. TermQuorum puts its weight on governing what AI agents run, and on evidence that holds up in a review.

### Control plane

| Question | Rex (from its documentation) | TermQuorum 0.1.0 |
| --- | --- | --- |
| What owns the sessions | A Rex Server, local or remote | `termquorumd`, local, one per user |
| How a client is trusted | "Trusts a caller based only on how they connect", such as an SSH login or Tailscale identity. A full authentication and authorization system is listed as planned. | Owner-only named pipe or socket, plus a per-user token checked in constant time on every connection |
| Remote access | Built-in Tailscale, plain TCP listeners, pairing; SSH | None. The daemon has no network listener. Remote hosts are reached through SSH sessions with strict host key checks. |
| Several people on one machine | Shared server (everyone in the `rex` group can "see and type into every session") or login server (each person's sessions under their own account) | Per-user daemons only. Users cannot see each other's sessions. |
| Scripting | `rex` CLI (`run`, `split`, `send`, `send-key`, `capture`, `wait`, `events`, `do`) and Lua scripts with full client reach. "Security and program access is up to you." | `session send`, `send-key`, `capture`, `wait`, `events` with the same reach as `attach`. No embedded scripting language. |
| Agent control of terminals | "Agents can start other agents, watch them and send them messages, on any host" | Agents do not get session access. They submit structured requests through QuorumGuard. |
| Program status | Programs report working, waiting or done through a status protocol | Running, idle, waiting for approval and exit states are tracked; waiting for input is not detected |
| Recovery | Programs tell Rex the command that restarts them; after a server update, crash or reboot they "pick up where they left off" | `--restorable` sessions are started again by `session restore` or `daemon start --restore` as new processes. Programs cannot yet report their own restart command. |
| Native clients | Mac, iPhone and iPad, Windows; Linux and Android "on the way"; server on Linux, FreeBSD, Windows | Desktop app on Windows, macOS and Linux; CLI everywhere |

### Governance plane

| Question | Rex (from its documentation) | TermQuorum 0.1.0 |
| --- | --- | --- |
| Administrator policy | Device policy file, macOS configuration profile or Windows registry. Turns off remote access, Tailscale, anonymous listeners and pairing; sets allowed WebSocket origins and a minimum version. Strictest value wins; an untrusted file turns every remote feature off. | Managed policy file. Turns off agents or SSH, blocks programs, forces recording, sets a minimum decision per environment. Strictest wins; an untrusted file puts TermQuorum in lockdown. |
| Per-command policy for agents | Not described | QuorumGuard: deterministic risk levels and five decisions per command, per environment class |
| Human approval | Not described | Signed quorum approvals (single, two independent, majority, role), bound to the exact request and policy version, single use, with expiry |
| Audit trail | Not described on the pages read; the work-adoption page lists SOC 2 as in progress | Signed, SHA-256 hash-chained log of decisions, approvals, executions and session lifecycle, with offline verification |
| Secrets in records | Not described | Pattern-based redaction before anything reaches the audit log, job listings or recordings |
| Vendor posture | Says Rex "is a highly privileged application" and that the vendor is "still early in developing the configurations and controls to manage risk" | Open source under Apache 2.0, threat model published, no telemetry, no network listener |

### Where Rex leads, and what TermQuorum did about it

| Rex strength | TermQuorum response in 0.1.0 | Still behind |
| --- | --- | --- |
| Scriptable panes (`send`, `capture`, `wait`, `events`) | Added the same four operations to the CLI, with plain-text capture, wait-for-text and JSON events | No Lua or other embedded language; no `split` or window layout from the CLI |
| Device policy that administrators own | Added the managed policy, with the same "only an administrator can write it, strictest wins, untrusted means off" rules, extended to agent governance | Not yet readable from macOS profiles or the Windows registry |
| Programs restart after a crash or reboot | Added restorable sessions and `daemon start --restore` | Programs cannot report their own restart command; nothing restarts the daemon at boot unless the user sets that up |
| Remote access and mobile clients | None, by design for 0.1.0: no network listener keeps the attack surface small | No remote client, no mobile app |
| Program status protocol | None | Waiting for input is not detected |
| Shared clipboard, file upload, port forwarding | None | All three missing |

## 5. Why the split matters to organizations

- **Security teams** can set a machine-wide floor (managed policy) that users and agents cannot lower, and get refusals that name who set the rule.
- **Engineering leads** can let agents work freely in development while production commands need two independent human signatures.
- **Auditors and research ethics boards** can verify, offline, a signed chain of what each agent asked for, what was decided, who approved and what ran, without trusting the machine it came from (pin the public key).
- **Universities** can run the same tool on lab machines with agents turned off or limited, and on research workstations with recording turned on.

## 6. Sources (Rex)

- Rex overview: https://www.superlogical.com/rex
- Rex CLI (shell scripting): https://www.superlogical.com/rex/docs/automate/shell-scripting
- Rex Lua scripting: https://www.superlogical.com/rex/docs/automate/lua-scripts
- Device policy: https://www.superlogical.com/rex/docs/server/device-policy
- Server modes: https://www.superlogical.com/rex/docs/linux/server-modes
- Shared server: https://www.superlogical.com/rex/docs/linux/shared-server
- Server API: https://www.superlogical.com/rex/docs/reference/api
- Adopting Rex at work: https://www.superlogical.com/rex/docs/security/adopt-rex-at-work
