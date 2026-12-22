<div align="center">

<img src="apps/desktop/public/icon.png" alt="TermQuorum icon" width="96" height="96">

# TermQuorum

**One Terminal. Many Agents. Trusted Execution.**

A Windows-first, cross-platform terminal and persistent session manager where AI agents run commands only through a deterministic policy engine, risky commands wait for a signed human approval, and every decision lands in a signed, hash-chained audit log.

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![CI](https://github.com/sunilgentyala/termquorum/actions/workflows/ci.yml/badge.svg)](https://github.com/sunilgentyala/termquorum/actions/workflows/ci.yml)
[![Security](https://github.com/sunilgentyala/termquorum/actions/workflows/security.yml/badge.svg)](https://github.com/sunilgentyala/termquorum/actions/workflows/security.yml)
![Version](https://img.shields.io/badge/version-0.1.1-teal.svg)
![Status](https://img.shields.io/badge/status-pre--release-orange.svg)
[![GitHub downloads](https://img.shields.io/github/downloads/sunilgentyala/termquorum/total?label=GitHub%20downloads)](https://github.com/sunilgentyala/termquorum/releases)
[![PyPI downloads](https://img.shields.io/pypi/dm/termquorum?label=PyPI%20downloads)](https://pypi.org/project/termquorum/)

<a href="https://github.com/sunilgentyala/termquorum/releases/download/v0.1.1/TermQuorum_0.1.1_aarch64.dmg"><img src="docs/download/mac.svg" alt="Download for macOS (Apple silicon)" width="240" height="60"></a>
&nbsp;
<a href="https://apps.microsoft.com/detail/9n8gv64vtthw"><img src="docs/download/windows.svg" alt="Get TermQuorum from the Microsoft Store for Windows 10 and 11" width="240" height="60"></a>

<sub>Windows: Microsoft Store, or the <a href="https://github.com/sunilgentyala/termquorum/releases/download/v0.1.1/TermQuorum_0.1.1_x64-setup.exe">direct .exe</a> · 0.1.1 pre-release, direct downloads not publisher signed (<a href="#install">first launch steps</a>) · <a href="https://github.com/sunilgentyala/termquorum/releases/tag/v0.1.1">Linux, MSI, command line and checksums</a> · <a href="CODE_SIGNING_POLICY.md">Code signing policy</a></sub>

</div>

![TermQuorum desktop app with two split shells and an agent command waiting for approval](docs/screenshots/desktop-split-approval.png)

> [!IMPORTANT]
> TermQuorum 0.1.1 is pre-release software. Everything in this README describes what is implemented today; planned work is labeled as planned. CI passes on Windows, macOS and Linux, and it has been tested on a Windows 11 PC and an Apple silicon Mac; the desktop app has been used by hand only on Linux so far. See [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) for exactly what was tested where.

## Contents

- [Why TermQuorum](#why-termquorum)
- [For organizations and universities](#for-organizations-and-universities)
- [Features at a glance](#features-at-a-glance)
- [Supported platforms](#supported-platforms)
- [Architecture](#architecture)
- [Install](#install)
- [Quick start](#quick-start)
- [QuorumGuard examples](#quorumguard-examples)
- [Connecting AI coding agents](#connecting-ai-coding-agents)
- [Remote hosts over SSH](#remote-hosts-over-ssh)
- [Control plane and governance](#control-plane-and-governance)
- [Security model](#security-model)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)
- [Development](#development)
- [Roadmap](#roadmap)
- [Adopters and feedback](#adopters-and-feedback)
- [Contributing, security and license](#contributing-security-and-license)

## Why TermQuorum

AI coding agents now run shell commands on developer machines and servers. Most terminals treat an agent's command exactly like a human's. TermQuorum separates the two:

- **Your own shells stay unrestricted.** Sessions you open are ordinary terminals, owned by a background daemon so they keep running when the window closes.
- **Agent commands go through QuorumGuard.** Each command is normalized, classified by deterministic rules (never by an LLM alone), and allowed, denied, or held for approval.
- **Approvals are signatures, not clicks.** A reviewer signs the exact command, directory, agent and policy version with an Ed25519 key. Change any of them and the approval no longer applies. It can be used once.
- **Every decision is evidence.** Requests, votes and results are appended to a SHA-256 hash chain signed with Ed25519, which can be exported and verified offline.

## For organizations and universities

TermQuorum is built for places where AI agents work next to people who answer for what runs: engineering teams, security and platform groups, research labs and teaching labs.

| You need | What TermQuorum gives you |
| --- | --- |
| **Governance** | A machine-wide [managed policy](docs/CONTROL_PLANE.md#managed-policy) owned by IT that users and agents cannot loosen: turn agents or SSH off, block programs, force recording, and set a minimum decision for each environment, such as two independent human approvals for production. |
| **Audit** | Every agent request, decision, approval, execution and session start lands in a signed, hash-chained log. Export a bundle and verify it offline with a pinned public key, on a machine you trust. |
| **Separation of duties** | Each agent has its own token and limits. Agents cannot approve anything, and only human reviewer keys count toward a quorum. |
| **Deployment** | One per-user daemon and a desktop app; no server to run, no network listener, no administrator rights needed for the per-user installer. Place the managed policy file with the tools you already use, such as Group Policy, Intune, Jamf or Ansible. |
| **Security** | Strict SSH host key checks with no bypass, secrets in the OS credential store, redaction before anything is recorded, a published [threat model](docs/THREAT_MODEL.md), dependency, license and secret scanning in CI, and an SBOM. |
| **Privacy** | No telemetry, usage reporting or AI provider calls. The desktop app can only talk to the local daemon. |
| **Licensing** | Apache License 2.0, free for commercial, academic and teaching use. |

How to adopt:

1. **Pilot.** Install it on a few machines, register one agent (Claude Code, Codex or Gemini CLI) through its hook, and keep the [default policy](policies/default.toml).
2. **Set the floor.** Write a managed policy from [the example](policies/managed-policy.example.toml), check it with `termquorum policy managed`, and deploy it to the pilot machines.
3. **Register reviewers.** Give the people who approve production work their own reviewer keys (`termquorum reviewer keygen`).
4. **Collect evidence.** Export audit bundles on a schedule and keep the public key and head hash somewhere the machines cannot write.
5. **Tell us.** Add your organization to [ADOPTERS.md](ADOPTERS.md) and share what worked in [Discussions](https://github.com/sunilgentyala/termquorum/discussions).

TermQuorum 0.1.1 is pre-release software, so start with a pilot, not a fleet. It has had no external security audit; see [Limitations](#limitations).

## Features at a glance

Status key: **Implemented** works today, **Partial** works with stated gaps, **Planned** is not built yet.

| Area | Feature | Status |
| --- | --- | --- |
| Terminal | Real PTY sessions: ConPTY on Windows, Unix PTY on Linux and macOS | Implemented |
| Terminal | Tabs, split panes (right and down, nested), drag or keyboard resizing | Implemented |
| Terminal | Command palette, keyboard shortcuts, find in scrollback, clickable links (copied, not opened) | Implemented |
| Terminal | 24-bit color, Unicode, dark and light themes, font size | Implemented (rendering by xterm.js) |
| Terminal | Shell profiles: PowerShell 7, Windows PowerShell, Command Prompt, WSL distributions, Git Bash, login shell, bash, zsh, fish, sh, custom commands | Implemented (Windows discovery not yet run on Windows) |
| Terminal | Saved workspaces, bookmarks, desktop notifications, font family choice | Planned |
| Sessions | Daemon-owned sessions that survive closing the window; reattach with scrollback | Implemented |
| Sessions | Session states: Running, Idle, WaitingForApproval, Completed, Failed, Disconnected, Terminated | Implemented |
| Sessions | WaitingForInput detection | Planned (state reserved) |
| Sessions | Redacted session recording (asciicast v2) and `termquorum replay` | Implemented (CLI) |
| Sessions | Restorable sessions: saved sessions start again as new processes after the daemon restarts (`--restorable`, `session restore`, `daemon start --restore`) | Implemented |
| Sessions | Scripting: `session send`, `send-key`, `capture`, `wait` and `events`, with JSON output | Implemented |
| Sessions | Keeping a running process alive across a host reboot | Not supported: a reboot ends every process |
| Remote | SSH with strict host key verification, trust only after you confirm the fingerprint | Implemented |
| Remote | SSH agent, key file and password authentication; secrets in the OS credential store | Implemented |
| Remote | Host groups, tags, favorites, environment classes (development to restricted) | Implemented |
| Remote | SFTP, jump hosts, port forwarding, host import and export | Planned |
| Remote | PowerShell Remoting and WinRM | Partial: run as a custom command session; not verified |
| Agents | Agent registry with per-agent tokens (stored hashed), executable allowlists, workspace confinement | Implemented |
| Agents | Structured agent jobs: no shell, scrubbed environment, timeout, output cap, cancel | Implemented |
| Agents | Pre-execution hooks for Claude Code, Codex and Gemini CLI | Implemented (tested with sample hook input, not against the live agents) |
| Agents | Workflows: a dependency graph (DAG) of agent jobs | Implemented (runner in the CLI) |
| Agents | Secure MCP gateway, AI copilot, provider integrations | Planned |
| QuorumGuard | Deterministic risk levels LOW, MEDIUM, HIGH, CRITICAL and decisions ALLOW, DENY, REQUIRE_APPROVAL, REQUIRE_INDEPENDENT_REVIEW, REQUIRE_SANDBOX_EXECUTION | Implemented |
| QuorumGuard | Shell string analysis (pipelines, substitution, redirection, nested shells, encoded PowerShell); fails closed in production and restricted | Implemented |
| QuorumGuard | Quorum strategies: single, two independent, majority, role-based; time limits; AI votes recorded but never counted | Implemented |
| QuorumGuard | Managed policy: an administrator-owned machine policy that only tightens; lockdown if the file is untrusted or invalid | Implemented |
| QuorumGuard | Sandboxed execution | Planned: REQUIRE_SANDBOX_EXECUTION is enforced as a refusal |
| Audit | SHA-256 hash chain, Ed25519 signatures, bundle export, offline verify with a pinned key | Implemented |
| Audit | External anchoring of the head hash | Planned |
| Privacy | Secret redaction in audit records and recordings | Implemented (pattern based) |
| Privacy | Prompt-injection heuristics | Partial: library and tests only, not yet applied to agent input |
| Windows | Named pipe restricted to the current user, Job Objects, Credential Manager, DPAPI for the audit key | Implemented. Named pipe and Job Objects run on a Windows 11 PC and in Windows CI; Credential Manager and DPAPI not yet checked on their own |
| Windows | Event Log, optional Windows service, toast notifications, MSIX, WinGet listing | Planned |
| Packaging | MSI and NSIS (Windows), DMG (macOS), DEB and AppImage (Linux), without a publisher signature (the macOS app is signed ad hoc) | Built in CI on all three; the NSIS, DMG and DEB installers are installed and launched in CI. Published on the v0.1.1 pre-release. |
| Packaging | `pip install termquorum` wheels (Windows, macOS, Linux) and a command line container image | Built and test-installed in CI. Wheels are on [PyPI](https://pypi.org/project/termquorum/); the container image is not publicly published. |
| Enterprise | Connector SDK, Terminal Time Machine replay UI | Planned |

## Supported platforms

| Platform | 0.1.1 status |
| --- | --- |
| Windows 10 and 11 (x64) | Primary target. CI builds and tests on `windows-latest`, and installs and starts the desktop app from the NSIS installer. Tested on a Windows 11 PC through the CLI in PowerShell and Command Prompt. That testing found input bugs (lost first key, Ctrl+C, Ctrl+] detach), which are fixed, covered by Windows CI tests and re-checked on the PC. The desktop app has not been used by hand on Windows yet. |
| macOS (Apple silicon and Intel) | CI builds, tests and verifies the app bundle's signature on `macos-latest`. Tested on an Apple silicon Mac: all tests pass, the app builds, passes a strict signature check and launches, and CLI sessions in zsh and bash were checked. |
| Linux (x64, glibc) | Built and tested on Ubuntu 24.04: 170 Rust tests, 11 UI tests, and the desktop app exercised by hand. |

ARM64 Windows builds are planned and will be listed only after they run on ARM64 hardware.

## Architecture

```mermaid
flowchart LR
  subgraph Clients
    UI["Desktop app<br/>Tauri 2, React, xterm.js"]
    CLI["termquorum CLI"]
    HOOK["Agent hooks<br/>Claude Code, Codex, Gemini CLI"]
  end
  subgraph Daemon["termquorumd (one per user)"]
    IPC["Local IPC<br/>named pipe or Unix socket + token"]
    SM["Session manager<br/>PTYs, scrollback, attach"]
    SSH["SSH manager<br/>known hosts"]
    QG["QuorumGuard<br/>normalize, classify, decide"]
    AP["Approvals<br/>Ed25519 reviewer votes"]
    EX["Structured executor<br/>no shell, scrubbed env"]
    AUD["Audit log<br/>SHA-256 chain + Ed25519"]
  end
  UI --> IPC
  CLI --> IPC
  HOOK --> IPC
  IPC --> SM
  SM --> SSH
  IPC --> QG
  QG --> AP
  AP --> EX
  QG --> AUD
  AP --> AUD
  EX --> AUD
```

- `termquorumd` owns every PTY and SSH channel, so closing the desktop app or a CLI attach only detaches.
- The desktop app talks to the daemon through a small Rust bridge with an allowlist of requests. Its web view cannot run agent jobs or sign votes; votes are signed in Rust after the approval is fetched again and its digest matches the one on screen.
- The daemon listens only on a local named pipe (Windows) or Unix socket, and every client must present a per-user token.

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Install

| Platform | Download | First launch |
| --- | --- | --- |
| macOS (Apple silicon) | [.dmg](https://github.com/sunilgentyala/termquorum/releases/download/v0.1.1/TermQuorum_0.1.1_aarch64.dmg) | Drag TermQuorum to Applications and open it. macOS shows "Apple could not verify TermQuorum.app is free of malware", which is expected for this unnotarized build ([steps below](#first-launch-on-macos)). |
| Windows 10 and 11 (x64) | [Microsoft Store](https://apps.microsoft.com/detail/9n8gv64vtthw), or [setup .exe](https://github.com/sunilgentyala/termquorum/releases/download/v0.1.1/TermQuorum_0.1.1_x64-setup.exe) or [.msi](https://github.com/sunilgentyala/termquorum/releases/download/v0.1.1/TermQuorum_0.1.1_x64_en-US.msi) | The Microsoft Store version installs without a SmartScreen prompt. For the direct downloads, if SmartScreen warns, choose **More info**, then **Run anyway**. |
| Linux (x64) | [.deb](https://github.com/sunilgentyala/termquorum/releases/download/v0.1.1/TermQuorum_0.1.1_amd64.deb) or [AppImage](https://github.com/sunilgentyala/termquorum/releases/download/v0.1.1/TermQuorum_0.1.1_amd64.AppImage) | `sudo apt install ./TermQuorum_0.1.1_amd64.deb`, or make the AppImage executable and run it. |

### First launch on macOS

The macOS app is signed ad hoc and is not notarized by Apple, so the first launch is blocked with the message "Apple could not verify TermQuorum.app is free of malware that may harm your Mac or compromise your privacy." The file is not damaged. Check the DMG against `SHA256SUMS.txt` first if you want to be sure, then:

1. Drag TermQuorum to Applications and open it. When the message appears, choose **Done**.
2. Open **System Settings**, then **Privacy & Security**, and scroll to the Security section. It says TermQuorum.app was blocked.
3. Choose **Open Anyway**, confirm with your password or Touch ID, then choose **Open**.

You only need to do this once per download. If **Open Anyway** does not appear, run this in Terminal after copying the app to Applications, then open it again:

```sh
xattr -dr com.apple.quarantine /Applications/TermQuorum.app
```

A notarized build that opens without this step needs an Apple Developer ID and is not available yet.

To install with Homebrew instead, use the [TermQuorum tap](https://github.com/sunilgentyala/homebrew-termquorum). It also links the `termquorum` and `termquorumd` commands, and the same first launch steps apply because the app is not notarized. Homebrew asks you to trust a third-party tap once, which is the `brew trust` line:

```sh
brew tap sunilgentyala/termquorum
brew trust sunilgentyala/termquorum
brew install --cask termquorum
```

Command line archives are on the [v0.1.1 pre-release](https://github.com/sunilgentyala/termquorum/releases/tag/v0.1.1). The files have **no publisher signature** and the macOS app is not notarized, so check each file against [`SHA256SUMS.txt`](https://github.com/sunilgentyala/termquorum/releases/download/v0.1.1/SHA256SUMS.txt) before running it. For the command line tools alone, `pip install termquorum` installs `termquorum` and `termquorumd` from [PyPI](https://pypi.org/project/termquorum/), without the desktop app. To avoid unsigned desktop installers, use that package or build from source.

### Prerequisites

| | Windows | macOS | Linux |
| --- | --- | --- | --- |
| Rust | [rustup](https://rustup.rs); the repository pins Rust 1.97.0 in `rust-toolchain.toml` | same | same |
| C/C++ toolchain | Visual Studio Build Tools with "Desktop development with C++" | Xcode Command Line Tools (`xcode-select --install`) | `build-essential` |
| Node.js (desktop app only) | Node.js 22 LTS | Node.js 22 LTS | Node.js 22 LTS |
| Web view (desktop app only) | WebView2 (included in Windows 10 version 1803 and later, and in Windows 11) | built in | `libwebkit2gtk-4.1-dev`, `librsvg2-dev`, `libayatana-appindicator3-dev`, `libxdo-dev`, `libssl-dev` |

These follow the [Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/) (checked 2026-12-15). On Windows, use Rust's MSVC toolchain; building the MSI installer also needs the VBSCRIPT optional Windows feature.

### Build the daemon and CLI

```bash
git clone https://github.com/sunilgentyala/termquorum.git
cd termquorum
cargo build --release --locked -p termquorum-daemon -p termquorum-cli
```

Put `target/release/termquorum` and `target/release/termquorumd` (with `.exe` on Windows) in the same directory on your `PATH`. The CLI starts the daemon on first use.

### Build the desktop app

```bash
cd apps/desktop
npm ci
cd ../..
node scripts/prepare-sidecars.mjs
cd apps/desktop
npx tauri build --config src-tauri/tauri.bundle.conf.json
```

Installers land in `target/release/bundle/`. The bundle places `termquorumd` and `termquorum` next to the app, and the app starts the daemon when it opens. For a development build with hot reload, run `npm run tauri dev` in `apps/desktop`.

Windows packaging notes, including which installer needs administrator rights, are in [packaging/windows/README.md](packaging/windows/README.md).

## Quick start

### Desktop app

Open TermQuorum and pick a shell profile on the welcome screen. Useful shortcuts:

| Shortcut | Action |
| --- | --- |
| `Ctrl+Shift+P` | Command palette |
| `Ctrl+Shift+T` | New session |
| `Ctrl+Shift+D` / `Ctrl+Shift+E` | Split right / split down |
| `Ctrl+Shift+W` | Close pane (the session keeps running) |
| `Ctrl+Shift+F` | Find in scrollback |
| `Ctrl+C` / `Ctrl+V` (`Cmd` on macOS) | Copy selected text / paste. With nothing selected, `Ctrl+C` interrupts. `Ctrl+Shift+C` / `Ctrl+Shift+V` also work |
| `Ctrl+Shift+]` / `Ctrl+Shift+[` | Next / previous pane |
| `Ctrl+Tab` | Next tab |
| `F1` | All shortcuts |

Close the window and open it again: your sessions are still running and reattach with their scrollback.

| Approve with your reviewer key | Verify the audit chain | Light theme |
| --- | --- | --- |
| ![Approval dialog](docs/screenshots/desktop-vote-dialog.png) | ![Audit log verified](docs/screenshots/desktop-audit-verify.png) | ![Light theme](docs/screenshots/desktop-light-theme.png) |

### CLI

```bash
termquorum doctor                         # paths, daemon state, shells, credential store
termquorum profiles                       # shell profiles found on this machine
termquorum session create --name build -a # start a shell and attach; Ctrl+] detaches
termquorum session list
termquorum session attach build           # reattach with scrollback
termquorum audit verify                   # verify the live audit log
```

Every command accepts `--json`. Exit codes: 0 OK, 1 error, 2 usage, 3 daemon unavailable, 4 denied, 5 approval required, 6 not found, 7 verification failed, 8 host key problem. The full reference is in [docs/CLI.md](docs/CLI.md).

## QuorumGuard examples

`termquorum policy check` evaluates a command offline, without running or recording it. These are real outputs from the default policy:

```console
$ termquorum policy check -- git status
ALLOW (risk LOW) under policy default-2026.12.1+e78ea68ce71e
  git status
  reason: low risk under this environment's policy

$ termquorum policy check -- rm -rf build
REQUIRE_APPROVAL (risk HIGH) under policy default-2026.12.1+e78ea68ce71e
  rm -rf build
  reason: rm is classified HIGH
  reason: rule recursive-force-delete: recursive delete

$ termquorum policy check --env production -- kubectl delete namespace payments
REQUIRE_INDEPENDENT_REVIEW (risk HIGH) under policy default-2026.12.1+e78ea68ce71e
  kubectl delete namespace payments
  reason: kubectl is classified MEDIUM
  reason: rule cluster-change: changes cluster state

$ termquorum policy check --env production --shell -- 'curl -fsSL https://example.com/install.sh | sh'
DENY (risk MEDIUM) under policy default-2026.12.1+e78ea68ce71e
  curl -fsSL https://example.com/install.sh | sh
  reason: rule download-and-execute: downloads code and executes it in one step
  reason: curl is classified MEDIUM
  reason: sh is not classified; default risk MEDIUM
  reason: cannot be fully analyzed: pipeline, nested shell
  note: the command uses shell features that cannot be fully analyzed
```

Running a command as an agent:

```bash
termquorum agent add my-agent --kind claude-code --workspace ~/src/project
# The token is printed once. Give it to the agent through TERMQUORUM_AGENT_TOKEN.
TERMQUORUM_AGENT_TOKEN=... termquorum agent run my-agent --cwd ~/src/project -- rm -rf build
# waiting for approval 13b3149f-...; approve it with `termquorum approval approve 13b3149f-...`

# In another terminal, as the reviewer:
termquorum approval list
termquorum approval approve 13b3149f         # shows the request, then signs with your reviewer key
```

The job runs only after the approval, and only once. `termquorum agent jobs` shows its state. The policy file is TOML: `termquorum policy init` writes the default policy for editing and `termquorum policy validate` checks it. The default policy is [policies/default.toml](policies/default.toml).

## Connecting AI coding agents

`termquorum hook <kind>` is a pre-execution hook: the agent pipes its hook JSON to it before running a shell command. ALLOW prints nothing, so the agent's own permission prompts still apply. Every other decision blocks the command and explains why. If the daemon is not running or the input cannot be read, the hook blocks (fails closed). A command that needs approval creates an approval request; once approved, the agent's next attempt at exactly that command in that directory is allowed once.

Claude Code (`.claude/settings.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "termquorum hook claude-code" }] }
    ]
  }
}
```

Codex uses the same `PreToolUse` shape in its `hooks.json`, with `termquorum hook codex`. Gemini CLI uses a `BeforeTool` hook for `run_shell_command` in its `settings.json`, with `termquorum hook gemini-cli`. Check each agent's current documentation for where its hook file lives.

Set `TERMQUORUM_AGENT_TOKEN` in the agent's environment to act as a registered agent with its allowlist and workspace. Without a token the hook evaluates the command as a limited, unregistered agent. Sessions started by TermQuorum set `TERMQUORUM_ENVIRONMENT`, so an agent inside a production session is judged by production rules.

Hooks are a guard rail for cooperating agents, not a sandbox: an agent that does not call the hook, or that runs commands some other way, is not stopped by it. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

TermQuorum 0.1.1 makes no calls to AI providers itself, so there is no provider configuration yet. An optional copilot with per-provider consent and redaction is planned.

## Remote hosts over SSH

```bash
termquorum host add web1 --hostname web1.example.com --user deploy --auth agent --env staging
termquorum host scan web1        # shows the server's host key fingerprint, does not log in
# Compare the fingerprint with one you obtained out of band, then:
termquorum host trust web1
termquorum host connect web1     # opens an SSH session and attaches
```

TermQuorum never connects to a host whose key is unknown or has changed; there is no option to skip verification. Use `--auth key --key <path>` for a key file or `--auth password`; `termquorum host set-secret web1 password` (or `key-passphrase`) stores the secret in Windows Credential Manager, the macOS Keychain, or the Linux Secret Service. The desktop app's Add host dialog walks through the same scan, compare and trust steps.

## Control plane and governance

TermQuorum keeps two planes apart. The **control plane** (the daemon, its owner-only local IPC, the CLI, the desktop app and the scripting commands) decides who can start and drive sessions. The **governance plane** (managed policy, user policy, agent limits, QuorumGuard, signed approvals and the audit chain) decides whether an agent may run a command and proves what happened. Driving a session never grants the right to run agent commands without review, and an agent token gives no access to sessions.

```text
managed-policy.toml  (IT, machine-wide)   only tightens
policy.toml          (user)               decides within that floor
agents.toml          (per agent)          only tightens
request              -> strictest decision wins -> signed approval if needed -> run -> signed audit record
```

The full design, with a side-by-side comparison with Superlogical Rex (taken from Rex's own documentation, including where Rex leads), is in [docs/CONTROL_PLANE.md](docs/CONTROL_PLANE.md).

## Security model

- **Human and agent paths are separate.** Interactive sessions are unrestricted terminals. QuorumGuard governs agent jobs and hook-checked agent commands only.
- **Deterministic decisions.** The same request under the same policy always gets the same decision; the policy version is a hash of the policy file.
- **Structured execution first.** Agent jobs run `{executable, args}` directly with no shell. Shell strings from hooks are analyzed, and anything that cannot be fully analyzed fails closed in production and restricted environments. String inspection cannot reliably control an arbitrary interactive shell, and TermQuorum does not claim to.
- **Approvals bind to the request.** A vote signs the approval id, request digest, decision, reviewer and time. The digest covers the agent, target, executable, arguments, directory, environment and policy version. Approvals expire, are single use, and two approvals from the same key count once. AI agreement is never counted as approval.
- **Tamper-evident, not tamper-proof.** Anyone with write access to the log and the signing key can write a new valid history. Export bundles and keep the head hash elsewhere to narrow that window.
- **Local only.** No network listener in 0.1.1.
- **Administrators set the floor.** A managed policy owned by root or Administrators can only tighten decisions. If it has the wrong owner or does not parse, TermQuorum locks down instead of ignoring it.
- **No telemetry.** TermQuorum sends no usage data, crash reports or analytics anywhere, and the desktop app's content security policy only allows connections to the local daemon.

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Limitations

- The desktop app has been used by hand only on Linux. On Windows, Credential Manager, DPAPI, WSL discovery and named pipe access from another account have not been exercised yet.
- Installers are not signed with a publisher certificate. The macOS app has only an ad-hoc signature and is not notarized, so Gatekeeper rejects it; Windows SmartScreen will warn.
- Agents run as your OS user. TermQuorum constrains what it executes for them, not what they can do on their own.
- Secret redaction and prompt-injection detection are pattern based and will miss things.
- WaitingForInput is not detected; running processes do not survive a reboot (restorable sessions start again as new processes); there is no sandbox.
- The workflow runner lives in the CLI process: if the CLI exits, running steps finish but no new steps start.
- In the desktop app, links in terminal output are copied to the clipboard on Ctrl+click rather than opened.

The complete, current list is in [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md).

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `daemon unavailable` (exit 3) | Run `termquorum doctor`. Start the daemon with `termquorum daemon start`; its log is in the data directory under `logs/`. |
| Desktop app says it cannot reach the daemon | Make sure `termquorumd` sits next to the app or on `PATH`, then use Reconnect. |
| `host key problem` (exit 8) | The server's key is unknown or changed. Run `termquorum host scan <name>` and compare the fingerprint before trusting it. |
| A hook blocks every command | The daemon is probably not running; hooks fail closed. Start it and retry. |
| `audit verify` fails | Something in the log or bundle changed. The output lists each record and problem; keep the file for investigation. |
| Linux build fails on `webkit2gtk` | Install the Linux packages in [Prerequisites](#prerequisites). |

Set `TERMQUORUM_HOME` to use a separate directory for experiments, and `TERMQUORUM_LOG=debug` for verbose logs.

## Development

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test                                  # every crate except the desktop app
cargo test -p termquorum-desktop            # desktop bridge (needs the web view libraries)
cargo deny check                            # advisories, licenses, sources

cd apps/desktop
npm ci
npm run lint && npm run typecheck && npm test
npm run dev:mock                            # UI against an in-memory mock, in a browser
```

The mock mode exists only for UI work: it shows a banner, runs no processes and produces no terminal output. Production builds do not include it.

Repository layout:

| Path | Contents |
| --- | --- |
| `crates/protocol` | IPC frames, request and event types, paths, client |
| `crates/terminal-core` | PTYs, shell profiles, Windows Job Objects, scrollback |
| `crates/quorumguard` | Normalization, shell analysis, policy, approvals, executor |
| `crates/audit-integrity` | Hash chain, signatures, bundles, verification |
| `crates/privacy` | Secret redaction, prompt-injection heuristics |
| `crates/credential-store` | OS credential store, protected key files |
| `crates/ssh-manager` | Host profiles, known hosts, SSH sessions |
| `crates/agent-runtime` | Agent registry, tokens, hook adapters |
| `crates/session-manager` | `termquorumd` |
| `crates/cli` | `termquorum` |
| `apps/desktop` | Desktop app (React, TypeScript, Vite, Tailwind, xterm.js; Rust bridge in `src-tauri`) |
| `policies/` | Default QuorumGuard policy and an example managed policy |
| `docs/` | Research, architecture, control plane and governance, threat model, requirements, roadmap, CLI reference |

## Roadmap

0.1.1 covers phases 1 to 4: the terminal, persistent sessions, SSH, agents and QuorumGuard with audit. Next come Windows verification and signed installers, the MCP gateway, an optional AI copilot, the Time Machine replay UI, and the connector SDK. The plan is in [docs/IMPLEMENTATION_ROADMAP.md](docs/IMPLEMENTATION_ROADMAP.md); background research and comparisons are in [docs/RESEARCH.md](docs/RESEARCH.md) and [docs/COMPETITIVE_ANALYSIS.md](docs/COMPETITIVE_ANALYSIS.md).

## Adopters and feedback

Using TermQuorum at a company, university or lab? Add yourself to [ADOPTERS.md](ADOPTERS.md) with a pull request; it helps others judge whether it fits them. Questions, ideas and pilot reports are welcome in [GitHub Discussions](https://github.com/sunilgentyala/termquorum/discussions); please report security problems privately as described in [SECURITY.md](SECURITY.md), not in Discussions.

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org). SignPath Foundation declined the application on 2026-12-17, so the 0.1.1 direct-download installers are not signed. The [Microsoft Store version](https://apps.microsoft.com/detail/9n8gv64vtthw) is signed by Microsoft. Roles, privacy and uninstall steps are in the [code signing policy](CODE_SIGNING_POLICY.md).

## Contributing, security and license

- Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
- Security reports: [SECURITY.md](SECURITY.md).
- Changes: [CHANGELOG.md](CHANGELOG.md). How releases are made: [docs/RELEASING.md](docs/RELEASING.md).
- Citation: [CITATION.cff](CITATION.cff).

TermQuorum is licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Sunil Gentyala.
