# Competitive Analysis

Accessed: 2026-12-15 unless a row says otherwise. The Rex rows were re-checked on 2026-12-16.

## Method and limits

Each product below is described only from its own public documentation or product page. Where a page did not state something (a license, a platform, a limit), this table says "not stated" rather than guessing. Nothing here was benchmarked, and no product was installed for this comparison. TermQuorum makes no claim of superiority over any of these products; the last section explains where TermQuorum's goals differ.

No source code, branding, visual assets or interface designs from these products were copied.

## Products

| Product | What its documentation says it does | Platforms stated | Source |
| --- | --- | --- | --- |
| Superlogical Rex | A terminal "built directly on libghostty". Sessions run on a "Rex Server" and "keep going when you disconnect". Native SSH and Tailscale support, shared clipboard and drag-and-drop upload, port forwarding, a `rex` CLI that can run, wait on, capture, send input to and stream events from panes, Lua scripting through `rex do`, program status (working, waiting, done), and restart commands after "a server update, a crash or a reboot". Described as "Free"; license terms not stated. | Native apps: Mac, iPhone and iPad, Windows. Server: Linux, FreeBSD, Windows. Linux and Android apps "on the way". | https://www.superlogical.com/rex |
| Warp | Blocks group each command with its output. Agent Mode with the Warp Agent; works with third-party CLI agents such as Claude Code and Codex. Full text editor for input. Account sign-up is optional. Licensing not stated on the page read. | macOS, Windows, Linux | https://docs.warp.dev/getting-started |
| Windows Terminal | Host for Command Prompt, PowerShell and WSL shells. Tabs that can be torn out into windows, panes, profiles for any command-line application, GPU text rendering, Unicode and UTF-8, customizable color schemes and shortcuts. The overview page does not state a license. | Windows | https://learn.microsoft.com/en-us/windows/terminal (page updated 2025-11-20) |
| WezTerm | Multiplexing domains: Unix, SSH and TLS. TLS clients reconnect automatically. SSH domains need a compatible WezTerm on the remote host. WSL integration through Unix domains works only with WSL 1. | All systems for Unix domains, including Windows | https://wezterm.org/multiplexing.html |
| tmux | Terminal multiplexer; programs keep running after detach and can be reattached from another terminal. The wiki page does not list platforms or a license. | Not stated on the page read | https://github.com/tmux/tmux/wiki |
| MobaXterm | Tabbed terminal with Unix commands, session management for SSH, Telnet, RDP, VNC, SFTP and more, a graphical SFTP browser, an X11 server, RDP, an SSH gateway (jump host), SSH tunnels, and multi-execution across servers. Mentions a Professional Edition. | Windows | https://mobaxterm-en.mobatek.net/features.html |
| SecureCRT | Terminal emulation over SSH1, SSH2, Telnet and Telnet/SSL; tabbed and tiled sessions with nested folders; a command window that sends to many sessions; scripting in VBScript, JScript, PerlScript and Python. Free 30-day evaluation; paid licensing on a separate page. | Windows, macOS, Linux | https://vandyke.com/products/securecrt/key_features.html |
| Devolutions Remote Desktop Manager | Launches RDP, Citrix, VMware, web, SSH, FTP/SFTP, VNC and other connections from one place. Stores credentials in a session, user vault or database, with credential injection and brokered credentials that users never see in plain text. Centralized vault with role-based access control. | Not stated on the features page read | https://devolutions.net/remote-desktop-manager/features/ |

## Capability matrix

Legend: "Doc" means the product's own documentation states the capability. "Not stated" means the page read did not mention it, which is not the same as the product lacking it. TermQuorum entries refer to version 0.1.0 as built in this repository; "Planned" means not built.

| Capability | Rex | Warp | Windows Terminal | WezTerm | tmux | MobaXterm | SecureCRT | RDM | TermQuorum 0.1.0 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Tabs and panes | Doc | Not stated | Doc | Not stated on page read | Not stated on page read | Doc (tabs) | Doc | Not stated | Built |
| Sessions survive client disconnect | Doc | Not stated | Not stated | Doc | Doc | Not stated | Not stated | Not stated | Built (daemon) |
| SSH | Doc | Not stated | Through profiles | Doc | Not stated | Doc | Doc | Doc | Built (basic) |
| Credential vault | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Doc | Built (OS keychain) |
| Third-party AI agents | Doc (CLI control of panes) | Doc | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Built (hook adapters and structured execution) |
| Deterministic per-command policy for AI agents | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Built (QuorumGuard, basic) |
| Signed, verifiable execution audit | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Built (hash chain plus Ed25519) |
| RDP | Not stated | Not stated | Not stated | Not stated | Not stated | Doc | Not stated | Doc | Planned |
| X11 server | Not stated | Not stated | Not stated | Not stated | Not stated | Doc | Not stated | Not stated | Not planned |
| Scripting | Doc (Lua and `rex` CLI) | Not stated | Not stated | Not stated on page read | Not stated on page read | Not stated | Doc | Not stated | CLI: send, send-key, capture, wait, events, JSON output |
| Administrator-owned machine policy | Doc (device policy for remote features) | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Doc (role-based access control) | Built (managed policy for agents, SSH, programs, recording) |
| Restart sessions after the session host restarts | Doc (restart commands) | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Built (restorable sessions, new processes) |
| Remote or mobile clients | Doc | Not stated | Not stated | Doc (TLS and SSH domains) | Doc (reattach from another terminal) | Not stated | Not stated | Not stated | None |

## Where TermQuorum's goals differ

The products above are mature terminals and connection managers. TermQuorum does not try to match their breadth in 0.1.0. Its distinct goal is the security boundary between AI agents and real systems:

1. Agent commands are evaluated by deterministic policy before they run, not only by the agent's own prompt.
2. Approvals are bound to the exact reviewed operation and cannot be replayed.
3. Every managed execution leaves a signed, hash-chained record that a third party can verify offline with `termquorum audit verify`.

Whether this is useful to a given team is for that team to judge; this document does not claim it.

A closer, side-by-side comparison of TermQuorum's control plane and governance with Rex, including where Rex leads, is in [CONTROL_PLANE.md](CONTROL_PLANE.md#4-compared-with-rex).
