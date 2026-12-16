# `termquorum` command reference

This reference matches TermQuorum 0.1.0. `termquorum <command> --help` shows every option.

## Global options

| Option | Meaning |
| --- | --- |
| `--json` | Print machine-readable JSON instead of text |
| `--home <dir>` | Use this directory for configuration and data (same as `TERMQUORUM_HOME`) |
| `--no-autostart` | Do not start the daemon automatically |

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success (for `policy check` and `hook`: the command is allowed) |
| 1 | Error |
| 2 | Usage error, or a confirmation that could not be asked |
| 3 | Daemon unavailable |
| 4 | Denied by QuorumGuard |
| 5 | Approval or independent review required |
| 6 | Not found |
| 7 | Verification failed |
| 8 | Host key unknown or changed |
| 9 | Timed out (`session wait --timeout`) |

## Environment variables

| Variable | Meaning |
| --- | --- |
| `TERMQUORUM_HOME` | Root directory for `config/` and `data/` instead of the platform default. `termquorum doctor` prints the paths in use. |
| `TERMQUORUM_AGENT_TOKEN` | Agent token for `agent run` and `hook` |
| `TERMQUORUM_AGENT_TOKEN_<ID>` | Agent token for a workflow step's agent; `<ID>` is the agent id in upper case with `-` and `.` replaced by `_` |
| `TERMQUORUM_ENVIRONMENT` | Set inside every TermQuorum session to its environment class; hooks use it |
| `TERMQUORUM_SESSION_ID` | Set inside every TermQuorum session |
| `TERMQUORUM_LOG` | Log filter for the daemon, for example `debug` |
| `TERMQUORUM_NO_AUTOSTART` | Same as `--no-autostart` |

## Commands

### General

| Command | What it does |
| --- | --- |
| `version` | Print version information |
| `doctor` | Print paths, daemon state, shells found and credential store status |
| `daemon start [--restore] \| stop \| status` | Manage the daemon. Stopping it ends running sessions. `--restore` then starts every session saved as restorable. |
| `events [--count N]` | Print daemon events (sessions starting, changing state, ending; jobs; approvals) as they happen; with `--json`, one JSON object per line |
| `profiles` | List shell profiles found on this machine |

### Sessions

| Command | What it does |
| --- | --- |
| `session list` | List sessions |
| `session create [--profile ID] [--name N] [--cwd DIR] [--env CLASS] [--record] [--restorable] [-a] [-- CMD ARGS...]` | Start a session from a profile or a command; `-a` attaches. `--restorable` saves how it was started so it can be started again after a daemon restart. |
| `session attach <id-or-name>` | Attach this terminal, with scrollback. Ctrl+] detaches. |
| `session detach <id>` | Detach every client; the session keeps running |
| `session stop <id>` | Stop the session's process |
| `session rename <id> <name>` | Rename |
| `session remove <id>` | Remove a finished session from the list |
| `session recordings` | List recordings |
| `session send <id> [TEXT] [--submit]` | Type text into a session (stdin if no TEXT); `--submit` presses Enter after it |
| `session send-key <id> KEY...` | Press named keys: `enter`, `tab`, `esc`, `backspace`, `space`, `up`, `down`, `left`, `right`, `home`, `end`, `delete`, `pageup`, `pagedown`, `ctrl+<letter>` |
| `session capture <id> [--lines N] [--raw]` | Print the screen and scrollback as plain text, or as received with `--raw` |
| `session wait <id> [--for-text T] [--timeout S]` | Wait for the session to end (exit code is the session's: 0 for success, its own code otherwise) or for text to appear; exit 6 if it ended without the text, 9 on timeout |
| `session restorable` | List sessions saved as restorable |
| `session restore [NAME...]` | Start saved sessions again as new processes (all if no names); running ones are skipped |
| `session forget <name>` | Stop saving a session as restorable |
| `replay <file.cast> [--speed X] [--max-idle S]` | Replay a recording in this terminal |

Session ids can be shortened to any unique prefix.

### Hosts (SSH)

| Command | What it does |
| --- | --- |
| `host list` | List host profiles |
| `host add <name> --hostname H --user U [--port P] [--auth agent\|key\|password] [--key PATH] [--env CLASS] [--group G] [--tag T] [--favorite] [--description D]` | Add a profile |
| `host remove <name>` | Remove a profile |
| `host scan <name>` | Show the server's host key fingerprint without logging in |
| `host trust <name>` | Trust the key after you have compared the fingerprint |
| `host connect <name> [--restorable]` | Open an SSH session and attach; `--restorable` saves the connection for `session restore` |
| `host set-secret <name> password\|key-passphrase` | Store a secret in the OS credential store |
| `host clear-secrets <name>` | Delete stored secrets |

### Agents and workflows

| Command | What it does |
| --- | --- |
| `agent list` | List registered agents |
| `agent add <id> --kind claude-code\|codex\|gemini-cli\|ollama\|mcp\|custom [--name N] [--env CLASS] [--allow EXE] [--deny EXE] [--max-runtime S] [--require-approval] [--workspace DIR]` | Register an agent; its token is printed once |
| `agent remove <id>` | Remove an agent |
| `agent rotate-token <id>` | Issue a new token and invalidate the old one |
| `agent run <id> [--cwd DIR] [--env CLASS] [--timeout S] [--no-wait] [--token-env VAR] -- EXE ARGS...` | Run one command through QuorumGuard as the agent; waits for approval unless `--no-wait` |
| `agent jobs`, `agent status <job>`, `agent cancel <job>` | Inspect or cancel jobs |
| `workflow validate <file>` | Check a workflow file |
| `workflow run <file>` | Run a workflow (a dependency graph of agent jobs) |
| `workflow list`, `workflow status <run>` | Inspect runs |

A workflow is a TOML file with a `name`, an optional `description`, and `[[step]]` tables with `id`, `agent`, `executable`, `args`, optional `cwd` (relative to the file), `environment`, `needs` and `timeout_secs`. See [examples/build-and-test.workflow.toml](../examples/build-and-test.workflow.toml).

### Policy, approvals and reviewers

| Command | What it does |
| --- | --- |
| `policy check [--agent ID] [--env CLASS] [--cwd DIR] [--shell] -- CMD...` | Evaluate offline; nothing runs or is recorded. `--shell` treats the command as one shell string. |
| `policy show` | Show the active policy file and version |
| `policy managed` | Show the machine's managed policy (set by an administrator), whether it is trusted, and what it enforces; exits 1 if it puts TermQuorum in lockdown |
| `policy init` | Write the default policy to the config directory for editing |
| `policy validate <file>` | Check a policy file |
| `approval list`, `approval show <id>` | Inspect approvals |
| `approval approve <id> [--reviewer NAME] [--key FILE] [--yes]` | Sign an approval with your reviewer key |
| `approval reject <id>` | Reject; a rejection is a veto |
| `reviewer show` | Show your reviewer public key |
| `reviewer list`, `reviewer add`, `reviewer remove` | Manage the reviewer registry |
| `reviewer keygen` | Create a key file for another reviewer |

### Audit

| Command | What it does |
| --- | --- |
| `audit tail` | Show recent events |
| `audit export <file>` | Export the log as a signed bundle |
| `audit verify [path] [--public-key KEY]` | Verify a bundle or log file, or the live log; `--public-key` pins the expected key |

### Agent hooks

`hook claude-code | codex | gemini-cli` reads the agent's pre-execution hook JSON on stdin. ALLOW prints nothing and exits 0. Other decisions answer in the agent's own blocking format with the reason. The hook never starts the daemon and blocks when it cannot reach it. See the README section [Connecting AI coding agents](../README.md#connecting-ai-coding-agents).

### Scripting sessions

The scripting commands give a script the same reach as `session attach`: they drive sessions you own and nothing else. Example: start a build, wait for it, and keep the last lines of output.

```sh
termquorum session create --name build -- cargo build --release
termquorum session wait build --timeout 900 || termquorum session capture build --lines 40
```

Example: drive an interactive program.

```sh
termquorum session create --name py -- python3
termquorum session wait py --for-text ">>>" --timeout 10
termquorum session send py "print(6 * 7)" --submit
termquorum session wait py --for-text "42" --timeout 10
termquorum session send-key py ctrl+d
```

`termquorum --json events` prints one JSON object per line for other tools to follow. These commands do not pass through QuorumGuard, because they act for you, not for an agent. Do not hand them to an agent as a way around `agent run`.
