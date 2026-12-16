# TermQuorum privacy policy

Effective 2026-12-16. Applies to the TermQuorum desktop app, command line tools and background daemon.

## What we collect

Nothing. TermQuorum has no telemetry, usage reporting or analytics, and the developer receives no data from your installation.

## What stays on your computer

To work, TermQuorum stores data locally under your user account. Some of it can identify you or others, such as user names, host names, folder paths and command text:

- settings, policies and saved SSH host entries;
- an audit log of agent requests, decisions, approvals, executions and session starts;
- session recordings, when recording is turned on by you or by your organization's managed policy;
- program logs.

Secrets such as SSH passwords are kept in your operating system's credential store. Audit records and recordings pass through a redaction filter for secrets, which is pattern based and can miss some.

## Network connections

TermQuorum connects to another system only when you, or an agent you allow, ask it to, for example to open an SSH session or run a command that uses the network. The programs you run in a terminal have their own privacy practices. On Windows the desktop app uses Microsoft Edge WebView2, covered by the [Microsoft Privacy Statement](https://privacy.microsoft.com/privacystatement).

## Your organization

If your organization installs a managed policy or collects audit bundles from your computer, its own privacy rules apply to that data.

## Keeping and deleting data

Data stays until you delete it. After uninstalling, delete `%APPDATA%\TermQuorum` on Windows, `~/Library/Application Support/TermQuorum` on macOS, or `~/.config/termquorum` and `~/.local/share/termquorum` on Linux, and remove the entries named `TermQuorum` from your credential store. The Microsoft Store version may keep its data inside the app package, which Windows removes when you uninstall.

## Contact

Questions go to [GitHub issues](https://github.com/sunilgentyala/termquorum/issues). To report a security problem privately, see [SECURITY.md](SECURITY.md).
