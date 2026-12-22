# Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

**Current status:** SignPath Foundation declined the application on 2026-12-17 because the project does not yet have enough public visibility. The direct-download 0.1.1 installers are **not signed**. The [Microsoft Store version](https://apps.microsoft.com/detail/9n8gv64vtthw) is signed by Microsoft when it is published. This page is the policy TermQuorum would sign under if a later application is accepted, and it will say when signed direct downloads start.

## What is signed

Only TermQuorum's own programs and installers, built from the source in [this repository](https://github.com/sunilgentyala/termquorum) by its GitHub Actions workflows. Binaries from other projects are not signed with this certificate. Every release needs manual approval before it is signed.

## Team roles

| Role | Members |
| --- | --- |
| Committers and reviewers | [Sunil Gentyala](https://github.com/sunilgentyala) |
| Approvers (each signing request) | [Sunil Gentyala](https://github.com/sunilgentyala) |

Changes from anyone else are reviewed by a team member before they are merged. Team members use multi-factor authentication for GitHub and SignPath.

## Privacy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

TermQuorum collects no telemetry. It connects to another system only when you ask it to, for example to open an SSH session or run a command that uses the network. On Windows the desktop app uses Microsoft Edge WebView2, a Microsoft component that the installer downloads if it is missing; it is covered by the [Microsoft Privacy Statement](https://privacy.microsoft.com/privacystatement).

## Uninstall

Stop the background daemon first with `termquorum daemon stop`.

- **Windows:** Settings, Apps, Installed apps, TermQuorum, Uninstall.
- **macOS:** move TermQuorum from Applications to the Trash.
- **Linux:** remove the `.deb` package with your package manager, or delete the AppImage file.
- **Python package:** `pip uninstall termquorum`.

Settings, logs and audit records are kept. To remove them, delete `%APPDATA%\TermQuorum` on Windows, `~/Library/Application Support/TermQuorum` on macOS, or `~/.config/termquorum` and `~/.local/share/termquorum` on Linux. Saved secrets are in the operating system's credential store under the name `TermQuorum`.

## Report a problem

To report a signed file that breaks this policy, or a security issue, see [SECURITY.md](https://github.com/sunilgentyala/termquorum/blob/main/SECURITY.md).
