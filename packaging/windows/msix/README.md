# Microsoft Store package

Status: the package builds. It has **not** been installed, tested or submitted.

1. In [Partner Center](https://partner.microsoft.com/dashboard), reserve the name `TermQuorum`.
2. Copy the package identity name, publisher and publisher display name from Product management, Product identity.
3. Put `termquorum-desktop.exe`, `termquorum.exe` and `termquorumd.exe` in one folder, then run `build-msix.ps1` with that folder and the three values.
4. Before submitting, turn on Developer Mode on a test PC and check the package: the desktop app starts, the `termquorum` command works, a file written from a TermQuorum shell under `%APPDATA%` is visible outside it, and uninstalling leaves no running daemon.

The submission has to justify two restricted capabilities:

- `runFullTrust`: a terminal starts shells and other programs as the signed-in user.
- `unvirtualizedResources`: files and registry values written from those shells must reach the real user profile.
