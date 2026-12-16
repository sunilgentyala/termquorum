# Microsoft Store package

Status: the package builds. It has **not** been installed, tested or submitted.

1. The name `TermQuorum` is reserved in Partner Center (Store ID `9N8GV64VTTHW`). The reservation lapses if nothing is submitted within three months of 2026-12-16.
2. The package identity is filled in as the default in `build-msix.ps1`.
3. Put `termquorum-desktop.exe`, `termquorum.exe` and `termquorumd.exe` in one folder, then run `build-msix.ps1 -BinDir <folder>`.
4. Before submitting, turn on Developer Mode on a test PC and check the package: the desktop app starts, the `termquorum` command works, a file written from a TermQuorum shell under `%APPDATA%` is visible outside it, and uninstalling leaves no running daemon.

The submission has to justify one restricted capability, `runFullTrust`: a terminal starts shells and other programs as the signed-in user.

The package does not ask for `unvirtualizedResources`. Windows documents that child processes leave the packaged environment by default ([UpdateProcThreadAttribute](https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute), desktop app policy), so files written from TermQuorum's shells should reach the real profile. Step 4 has to confirm that. TermQuorum's own new files under `%APPDATA%` may be kept in the package's private storage.
