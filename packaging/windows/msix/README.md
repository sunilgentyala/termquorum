# Microsoft Store package

Status: submitted for certification on 2026-12-16; not yet published. Tested on 2026-12-16 on a Windows 11 PC with Developer Mode, registered from the unpacked package:

- The `termquorum` command works and uses the daemon inside the package.
- Files under `%APPDATA%` and `%LOCALAPPDATA%` and an `HKCU` value written from a TermQuorum shell were visible outside the package, without `unvirtualizedResources`. The daemon used a separate `TERMQUORUM_HOME` for this.
- The desktop app starts and its window responds. It was not used by hand; it attached to an existing installation's daemon.
- Uninstalling removed the command and the package data and ended the package's daemon.

The Store refuses a hidden second app entry (`AppListEntry="none"`), so the `termquorum` alias now belongs to the main entry. After that change the command and the Start menu entry were checked again and the package uninstalled cleanly; the desktop app was not relaunched.

The browser upload tool used for the first submission is limited to 10.4 MB, so the `.msix` was zipped into an `.msixupload`, which Partner Center accepts.

Not tested: a first run with the default data location on a PC that never had TermQuorum.

1. The name `TermQuorum` is reserved in Partner Center (Store ID `9N8GV64VTTHW`). The reservation lapses if nothing is submitted within three months of 2026-12-16.
2. The package identity is filled in as the default in `build-msix.ps1`.
3. Put `termquorum-desktop.exe`, `termquorum.exe` and `termquorumd.exe` in one folder, then run `build-msix.ps1 -BinDir <folder>`.
4. Before submitting, turn on Developer Mode on a test PC and check the package: the desktop app starts, the `termquorum` command works, a file written from a TermQuorum shell under `%APPDATA%` is visible outside it, and uninstalling leaves no running daemon.

The submission has to justify one restricted capability, `runFullTrust`: a terminal starts shells and other programs as the signed-in user.

The package does not ask for `unvirtualizedResources`. Windows documents that child processes leave the packaged environment by default ([UpdateProcThreadAttribute](https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute), desktop app policy), so files written from TermQuorum's shells should reach the real profile. Step 4 has to confirm that. TermQuorum's own new files under `%APPDATA%` may be kept in the package's private storage.
