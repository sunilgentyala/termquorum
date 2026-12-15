# Windows packaging

TermQuorum's Windows installers are built by the `Package` workflow
(`.github/workflows/package.yml`) with the Tauri bundler:

- an MSI (WiX) and an NSIS setup executable,
- each containing `TermQuorum.exe` (desktop app), `termquorumd.exe` (session
  daemon) and `termquorum.exe` (CLI) side by side.

The installers are **unsigned** in 0.1.0. Windows SmartScreen may warn
before running them. Code signing needs a certificate that this project does
not have yet; signed builds will be announced only when they exist.

Building locally on Windows (PowerShell, from the repository root):

```powershell
cd apps\desktop
npm ci
cd ..\..
node scripts\prepare-sidecars.mjs
cd apps\desktop
npx tauri build --config src-tauri\tauri.bundle.conf.json --bundles msi,nsis
```

The installers are written to `target\release\bundle\msi` and
`target\release\bundle\nsis`.

The NSIS setup installs for the current user and needs no administrator
rights (`installMode: currentUser` in `tauri.conf.json`). The MSI installs
for all users and asks for administrator rights. Routine use needs no
administrator rights either way: the daemon runs as the signed-in user and is
not installed as a Windows service in 0.1.0.

## WinGet

`winget/` holds a manifest template for a future submission to
`microsoft/winget-pkgs`. It is not submitted. The installer URL and SHA-256
must come from a published release, which does not exist yet.
