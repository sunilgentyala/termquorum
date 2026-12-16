<#
.SYNOPSIS
Builds the Microsoft Store package from already built TermQuorum programs.

.EXAMPLE
./build-msix.ps1 -BinDir C:\tq -IdentityName 12345Publisher.TermQuorum -Publisher "CN=00000000-0000-0000-0000-000000000000" -PublisherDisplayName "Your name"

The package is not signed: the Store signs it after certification.
#>
param(
    [Parameter(Mandatory)] [string] $BinDir,
    [Parameter(Mandatory)] [string] $IdentityName,
    [Parameter(Mandatory)] [string] $Publisher,
    [Parameter(Mandatory)] [string] $PublisherDisplayName,
    [string] $Version = "0.1.0.0",
    [string] $OutFile = "TermQuorum_${Version}_x64.msix"
)
$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..\..")

$makeappx = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.*\x64\makeappx.exe" |
    Sort-Object FullName | Select-Object -Last 1
if (-not $makeappx) { throw "makeappx.exe not found. Install the Windows SDK." }

$stage = Join-Path ([IO.Path]::GetTempPath()) ("tq-msix-" + [guid]::NewGuid())
New-Item -ItemType Directory -Force (Join-Path $stage "Assets") | Out-Null

foreach ($exe in "termquorum-desktop.exe", "termquorum.exe", "termquorumd.exe") {
    Copy-Item (Join-Path $BinDir $exe) $stage
}
foreach ($logo in "StoreLogo.png", "Square44x44Logo.png", "Square150x150Logo.png") {
    Copy-Item (Join-Path $root "apps\desktop\src-tauri\icons\$logo") (Join-Path $stage "Assets")
}
Copy-Item (Join-Path $root "LICENSE") $stage

$manifest = Get-Content -Raw (Join-Path $PSScriptRoot "AppxManifest.template.xml")
$values = @{
    IDENTITY_NAME          = $IdentityName
    PUBLISHER              = $Publisher
    PUBLISHER_DISPLAY_NAME = $PublisherDisplayName
    VERSION                = $Version
}
foreach ($key in $values.Keys) {
    $manifest = $manifest.Replace("{$key}", [Security.SecurityElement]::Escape($values[$key]))
}
[IO.File]::WriteAllText((Join-Path $stage "AppxManifest.xml"), $manifest)

& $makeappx.FullName pack /o /d $stage /p $OutFile
if ($LASTEXITCODE -ne 0) { throw "makeappx failed with exit code $LASTEXITCODE" }
Remove-Item -Recurse -Force $stage
