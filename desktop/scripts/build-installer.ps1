# Week 11 (Member 1): builds the Windows installer for the desktop app.
#
#     powershell -ExecutionPolicy Bypass -File desktop\scripts\build-installer.ps1
#
# Output: target\release\bundle\nsis\QryptVPN_<version>_x64-setup.exe
#
# Why this is more than `npm run tauri build`:
#   - desktop.exe imports DirectML.dll (ONNX Runtime, via `ort`). `ort` copies
#     it to target\release only while building, so the app is compiled once
#     first; then the DLL is staged for the installer.
#   - The installed app also needs the Visual C++ runtime (MSVCP140 and
#     friends). Those are staged app-local, next to the exe, so a PC without
#     the VC++ redistributable still runs it (Microsoft allows app-local
#     deployment of these DLLs).
#   - tauri.installer.conf.json adds the staged DLLs as resources. It is
#     only passed here, so `npm run tauri dev` doesn't need them to exist.
#
#   - WireGuard for Windows is downloaded here, checked, and shipped inside
#     the installer, which installs it on a PC that lacks it
#     (installer-hooks.nsh). The WebView2 setup is embedded the same way.
#
# Needs Rust (MSVC), the Visual Studio C++ Build Tools, Node, internet, and
# ~5 GB free on the drive holding target\. The target PC needs nothing
# beforehand: 64-bit Windows 10 or 11, and an administrator to approve setup.

$ErrorActionPreference = "Stop"
$desktop = Split-Path -Parent $PSScriptRoot
$repo = Split-Path -Parent $desktop
$tauri = Join-Path $desktop "src-tauri"
$stage = Join-Path $tauri "installer-dlls"

# To update: take the new name from https://download.wireguard.com/windows-client/
# and its Get-FileHash.
$wgUrl = "https://download.wireguard.com/windows-client/wireguard-amd64-1.1.1.msi"
$wgSha256 = "7BFED60AD61B785C914B38B61555A975488E1D3EC472DBFB2FCDF498FCA75242"

Write-Host "1/4 building the interface ..."
Push-Location $desktop
try {
    npm ci
    if ($LASTEXITCODE -ne 0) { throw "npm ci failed" }
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "npm run build failed" }
} finally { Pop-Location }

Write-Host "2/4 compiling the app (release) so ort places DirectML.dll in target\release ..."
Push-Location $repo
try {
    cargo build -p desktop --release
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
} finally { Pop-Location }

Write-Host "3/4 staging DLLs and WireGuard in $stage ..."
New-Item -ItemType Directory -Force $stage | Out-Null
Get-ChildItem $stage -File | Remove-Item -Force
$directml = Join-Path $repo "target\release\DirectML.dll"
if (-not (Test-Path $directml)) { throw "$directml not found after the build" }
Copy-Item $directml $stage
foreach ($dll in "msvcp140.dll", "msvcp140_1.dll", "vcruntime140.dll", "vcruntime140_1.dll") {
    $src = Join-Path $env:WINDIR "System32\$dll"
    if (Test-Path $src) { Copy-Item $src $stage } else { Write-Warning "$dll not found; the target PC will need the VC++ redistributable" }
}
$msi = Join-Path $stage "wireguard.msi"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -UseBasicParsing $wgUrl -OutFile $msi
if ((Get-FileHash $msi -Algorithm SHA256).Hash -ne $wgSha256) {
    Remove-Item $msi
    throw "the WireGuard download does not match the pinned SHA-256"
}
Get-ChildItem $stage | ForEach-Object { Write-Host "   $($_.Name)" }

Write-Host "4/4 building the installer ..."
Push-Location $desktop
try {
    npx tauri build --bundles nsis --config src-tauri/tauri.installer.conf.json
    if ($LASTEXITCODE -ne 0) { throw "tauri build failed" }
} finally { Pop-Location }

Get-ChildItem (Join-Path $repo "target\release\bundle\nsis") -Filter *.exe |
    ForEach-Object { Write-Host "installer: $($_.FullName) ($([math]::Round($_.Length / 1MB, 1)) MB)" }
