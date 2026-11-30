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
# Needs ~3 GB free on the drive holding target\. Not needed on the target
# PC: WireGuard for Windows must be installed there (the app links to it
# if missing).

$ErrorActionPreference = "Stop"
$desktop = Split-Path -Parent $PSScriptRoot
$repo = Split-Path -Parent $desktop
$tauri = Join-Path $desktop "src-tauri"
$stage = Join-Path $tauri "installer-dlls"

Write-Host "1/3 compiling the app (release) so ort places DirectML.dll in target\release ..."
Push-Location $repo
try {
    cargo build -p desktop --release
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
} finally { Pop-Location }

Write-Host "2/3 staging DLLs in $stage ..."
New-Item -ItemType Directory -Force $stage | Out-Null
Get-ChildItem $stage -File | Remove-Item -Force
$directml = Join-Path $repo "target\release\DirectML.dll"
if (-not (Test-Path $directml)) { throw "$directml not found after the build" }
Copy-Item $directml $stage
foreach ($dll in "msvcp140.dll", "msvcp140_1.dll", "vcruntime140.dll", "vcruntime140_1.dll") {
    $src = Join-Path $env:WINDIR "System32\$dll"
    if (Test-Path $src) { Copy-Item $src $stage } else { Write-Warning "$dll not found; the target PC will need the VC++ redistributable" }
}
Get-ChildItem $stage | ForEach-Object { Write-Host "   $($_.Name)" }

Write-Host "3/3 building the installer ..."
Push-Location $desktop
try {
    npx tauri build --bundles nsis --config src-tauri/tauri.installer.conf.json
    if ($LASTEXITCODE -ne 0) { throw "tauri build failed" }
} finally { Pop-Location }

Get-ChildItem (Join-Path $repo "target\release\bundle\nsis") -Filter *.exe |
    ForEach-Object { Write-Host "installer: $($_.FullName) ($([math]::Round($_.Length / 1MB, 1)) MB)" }
