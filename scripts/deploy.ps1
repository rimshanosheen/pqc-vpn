<#
.SYNOPSIS
  One-command redeploy of the handshake server + wg-relay to the team droplet.

.DESCRIPTION
  Runs server/deploy/deploy-docker.sh inside WSL (where the team's SSH key
  lives). It ships the current working tree, rebuilds the Docker image on the
  droplet, recreates the containers, and checks they came back (ports up, the
  running image is this commit, a fresh server_start in the session log).

  What a redeploy does NOT do: restart wg0 or drop connected WireGuard tunnels.
  Only handshakes in flight during the ~seconds-long container swap fail, and
  clients retry them.

  By default it refuses to deploy uncommitted changes, so the commit recorded
  on the server is the code that is running. -AllowDirty overrides that and
  records the commit as "<sha>-dirty".

.EXAMPLE
  scripts\deploy.ps1
  scripts\deploy.ps1 -AllowDirty
#>
[CmdletBinding()]
param(
    [string]$Ip = "168.144.73.113",
    [string]$SshUser = "member2",
    [switch]$AllowDirty
)
$ErrorActionPreference = "Stop"
$Repo = Split-Path -Parent $PSScriptRoot
Set-Location $Repo

$commit = (git rev-parse --short HEAD).Trim()
$dirty = git status --porcelain
if ($dirty) {
    if (-not $AllowDirty) {
        Write-Host "Uncommitted changes; commit them first or pass -AllowDirty:" -ForegroundColor Yellow
        $dirty | Select-Object -First 15 | ForEach-Object { Write-Host "  $_" }
        exit 1
    }
    $commit = "$commit-dirty"
}

$wslRepo = (& wsl.exe -e wslpath -a ($Repo -replace '\\', '/')).Trim()
Write-Host "Deploying $commit to $SshUser@$Ip ..." -ForegroundColor Cyan
& wsl.exe -e env "GIT_COMMIT=$commit" bash "$wslRepo/server/deploy/deploy-docker.sh" $Ip $SshUser
if ($LASTEXITCODE -ne 0) {
    Write-Host "Deploy FAILED (exit $LASTEXITCODE)" -ForegroundColor Red
    exit $LASTEXITCODE
}
Write-Host "Deploy finished: $commit is live. End-to-end check: scripts\acceptance.ps1" -ForegroundColor Green
