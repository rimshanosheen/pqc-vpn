<#
.SYNOPSIS
  Read-only health check of the team server (runs server/deploy/status.sh in WSL).
.EXAMPLE
  scripts\status.ps1
#>
param([string]$Ip = "168.144.73.113", [string]$SshUser = "member2")
$Repo = Split-Path -Parent $PSScriptRoot
$wslRepo = (& wsl.exe -e wslpath -a ($Repo -replace '\\', '/')).Trim()
& wsl.exe -e bash "$wslRepo/server/deploy/status.sh" $Ip $SshUser
exit $LASTEXITCODE
