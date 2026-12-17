<#
.SYNOPSIS
  Live checks for a demo audience. Changes nothing and prints no keys.
.DESCRIPTION
  Uses binaries that are already built, so build once beforehand:
      cargo test -p handshake-server --no-run
      cargo build -p handshake-server --bins
  Each handshake leaves a throwaway "never" row on the status page for about an hour.
#>
param([string]$Server = "188.166.56.32:51821")
$Repo = Split-Path -Parent $PSScriptRoot
$client = Join-Path $Repo "target\debug\test-client.exe"
$vkFile = Join-Path $Repo "server-vk.hex"
$script:fails = 0
function Show-Result([bool]$ok, [string]$text) {
    if ($ok) { Write-Host "  [PASS] $text" -ForegroundColor Green }
    else { Write-Host "  [FAIL] $text" -ForegroundColor Red; $script:fails++ }
}
# test-client prints a private key and PSK, so its output is never shown.
function Invoke-Handshake([string]$vk, [string]$algo) {
    $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    $out = & $client $Server $vk --algo $algo 2>&1 | Out-String
    $code = $LASTEXITCODE; $ErrorActionPreference = $old
    return @{ Ok = ($code -eq 0); Auth = ($out -match "AuthFailed|authentic|signature|did not verify") }
}
if (-not (Test-Path $client)) { Write-Host "Build first: cargo build -p handshake-server --bins"; exit 2 }

Write-Host "`n1. Real post-quantum handshakes with the live server" -ForegroundColor Cyan
foreach ($a in "512", "768", "1024") {
    $t = [Diagnostics.Stopwatch]::StartNew(); $r = Invoke-Handshake "@$vkFile" $a
    Show-Result $r.Ok ("ML-KEM-{0}: keys agreed in {1} ms, network included" -f $a, $t.ElapsedMilliseconds)
}

Write-Host "`n2. A server with the wrong identity must be refused" -ForegroundColor Cyan
$vk = (Get-Content $vkFile -Raw).Trim()
$last = $vk.Substring($vk.Length - 1); $flip = if ($last -eq "0") { "1" } else { "0" }
$bad = Join-Path $env:TEMP "qrypt-wrong-vk.hex"
[IO.File]::WriteAllText($bad, $vk.Substring(0, $vk.Length - 1) + $flip)
$r = Invoke-Handshake "@$bad" "1024"; Remove-Item $bad
Show-Result ((-not $r.Ok) -and $r.Auth) "one digit of the expected ML-DSA-65 key changed: connection refused"

Write-Host "`n3. Attack tests against the server code (on this computer)" -ForegroundColor Cyan
$tests = [ordered]@{
    "tampered_server_hello_fails_auth"                  = "message changed in transit is detected"
    "guarded_replayed_client_hello_is_refused"          = "recorded connection replayed: refused"
    "over_tcp_rekey_rejects_downgrade"                  = "forcing weaker encryption on a key change: refused"
    "guarded_rate_limit_refuses_after_the_burst"        = "connection flood: rate limited"
    "over_tcp_rekey_swaps_psk_without_removing_peer"    = "key changed without dropping the tunnel"
}
Push-Location $Repo
try {
    $ErrorActionPreference = "Continue"
    $out = cargo test --offline -p handshake-server --test handshake 2>&1 | Out-String
} finally { Pop-Location }
foreach ($t in $tests.Keys) { Show-Result ($out -match "test $t \.\.\. ok") $tests[$t] }

Write-Host ""
if ($script:fails) { Write-Host "$($script:fails) check(s) FAILED" -ForegroundColor Red; exit 1 }
Write-Host "All checks passed" -ForegroundColor Green
