<#
.SYNOPSIS
  MVP acceptance run for QryptVPN on the reference Windows laptop.

.DESCRIPTION
  Builds the workspace, runs the test suites, then checks the MVP end to end
  against the team server and prints a PASS / FAIL / WARN / SKIP table:

    1  preflight        admin rights, WireGuard installed, server ports, SSH
    2  build            vertical_slice (the app's own connect loop) + test-client
    3  tests            vpn_core, desktop, handshake-server        (-SkipTests)
    4  server rekey     test-client handshake + RekeyRequest, no tunnel
    5  app session      vertical_slice connects via the relay, qrypt0 comes up,
                        ping 10.8.0.1 through it, clean teardown  [ADMIN]
    6  server log       the server's session log shows handshake + tunnel_up
                        for this laptop's key (and the rekey from step 4)
    7  recovery         restart wg0 on the server mid-session; the app must
                        recover on its own           [-RecoveryTest, ASKS FIRST]

  Steps marked [ADMIN] need an elevated PowerShell (WireGuard's tunnel service
  needs it). Without admin they are SKIPPED, not failed.

  The app's own rekeys are chosen by the RL policy, so a short run may not
  contain one. That is reported as WARN ("not observed"), and the server's
  rekey path is still proven by step 4.

  Step 7 restarts wg-quick@wg0 on the PRODUCTION server, which drops EVERY
  connected tunnel for ~2 minutes. It only runs with -RecoveryTest and after
  you type YES.

  Secrets: test-client prints a throwaway private key and PSK. The script keeps
  that output in memory and never prints or saves it.

.EXAMPLE
  # Elevated PowerShell, from the repo root:
  powershell -ExecutionPolicy Bypass -File scripts\acceptance.ps1

.EXAMPLE
  scripts\acceptance.ps1 -SkipTests -Ticks 24          # quicker re-run
  scripts\acceptance.ps1 -RecoveryTest -Ticks 72       # include step 7
#>
[CmdletBinding()]
param(
    [string]$Server = "168.144.73.113",
    [int]$HandshakePort = 51821,
    [int]$RelayPort = 443,
    [string]$SshTarget = "member2@168.144.73.113",
    # How SSH is run: "wsl" (ssh inside WSL; the team setup) or "native" (Windows OpenSSH).
    [ValidateSet("wsl", "native")][string]$SshVia = "wsl",
    [string]$SessionLog = "/var/lib/pqc-vpn/sessions.jsonl",
    # App ticks are ~5 s. 36 ticks = 3 min.
    [int]$Ticks = 36,
    [switch]$SkipBuild,
    [switch]$SkipTests,
    [switch]$RecoveryTest,
    # Seconds after CONNECTED at which step 7 restarts wg0.
    [int]$RecoveryAfterSec = 45
)

$ErrorActionPreference = "Stop"
$Repo = Split-Path -Parent $PSScriptRoot
Set-Location $Repo
$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$OutDir = Join-Path $Repo "target\acceptance\$Stamp"
New-Item -ItemType Directory -Force $OutDir | Out-Null
$Results = New-Object System.Collections.Generic.List[object]

function Add-Result([string]$Step, [string]$Result, [string]$Detail) {
    $Results.Add([pscustomobject]@{ Step = $Step; Result = $Result; Detail = $Detail })
    $color = @{ PASS = "Green"; FAIL = "Red"; WARN = "Yellow"; SKIP = "DarkGray" }[$Result]
    Write-Host ("  [{0}] {1}: {2}" -f $Result, $Step, $Detail) -ForegroundColor $color
}
function Section([string]$Title) { Write-Host "`n== $Title" -ForegroundColor Cyan }
function UnixMs { [int64]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) }

# Runs a bash script on the server over SSH and returns its stdout lines.
# The script goes over stdin from an LF-only temp file, so nothing in it is
# reinterpreted by PowerShell, wsl.exe or the remote login shell.
function Invoke-Server([string]$Script) {
    $tmp = Join-Path $OutDir ("remote-{0}.sh" -f [guid]::NewGuid().ToString("N").Substring(0, 8))
    [IO.File]::WriteAllText($tmp, ($Script -replace "`r", ""))
    try {
        if ($SshVia -eq "wsl") {
            $wslPath = (& wsl.exe -e wslpath -a ($tmp -replace '\\', '/')).Trim()
            $out = & wsl.exe -e bash -c "ssh -o BatchMode=yes -o ConnectTimeout=10 $SshTarget bash -s < '$wslPath'" 2>&1
        } else {
            $out = Get-Content -Raw $tmp | & ssh.exe -o BatchMode=yes -o ConnectTimeout=10 $SshTarget "bash -s" 2>&1
        }
        return @($out | ForEach-Object { "$_" })
    } finally {
        Remove-Item $tmp -ErrorAction SilentlyContinue
    }
}

# Session-log events since $SinceMs, optionally only for one peer key or session.
function Get-ServerEvents([int64]$SinceMs) {
    $py = @"
import json, sys
since = $SinceMs
for line in open("$SessionLog", encoding="utf-8"):
    try:
        r = json.loads(line)
    except ValueError:
        continue
    if int(r.get("ts_ms", 0)) >= since:
        print(json.dumps(r))
"@
    $lines = Invoke-Server "sudo -n python3 - <<'PYEOF'`n$py`nPYEOF`n"
    $events = foreach ($l in $lines) { if ($l.StartsWith("{")) { $l | ConvertFrom-Json } }
    return @($events)
}

function Run-Cargo([string]$Label, [string[]]$CargoArgs) {
    $log = Join-Path $OutDir ("{0}.log" -f ($Label -replace '[^a-z0-9]+', '-'))
    # Not -Wait: that also waits for every descendant, and MSVC's linker leaves
    # mspdbsrv.exe running after cargo exits, so -Wait never returns.
    $p = Start-Process -FilePath cargo -ArgumentList $CargoArgs -NoNewWindow -PassThru `
        -RedirectStandardOutput $log -RedirectStandardError "$log.err"
    $null = $p.Handle   # cache the handle, or ExitCode reads as $null afterwards
    $p.WaitForExit()
    $text = (Get-Content $log, "$log.err" -ErrorAction SilentlyContinue) -join "`n"
    return [pscustomobject]@{ Ok = ($p.ExitCode -eq 0); Text = $text; Log = $log }
}

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$WgExe = "C:\Program Files\WireGuard\wireguard.exe"
$ServiceName = 'WireGuardTunnel$qrypt0'

Write-Host "QryptVPN MVP acceptance  ($Stamp)  logs: $OutDir" -ForegroundColor Cyan
Write-Host ("commit {0}, server {1}" -f (git rev-parse --short HEAD), $Server)

# ---------------------------------------------------------------- 1 preflight
Section "1. Preflight"
if ($IsAdmin) { Add-Result "admin" "PASS" "elevated PowerShell" }
else { Add-Result "admin" "WARN" "not elevated: the app-session steps (5, 7) will be SKIPPED. Re-run as Administrator for the full check." }

if (Test-Path $WgExe) { Add-Result "wireguard" "PASS" $WgExe }
else { Add-Result "wireguard" "FAIL" "WireGuard for Windows not installed (https://www.wireguard.com/install/)" }

foreach ($port in @($HandshakePort, $RelayPort)) {
    $ok = Test-NetConnection $Server -Port $port -InformationLevel Quiet -WarningAction SilentlyContinue
    Add-Result "tcp $port" $(if ($ok) { "PASS" } else { "FAIL" }) $(if ($ok) { "$Server reachable" } else { "$Server`:$port unreachable" })
}

$sshOk = $false
try {
    $probe = Invoke-Server "sudo -n test -r $SessionLog && echo LOG_OK || echo LOG_UNREADABLE"
    if ($probe -contains "LOG_OK") { $sshOk = $true; Add-Result "ssh + log" "PASS" "$SshTarget, $SessionLog readable" }
    else { Add-Result "ssh + log" "FAIL" ("cannot read session log: " + ($probe -join " ")) }
} catch { Add-Result "ssh + log" "FAIL" "ssh failed: $_" }

# -------------------------------------------------------------------- 2 build
Section "2. Build"
$Slice = Join-Path $Repo "target\debug\examples\vertical_slice.exe"
$TestClient = Join-Path $Repo "target\debug\test-client.exe"
if ($SkipBuild) { Add-Result "build" "SKIP" "-SkipBuild" }
else {
    $b = Run-Cargo "build" @("build", "-q", "-p", "desktop", "--example", "vertical_slice", "-p", "handshake-server", "--bin", "test-client")
    Add-Result "build" $(if ($b.Ok) { "PASS" } else { "FAIL" }) $(if ($b.Ok) { "vertical_slice + test-client" } else { "see $($b.Log)" })
}
$Built = (Test-Path $Slice) -and (Test-Path $TestClient)
if (-not $Built) { Add-Result "binaries" "FAIL" "missing $Slice or $TestClient" }

# -------------------------------------------------------------------- 3 tests
Section "3. Test suites"
if ($SkipTests) { Add-Result "tests" "SKIP" "-SkipTests" }
else {
    foreach ($pkg in @("vpn_core", "desktop", "handshake-server")) {
        Write-Host "  running cargo test -p $pkg ..."
        $t = Run-Cargo "test-$pkg" @("test", "-p", $pkg)
        $passed = ([regex]::Matches($t.Text, "test result: ok\. (\d+) passed") | ForEach-Object { [int]$_.Groups[1].Value } | Measure-Object -Sum).Sum
        $failed = ([regex]::Matches($t.Text, "(\d+) failed") | ForEach-Object { [int]$_.Groups[1].Value } | Measure-Object -Sum).Sum
        if ($t.Ok) { Add-Result "test $pkg" "PASS" "$passed passed" }
        else { Add-Result "test $pkg" "FAIL" "$failed failed, see $($t.Log)" }
    }
}

# ------------------------------------------------------------- 4 server rekey
Section "4. Server handshake + rekey path (test-client, no tunnel)"
$RekeySession = $null
if (-not $Built) { Add-Result "server rekey" "SKIP" "binaries missing" }
else {
    $vk = "@" + (Join-Path $Repo "server-vk.hex")
    $h = & $TestClient "$Server`:$HandshakePort" $vk --algo 768 2>&1 | ForEach-Object { "$_" }
    $hsExit = $LASTEXITCODE
    $line = $h | Where-Object { $_ -match "--rekey --session [0-9a-f]{32} --wg-key \S+" } | Select-Object -First 1
    if ($hsExit -ne 0 -or -not ($line -match "--rekey --session ([0-9a-f]{32}) --wg-key (\S+)")) {
        Add-Result "handshake" "FAIL" "test-client handshake failed (exit $hsExit)"
    } else {
        $RekeySession = $Matches[1]; $wgKey = $Matches[2]
        Add-Result "handshake" "PASS" "ML-KEM-768 + ML-DSA-65, session $($RekeySession.Substring(0,8))..."
        $r = & $TestClient "$Server`:$HandshakePort" $vk --rekey --session $RekeySession --wg-key $wgKey --algo 1024 2>&1 | ForEach-Object { "$_" }
        $rekeyOk = $LASTEXITCODE -eq 0
        Add-Result "rekey" $(if ($rekeyOk) { "PASS" } else { "FAIL" }) $(if ($rekeyOk) { "RekeyRequest on the same session, escalated to ML-KEM-1024" } else { "rekey failed (exit $LASTEXITCODE)" })
        $wgKey = $null; $h = $null; $r = $null   # drop the throwaway secrets
    }
}

# -------------------------------------------------------------- 5 app session
Section "5. App session through the relay  [ADMIN]"
$ClientKey = $null
$AppStartMs = UnixMs
$SliceLog = Join-Path $OutDir "vertical_slice.log"
if (-not $IsAdmin) { Add-Result "app session" "SKIP" "needs an elevated PowerShell" }
elseif (-not $Built -or -not (Test-Path $WgExe)) { Add-Result "app session" "SKIP" "build or WireGuard missing" }
else {
    if ($RecoveryTest) {
        Write-Host "  Step 7 will run: it restarts wg-quick@wg0 on the PRODUCTION server $Server," -ForegroundColor Yellow
        Write-Host "  dropping EVERY connected tunnel (teammates included) for ~2 min." -ForegroundColor Yellow
        $answer = Read-Host "  Type YES to include it"
        if ($answer -cne "YES") { $RecoveryTest = $false; Write-Host "  recovery test not confirmed; skipping step 7" }
        elseif ($Ticks -lt 60) { $Ticks = 72; Write-Host "  recovery needs a longer run: ticks raised to $Ticks" }
    }
    $proc = Start-Process -FilePath $Slice -ArgumentList @("$Server`:$HandshakePort", "@server-vk.hex", "$Ticks") `
        -NoNewWindow -PassThru -RedirectStandardOutput $SliceLog -RedirectStandardError "$SliceLog.err"

    # Wait for CONNECTED (or an early exit).
    $deadline = (Get-Date).AddSeconds(90); $connected = $null
    while ((Get-Date) -lt $deadline -and -not $proc.HasExited) {
        $connected = Select-String -Path $SliceLog -Pattern "^CONNECTED" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($connected) { break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $connected) {
        if (-not $proc.HasExited) { $proc.Kill() }
        $err = (Get-Content "$SliceLog.err" -ErrorAction SilentlyContinue) -join " "
        Add-Result "connect" "FAIL" "no CONNECTED within 90 s. $err"
    } else {
        $keyLine = Select-String -Path $SliceLog -Pattern "client key (\S+)" | Select-Object -First 1
        $relayLine = Select-String -Path $SliceLog -Pattern "relay (\S+), client key" | Select-Object -First 1
        if ($keyLine) { $ClientKey = $keyLine.Matches[0].Groups[1].Value }
        $relayUsed = if ($relayLine) { $relayLine.Matches[0].Groups[1].Value } else { "?" }
        # Shorten the session id: with the public key it is what a RekeyRequest is
        # matched on (PROTOCOL.md 4.6), and this output gets pasted to teammates.
        $connDetail = ($connected.Line -replace '^CONNECTED\s+', '') -replace '(session [0-9a-f]{8})[0-9a-f]{24}', '$1...'
        Add-Result "connect" $(if ($relayUsed -ne "off") { "PASS" } else { "WARN" }) ("{0}; relay {1}; key {2}..." -f $connDetail, $relayUsed, "$ClientKey".Substring(0, [Math]::Min(8, "$ClientKey".Length)))

        $svc = Get-Service $ServiceName -ErrorAction SilentlyContinue
        Add-Result "qrypt0 service" $(if ($svc -and $svc.Status -eq "Running") { "PASS" } else { "FAIL" }) $(if ($svc) { "$ServiceName $($svc.Status)" } else { "$ServiceName not found" })

        # Ping through the tunnel for most of the session.
        $pingCount = [Math]::Max(10, [int]($Ticks * 5 * 0.6))
        $pingJob = Start-Job -ScriptBlock { param($n) ping.exe -n $n 10.8.0.1 } -ArgumentList $pingCount

        # Step 7: restart wg0 mid-session.
        $restartAt = $null
        if ($RecoveryTest) {
            Start-Sleep -Seconds $RecoveryAfterSec
            Write-Host "  restarting wg-quick@wg0 on the server..." -ForegroundColor Yellow
            $restartAt = UnixMs
            $rs = Invoke-Server "sudo -n systemctl restart wg-quick@wg0 && echo RESTARTED"
            if (-not ($rs -contains "RESTARTED")) { Add-Result "wg0 restart" "FAIL" ($rs -join " ") }
        }

        $proc.WaitForExit(($Ticks * 5 + 180) * 1000) | Out-Null
        if (-not $proc.HasExited) { $proc.Kill(); Add-Result "session ran" "FAIL" "did not stop after $Ticks ticks" }
        $ping = Receive-Job $pingJob -Wait -AutoRemoveJob
        $ping | Set-Content (Join-Path $OutDir "ping.log")

        $log = Get-Content $SliceLog
        $tickLines = @($log | Where-Object { $_ -match "^\s+tunnel (up|DOWN)" })
        $down = @($tickLines | Where-Object { $_ -match "tunnel DOWN" }).Count
        $rekeys = @($log | Where-Object { $_ -match "=> rekeyed at|=> renegotiated to" })
        $errors = @(Get-Content "$SliceLog.err" -ErrorAction SilentlyContinue | Where-Object { $_ -match "ERROR" })
        $stopped = $log -contains "stopped"

        if ($errors.Count) { Add-Result "session ran" "FAIL" ($errors -join " ") }
        elseif ($RecoveryTest) { Add-Result "session ran" "PASS" "$($tickLines.Count) ticks ($down with tunnel down, expected around the restart)" }
        else { Add-Result "session ran" $(if ($down -eq 0 -and $tickLines.Count -gt 0) { "PASS" } else { "FAIL" }) "$($tickLines.Count) ticks, $down with tunnel DOWN" }

        $sent = 0; $recv = 0
        $stat = $ping | Where-Object { $_ -match "Sent = \d+, Received = \d+" } | Select-Object -First 1
        if ($stat -match "Sent = (\d+), Received = (\d+)") { $sent = [int]$Matches[1]; $recv = [int]$Matches[2] }
        $avgLine = $ping | Where-Object { $_ -match "Average = \d+ms" } | Select-Object -First 1
        $avg = if ($avgLine -match "Average = (\d+)ms") { $Matches[1] } else { "?" }
        $lossPct = if ($sent) { [Math]::Round(100 * ($sent - $recv) / $sent, 1) } else { 100 }
        $pingResult = if ($recv -eq 0) { "FAIL" } elseif ($RecoveryTest -or $lossPct -le 5) { "PASS" } else { "WARN" }
        Add-Result "ping 10.8.0.1" $pingResult "$recv/$sent replies ($lossPct% loss), avg $avg ms"

        Add-Result "app rekey" $(if ($rekeys.Count) { "PASS" } else { "WARN" }) $(if ($rekeys.Count) { "$($rekeys.Count) key change(s): " + (($rekeys | ForEach-Object { ($_ -split '=>')[1].Trim() }) -join '; ') } else { "not observed: the RL policy chose to stay for $Ticks ticks (server rekey path proven in step 4)" })

        if ($RecoveryTest) {
            $rec = $log | Where-Object { $_ -match "tunnel was dead; re-keyed from scratch" } | Select-Object -First 1
            $lastTick = $tickLines | Select-Object -Last 1
            $ok = $rec -and ($lastTick -match "tunnel up")
            Add-Result "recovery" $(if ($ok) { "PASS" } else { "FAIL" }) $(if ($rec) { "recovered ($($rec.Trim() -replace '^->\s*',''))" + $(if ($lastTick -match 'tunnel up') { ", tunnel up at the end" } else { ", but tunnel DOWN at the end" }) } else { "no recovery seen after the wg0 restart" })
        }

        Start-Sleep -Seconds 3
        $svcAfter = Get-Service $ServiceName -ErrorAction SilentlyContinue
        Add-Result "teardown" $(if ($stopped -and -not $svcAfter) { "PASS" } else { "FAIL" }) $(if ($svcAfter) { "$ServiceName still present ($($svcAfter.Status))" } elseif (-not $stopped) { "session did not print 'stopped'" } else { "service removed, session stopped cleanly" })
    }
}
if (-not $RecoveryTest) { Add-Result "recovery" "SKIP" "optional: -RecoveryTest (restarts wg0 on the production server; asks first)" }

# ---------------------------------------------------------------- 6 server log
Section "6. Server session log"
if (-not $sshOk) { Add-Result "server log" "SKIP" "no SSH access to the log" }
else {
    $events = Get-ServerEvents ($AppStartMs - 120000)
    ($events | ForEach-Object { $_ | ConvertTo-Json -Compress }) | Set-Content (Join-Path $OutDir "server-events.jsonl")

    if ($RekeySession) {
        $mine = @($events | Where-Object { $_.session_id -eq $RekeySession })
        $kinds = ($mine | ForEach-Object { $_.event }) -join ", "
        $ok = ($mine.event -contains "handshake") -and ($mine.event -contains "rekey")
        Add-Result "log: test-client" $(if ($ok) { "PASS" } else { "FAIL" }) "events for session $($RekeySession.Substring(0,8))...: $kinds"
    }
    if ($ClientKey) {
        $app = @($events | Where-Object { $_.peer -eq $ClientKey -and [int64]$_.ts_ms -ge $AppStartMs - 5000 })
        $kinds = ($app | Group-Object event | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ", "
        foreach ($want in @("handshake", "tunnel_up")) {
            Add-Result "log: app $want" $(if ($app.event -contains $want) { "PASS" } else { "FAIL" }) $(if ($app.event -contains $want) { $kinds } else { "no '$want' for $($ClientKey.Substring(0,8))... ($kinds)" })
        }
        $appRekeys = @($app | Where-Object { $_.event -eq "rekey" }).Count
        Add-Result "log: app rekey" $(if ($appRekeys) { "PASS" } else { "WARN" }) $(if ($appRekeys) { "$appRekeys rekey event(s)" } else { "none in this run (policy-driven)" })
        $src = ($app | Where-Object { $_.event -eq "handshake" } | Select-Object -First 1).src
        # The PQC handshake always goes direct to 51821, so its src is just this
        # laptop's public IP; relay use is the "connect" row (the app's own report).
        if ($src) { Add-Result "log: handshake src" "PASS" "server saw the handshake from $src" }
        Write-Host "  note: tunnel_down is logged ~180 s after teardown (WireGuard's REJECT_AFTER_TIME), so it is not awaited here."
    } elseif ($IsAdmin) {
        Add-Result "log: app" "FAIL" "no client key from the app session"
    }
}

# -------------------------------------------------------------------- summary
Section "Summary"
$Results | Format-Table -AutoSize -Wrap | Out-String -Width 200 | Write-Host
$Results | ConvertTo-Json | Set-Content (Join-Path $OutDir "results.json")
$fails = @($Results | Where-Object Result -eq "FAIL").Count
$warns = @($Results | Where-Object Result -eq "WARN").Count
$skips = @($Results | Where-Object Result -eq "SKIP").Count
$verdict = if ($fails) { "FAIL" } elseif ($skips -and -not $IsAdmin) { "INCOMPLETE (not elevated)" } else { "PASS" }
Write-Host ("Verdict: {0}   ({1} fail, {2} warn, {3} skip)   logs: {4}" -f $verdict, $fails, $warns, $skips, $OutDir) `
    -ForegroundColor $(if ($fails) { "Red" } elseif ($verdict -eq "PASS") { "Green" } else { "Yellow" })
exit $(if ($fails) { 1 } else { 0 })
