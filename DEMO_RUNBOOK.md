# QryptVPN live demo runbook

How to run the end-to-end demo of the real system for the supervisor, and
what to do when something goes wrong. It covers the desktop app, the server,
the status page, full tunnel and threat detection.

The agent's own story (why ML-KEM-1024, the cryptoperiod agent, `demo.py`)
is in `PROJECT_BRIEFING.md`; run that part from there.

**Reference machine:** Member 2's Windows laptop, with WireGuard for Windows
and the installed QryptVPN app. **Server:** `168.144.73.113`. The handshake
is on 51821, the relay on 443, and the status page on `10.8.0.1:8080` (inside
the tunnel only).

## The day before (about 20 min)

| Check | Command or action | Expect |
|---|---|---|
| Server healthy | `scripts\status.ps1` | `STATUS: OK`: containers up, MSS clamp, wg0 MTU 1358, BBR, status page |
| Full end-to-end run | admin PowerShell: `powershell -ExecutionPolicy Bypass -File scripts\acceptance.ps1 -SkipTests` | `Verdict: PASS` (0 fail). The app connects over the relay, `qrypt0` comes up, ping gets 0% loss |
| Installed app is current | build `desktop\scripts\build-installer.ps1` from `main` and reinstall if `main` changed | Start menu → QryptVPN opens after UAC |
| Server runs `main` | `scripts\deploy.ps1` if `status.ps1` shows an old commit | the post-deploy check says `deploy OK` |
| Backup network | a phone hotspot ready | |

Don't run `acceptance.ps1 -RecoveryTest` or any load test on demo day. The
first drops every tunnel; the second loads the production server.

## The demo (about 10 min)

1. **Server first (30 s).** Run `scripts\status.ps1`.
   - **Say:** "This is the post-quantum handshake server on DigitalOcean.
     It's healthy and running commit X."
2. **Connect (1 min).** Open QryptVPN and click the big **Connect** button
   on Home. ("Send WireGuard over the TCP relay" in **Settings** is on by
   default; leave it on.)
   - **Say:** "The client does a hybrid X25519 + ML-KEM-1024 handshake and
     verifies the server's ML-DSA-65 signature against a pinned key. The
     result becomes WireGuard's preshared key."
   - **Point at:** the ML-KEM-1024 badge on Home, and the tunnel IP on the
     **Connection** tab.
   - **If Connect fails:** see "When things go wrong".
3. **The tunnel works (30 s).** Run `ping -n 5 10.8.0.1`. Replies come
   back at about 150–300 ms on campus Wi-Fi through the relay.
4. **The server's view (1–2 min).** In a browser, open
   **http://10.8.0.1:8080/**.
   - **Show:** this laptop's key `up`, the algorithm, live rx/tx, and the
     `handshake` → `tunnel_up` events.
   - **Say:** "This page is only reachable from inside the tunnel. It
     never shows session IDs, because with the public key that's what a
     rekey is matched on."
5. **Rotation (1 min).** The agent rotates the key every ~13 min (Member
   3's Week 12), so it may not happen live. To show a rekey on demand, in a
   second terminal run:
   ```powershell
   target\debug\test-client.exe 168.144.73.113:51821 "@server-vk.hex" --algo 768
   # then the "--rekey --session ... --wg-key ..." line it prints, with --algo 1024
   ```
   A `rekey` event with `escalated: true` appears on the status page.
   `test-client` prints a throwaway private key and PSK: **keep that
   terminal off the projector.**
   - **RL agent switch:** on Home, turn **RL agent** off. Key changes move to
     a fixed timer (every hour; **Settings → Rekey interval** offers 10, 15,
     30 or 60 min). Turn it back on and the agent decides again. Neither
     needs a reconnect; each applies on the next 5 s tick.
6. **Full tunnel (2 min).** Nothing to turn on: the app always routes all
   IPv4 traffic through the VPN.
   - `curl.exe https://ifconfig.me` prints `168.144.73.113`: the laptop's
     internet now leaves from the server.
   - `nslookup example.com` is answered by 1.1.1.1 through the tunnel.
   - Open one website.
   - **Say:** "Every IPv4 route goes into the tunnel except the server's
     own address, so the handshake and relay never go inside the tunnel
     they carry."
7. **A threat (1–2 min).** Run `python scripts\demo_portscan.py`, which
   scans 50 closed ports on our own server.
   - Within ~5 s the **Threats** tab gets a red dot and its score jumps, and
     the **Activity** tab logs `anomalous traffic`.
   - **Say:** "The detector flags it. The response spec says host threats are
     *shown*, not answered by changing the cryptography: the key is already
     ML-KEM-1024."
8. **Disconnect (30 s).** Click **Disconnect**. `Get-Service
   WireGuardTunnel*` shows nothing, and `curl.exe https://ifconfig.me`
   shows the normal IP again. About 3 min later the status page logs
   `tunnel_down`.

## When things go wrong

| Symptom | Cause | Fix |
|---|---|---|
| `connect failed: ... os error 10065` (unreachable host) | the campus Wi-Fi dropped for a moment | wait 10 s and Connect again |
| "already connected; disconnect first" while the app shows Disconnected, and there's no Disconnect button | app bug after a failed connect (reported to Member 1) | quit from the tray icon, reopen the app, Connect |
| A `ping.exe` window flashes every few seconds | app bug in the release build (reported to Member 1) | harmless; ignore it |
| THREAT 1.00 on the first tick of a full tunnel | the app's own DNS switch to 1.1.1.1 looks like a DNS change (reported) | it clears on the next tick |
| Full-tunnel pages slow | campus path to the server is lossy; the relay is one TCP stream | expected: about 4 s for YouTube's home page since BBR (was 26 s). The app always uses the full tunnel |
| Ping 10.8.0.1 times out after connecting | the relay turned off on a network that blocks WireGuard's UDP | turn on "Send WireGuard over the TCP relay" in Settings, reconnect |
| Campus network misbehaving | | switch to the phone hotspot; the relay works there too |
| App won't start, or WireGuard driver trouble | | fall back to the CLI, which runs the same connect loop, in an admin PowerShell: `cargo run -p desktop --example vertical_slice -- 24` |
| `status.ps1` shows a FAIL | | `scripts\deploy.ps1` (doesn't drop tunnels), then `status.ps1` again |

## Talking points, if asked

- **Why the relay?** eduroam and the mobile hotspot drop WireGuard's UDP and
  reset TCP streams that contain WireGuard packets. The relay disguises the
  stream as random bytes. That's camouflage, not security; WireGuard's own
  encryption still protects the traffic.
- **Mobile-ready?** `server/PROTOCOL.md` v1.1 specifies everything a new
  client needs: the handshake, the relay (with a test vector), the status
  API and a 9-step checklist. The server makes no assumption about the
  client platform.
- **Hardening found by testing:**
  - replay cache and rate limits (Week 7);
  - session log (Week 9);
  - load test fixes (Week 10);
  - BBR, after full tunnel crawled at 35 KB/s on eduroam;
  - an MSS clamp of 1200 and wg0 MTU 1358, after ML-KEM-1024 handshakes
    stalled on a campus path-MTU black hole (Week 12).
- **Deploy and CI:** one-command deploy and health check. GitHub Actions
  runs the Rust (Linux and Windows) and Python tests on every push.
