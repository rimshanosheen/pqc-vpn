# QryptVPN on macOS

Apple Silicon Macs (M1 or later), macOS 11 or later. Nothing else needs to be
installed: no Homebrew, no WireGuard app. The DMG carries its own
userspace WireGuard (`wireguard-go`).

## Install

1. Open `QryptVPN_<version>_aarch64.dmg` and drag **QryptVPN** onto
   **Applications**. Install it in `/Applications`: the app starts a helper
   as root from its own bundle, so it should live where only an administrator
   can modify it.
2. **First launch only (Gatekeeper).** The app is signed ad hoc, not with an
   Apple Developer ID, so it is not notarized and macOS blocks the first
   launch of a downloaded copy ("Apple could not verify…"). Either:
   - open it once, click **Done**, then go to **System Settings → Privacy &
     Security**, scroll to *"QryptVPN" was blocked…* and click **Open
     Anyway** (macOS 15+; on macOS 11–14 right-click the app → **Open**), or
   - in Terminal: `xattr -dr com.apple.quarantine /Applications/QryptVPN.app`

   After that it opens normally.

## Connect

Click **Connect**. On the first connect of each app run, macOS asks for an
administrator password ("QryptVPN needs an administrator password to create
its VPN interface"). That starts the tunnel helper. Disconnect and
reconnect without quitting don't ask again.

What happens, and what is left behind afterwards (nothing):

| | |
|---|---|
| interface | a `utunN` created by the bundled `wireguard-go`, MTU 1358 |
| routes | split tunnel: `10.8.0.0/24`; full tunnel: all IPv4 except the server's own address, each prefix on the utun |
| DNS (full tunnel only) | every network service is pointed at 1.1.1.1 / 1.0.0.1; the old settings are saved to `/Library/Application Support/QryptVPN/dns-backup.json` and restored on disconnect |
| on Disconnect / Quit / crash / force-quit | the helper stops `wireguard-go` (the utun and its routes go with it) and restores DNS |
| helper log | `/Library/Logs/QryptVPN-helper.log` |

If the helper itself is killed outright, the next connect cleans up what it
left (a stray `wireguard-go`, saved DNS settings).

## Build the DMG

```bash
bash desktop/scripts/build-macos-dmg.sh
```

Needs Xcode command line tools, Rust, Go ≥ 1.23 and Node. CI builds the same
DMG on request (**Actions → CI → Run workflow**; `macOS - desktop tests (DMG on request)` job, artifact
`QryptVPN-macos-arm64`).

## Known limits

- **Apple Silicon only.** ONNX Runtime (the RL policy) has no prebuilt Intel
  macOS library for the pinned `ort` version.
- **Not notarized.** `spctl -a -vv QryptVPN.app` says `rejected` on every
  copy. Passing it needs an Apple Developer ID ($99/year) and notarization.
- **IPv6 is not tunnelled** (the server's tunnel is IPv4-only), and macOS
  has no kill switch yet. On an IPv6-capable network, IPv6 traffic bypasses a full tunnel.
- **Network changes.** Switching Wi-Fi networks while connected doesn't
  re-apply DNS to a newly enabled network service (`wg-quick`'s macOS monitor
  does this; ours doesn't yet). Disconnect and reconnect after a change.
- **Traffic signals.** `traffic.rs` reads the TCP table, retransmits and DNS
  server on Windows and Linux only. On macOS, anomaly Layer 2 gets the
  `sysinfo` byte and packet counters but no connection, retransmit or DNS
  readings, so port-scan detection sees nothing on a Mac.
