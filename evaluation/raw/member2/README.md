# Member 2 detector traces (Windows, 2026-11-30)

Recorded with `desktop/src-tauri/examples/record_detector.rs` (Member 3's
detector-only recorder; no tunnel, no admin) on Member 2's Windows 11 laptop,
`main` at `c44f983`. The laptop's adapters are `Wi-Fi` plus two virtual
`…Ethernet` adapters (WSL, VirtualBox), so `CONN_TYPE` reads 0.0 ("wired")
throughout. That is the `classify_connection_type` bug: Windows' `Wi-Fi`
isn't matched.

**Network note.** Both runs were *started* on a Jazz 4G mobile hotspot, and
the files' internal `label` still says `win-jazz-hotspot-…`. But the laptop
fell back to **university eduroam at 08:55:40 UTC** (tick 56 of the first run)
when the phone left. The per-tick `dns_server` shows it: `10.241.199.69`
(hotspot) → `10.250.64.73` (eduroam). The one `dns_change` alarm is that
switch. The files are renamed to say what they really contain.

## `win-hotspot-then-eduroam-benign.jsonl` — 30 min, normal use, nothing injected

08:51:05–09:21:00 UTC, 360 ticks. Light browsing only. Layer 1 became ready
at tick 48 (~4 min).

| segment (pre-registered definitions) | ticks | elevated (≥ 0.5) | ≥ 0.99 | onsets/h | elevated ticks from |
|---|---|---|---|---|---|
| Jazz hotspot, 08:51–08:55 (Layer 1 mostly warming; too short to use) | 55 | 36.4% | 14.5% | 39.3 | retransmission 10, mitm_latency 9, layer1 1 |
| **eduroam, 08:55–09:21** | **305** | **22.6%** | **9.2%** | **26.0** | retransmission 36, layer1 21, mitm_latency 11, dns_change 1 (the switch) |
| targets | | ≤ 1% | ≤ 0.5% | 0 | |

## `win-eduroam-attacks.jsonl` — 6 min on eduroam, two self-targeted attacks

09:22:13–09:28:08 UTC, 72 ticks. Both attacks targeted only the team's own
droplet (168.144.73.113).

| window (UTC) | what | result |
|---|---|---|
| 09:23:07–09:23:20 | **port scan**: 50 non-blocking TCP connects to ufw-dropped ports 20000–20049, held 12 s | **detected at the first tick (09:23:08)**: `distinct_ports` 50, `failed_connections` 50, `port_scan` layer 0.71. The tick's THREAT (1.0) was attributed to `retransmission`, because the scan's SYN retries also raise the system-wide retransmit rate |
| 09:25:00–09:25:20 | **upload** ("exfiltration"): 20 s at full speed to a temporary discard listener (6.2 MB, 2.5 Mbit/s average; sysinfo peak 1.15 MB/s) | **not detected**: `exfiltration` peaked at 0.29. The rule needs ≥ 2.0 MB/s (16 Mbit/s) upload; this eduroam uplink measured 6.1 Mbit/s at best (0.77 MB/s in an 8 s probe at 09:21:46), so it can't fire here at any upload size |
| before / between / after | no attack | retransmission false alarms continued: elevated 0/10 before, 6/11 between, 7/31 after |

## `win-jazz-hotspot-benign.jsonl` — 30 min on the Jazz 4G hotspot, normal use, nothing injected

10:31:02–11:00:57 UTC, 360 ticks. The laptop was checked to be on the
hotspot before starting (SSID `$`, DNS `10.241.199.69`), and `dns_server` is
`10.241.199.69` on every tick, so the whole run was on the hotspot. Light
browsing only.

| (pre-registered definitions) | **Jazz hotspot** | eduroam (above) | Member 3's Mac, Wi-Fi + WARP | target |
|---|---|---|---|---|
| elevated (THREAT ≥ 0.5) | **23.6%** | 22.6% | 12.8% | ≤ 1% |
| ≥ 0.99 | **6.9%** | 9.2% | 4.2% | ≤ 0.5% |
| onsets/h | **32.0** | 26.0 | 12.0 | 0 |
| elevated ticks from | mitm_latency 36, retransmission 29, layer1 20 | retransmission 36, layer1 21, mitm_latency 11 | retransmission, layer1 | |

## What the traces say about the causes

| | Jazz hotspot | eduroam |
|---|---|---|
| probe latency p50 / p95 / max (ms) | 85 / 396 / 742 | 61 / 126 / 682 |
| latency stdev (ms) | 113 | 72 |
| lost probes | 3 / 360 | 9 / 305 |
| retransmit rate p50 / p95 | 0.000 / 0.667 | 0.000 / 0.500 |
| ticks with retransmit rate ≥ 0.25 | 59 | 52 |

- **`mitm_latency`: ordinary mobile jitter.** Hotspot latency has a p95 of
  396 ms and a stdev of 113 ms. Only 3 probes were lost, so this is jitter
  itself, not the lost-probe case the Week 10 fix removed.
- **`retransmission`: small-denominator noise.** Every tick at ≥ 0.25 has an
  exact small-fraction rate: 1/2 (16 ticks hotspot / 17 eduroam), 1 (13/12),
  1/4 (9/9), 1/3 (8/12), 2/3 (5/5)… On a mostly idle laptop a 5 s tick sends
  a handful of TCP segments, so one retransmitted segment reads as 25–100%.
  The rate measures how few segments were sent, not network trouble. A
  minimum sample size (e.g. ignore ticks with < ~50 segments sent), or a
  confidence-bound estimate in place of the raw ratio, would remove this
  class. Counting it needs the per-tick segment totals, which the trace
  doesn't record. The recorder could add them.
- **`layer1`** keeps saturating after its ~4 min warm-up on both networks (20
  and 21 ticks), as Member 3's results predicted.

---

# Held-out re-recording, Week 11 detector (2026-11-30, `main` at `d12582f`)

These are the §4.1 held-out sessions of
`evaluation/PREREGISTRATION_threat_fp_2.md`. They were recorded after that
file was frozen, with the v3 recorder (`tcp_segments_sent` logged per tick).
Same laptop and procedure as above. Each network was checked by SSID and DNS
before starting, and `dns_server` is constant within each file. Nothing was
tuned on them.

| file | network | window (UTC) | ticks |
|---|---|---|---|
| `win-eduroam-benign-heldout.jsonl` | eduroam (DNS `10.250.64.73`) | 12:29:04–12:58:58 | 360 |
| `win-eduroam-attacks-heldout.jsonl` | eduroam | 12:59:28–13:05:22 | 72 |
| `win-jazz-hotspot-benign-heldout.jsonl` | Jazz 4G hotspot (DNS `10.241.199.69`) | 15:31:17–16:01:12 | 360 |

## Benign: both pass

| (pre-registered definitions) | **eduroam** | **Jazz hotspot** | target |
|---|---|---|---|
| elevated (THREAT ≥ 0.5) | **0.0%** (0/360) | **0.0%** (0/360) | ≤ 1% |
| ≥ 0.99 | 0.0% | 0.0% | ≤ 0.5% |
| onsets/h | 0 | 0 | 0 |
| max THREAT | 0.40 (`layer1`, at its cap) | **0.49** (`mitm_latency`) | |
| Week 10 detector, same networks | 22.6% | 23.6% | |

**The hotspot margin is thin.** This hotspot session was much worse than the
tuning one:
- latency p50 / p95 / max: 275 / 618 / 743 ms (tuning: 85 / 396 / 742);
- stdev 152 ms;
- **72/360 probes lost**, including a 10-tick (~50 s) outage at ~15:54.

`mitm_latency` sat at 0.492 through that outage. It was ≥ 0.4 on 8 ticks and
≥ 0.3 on 36. It passes, but a slightly worse 4G session could cross 0.5.

## Attacks: both caught, correctly attributed

| window (UTC) | what | result |
|---|---|---|
| 13:00:22–13:00:35 | port scan, 50 ufw-dropped ports (20000–20049) on the team droplet, held 12 s | **elevated on its first tick (13:00:22), credited to `port_scan` (0.95)**: 41 distinct ports, 40 failed in that tick |
| 13:02:15–13:02:35 | upload, 20 s to a temporary discard listener on the droplet (9.1 MB, 0.45 MB/s) | **elevated from 13:02:33 (3 ticks), credited to `exfiltration` (1.00)** via the new sustained path. The 2 MB/s burst rule alone could not fire |
| the other 62 ticks | no attack | max THREAT 0.07, never elevated |

The sink port (50555/tcp) was opened only for this run and closed by its
own 15-min timeout. Verified afterwards: no ufw rule, no listener.

## Notes for the team

- **CONN_TYPE.** The recorder writes `state[4] = 0.0` as a constant
  (`record_detector.rs`), so these traces say nothing about connection type.
  Checked directly instead: `SysinfoDeviceState::connection_type()` on this
  laptop on Wi-Fi returns `WifiOrUnknown` (was `Wired` before Member 1's
  fix).
  - The VirtualBox host-only adapter here is named plain `Ethernet`, so the
    name-based virtual filter does not skip it. Wi-Fi wins only because it
    carries more traffic.
  - Checking the adapter description (`VirtualBox Host-Only…`) would make
    this robust.
