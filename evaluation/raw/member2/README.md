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
