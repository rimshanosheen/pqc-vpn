# THREAT false alarms, Week 11: results (Member 3)

Pre-registration: `evaluation/PREREGISTRATION_threat_fp_2.md` (frozen
2026-11-30T11:30:54Z, sha256 `39c8cbb0…`). Replay:
`evaluation/analysis/attribute_threat.py` ("before" = Week 10 detector
`397d973`, "after" = Week 11). Elevated = THREAT ≥ 0.5; onset = ≥ 3
consecutive elevated ticks. Targets: ≤ 1% elevated, ≤ 0.5% at ≥ 0.99, 0
onsets.

## Verdict so far

**On the tuning set, every benign Windows session meets every target and
every detection floor holds.** That is the data the change was designed
on, so it shows the four causes are removed, not that the targets hold on
new networks. The held-out verdict needs Member 2's Windows re-recording
(§ Held-out); the Mac held-out run is reported below.

## Tuning set: benign sessions

| Session (ticks) | Week 10: elevated / ≥0.99 / onsets/h | Week 10 sources | **Week 11** | Week 11 sources |
|---|---|---|---|---|
| Member 2, Jazz 4G hotspot (360) | 23.6% / 6.9% / 32.0 | mitm 36, retransmission 29, layer1 20 | **0.6% / 0.0% / 0** | exfiltration 2 (see note a) |
| Member 2, hotspot → eduroam (360) | 24.7% / 10.0% / 28.0 | retransmission 46, layer1 22, mitm 20, dns 1 | **0.3% / 0.3% / 0** | dns_change 1 (the network switch) |
| Member 3, Mac Wi-Fi + WARP (360) | 12.8% / 4.2% / 12.0 ¹ | retransmission, layer1 | 8.3% / 1.4% / 10.0 | retransmission 30 (see note b) |
| same, as the shipped macOS client sees it (no retransmit counter) | | | **0.0% / 0.0% / 0** | max THREAT 0.4 |

¹ Week 10's own replay (`THREAT_FP_RESULTS.md`); the trace was recorded on the pre-Week-10 detector.

a. Ticks 2-3: the replay stands tick 1's inputs in for the recorder's
   unlogged warm-up sample, which makes three one-way upload ticks (309,
   309, 435 KB/s) where the recorder saw two. Counted as a failure anyway.
b. The recorder's macOS stand-in (`nettop` re-tx bytes / bytes out) has no
   segment count in this v2 trace, so it is replayed ungated (worst case).
   The shipped client reads no retransmit counter on macOS. v3 recordings
   log an estimate (bytes / 1448).

The replay is the real client: the Week 10 detector reproduces the logged
THREAT on 791 of Member 2's 792 ticks exactly (`tests/test_phase10.py`).

## Tuning set: detection

| | Week 10 | Week 11 | floor |
|---|---|---|---|
| Member 2's 50-port scan (eduroam) | 1.0, credited to **retransmission** (port_scan 0.71) | **1.0, credited to port_scan** | caught on first tick |
| Member 2's 20 s upload (eduroam, ≤ 1.15 MB/s) | **not detected** (peak 0.29) | **elevated on 4 ticks** (37-40) | ≥ 1 tick |
| VM injected upload episodes (1-2 ticks each, many MB/s) | 18/18 | 18/18 | ≥ 90% |
| VM injected scan episodes | 7/7 | 7/7 | ≥ 90% |
| Real nmap scan / bulk upload pcaps (`test_phase9.py`) | pass | pass | as Week 10 |
| Non-injected ticks in the VM traces elevated | | 0 / 132 | |

## What was wrong, and what changed

| Cause (Member 2's finding) | Evidence | Change |
|---|---|---|
| Retransmission is small-denominator noise | 140 of 145 ticks at ≥ 0.25 are fractions with denominator ≤ 8 | No reading below 50 segments sent; `traffic.rs` reports the count |
| MitM on mobile is plain jitter | 4-6 consecutive 300-700 ms pings, up to ~25 s, 3 lost probes | Trimmed range over 5 ticks; must hold in 6 of 9 windows (~45 s); threshold fixed |
| Layer 1 saturates after warm-up | ~20 elevated ticks / 30 min from all three metrics; catches 3/24 ticks of a sustained +300 ms shift, 0/24 of a 20x flood | Capped at 0.4: "unusual", never "elevated" on its own |
| Upload invisible on slow links | Uplink ≤ 0.77 MB/s vs a 2 MB/s line | Second path: ≥ 256 KB/s, 3:1, 3 of 4 ticks; 2 MB/s burst path unchanged |
| Scan credited to retransmission | Fully failed scan capped at 0.714 | Failure score saturates at 100% failure |

Tried and rejected, with numbers, in the code comments: robust median/MAD
Layer 1 (70-103 elevated ticks, worse), log-space and change-point Layer 1,
a session-quantile MitM threshold (a persistent relay is learned within
~1 min), a single lowered exfiltration line (misses all 18 VM uploads or
fires on benign bursts).

## Held-out

1. **Member 2, Windows (primary): not recorded yet.** Needs the v3 recorder
   from this commit (`tcp_segments_sent` per tick), same protocol as their
   first run: 30 min hotspot, 30 min eduroam, then scan + upload.
2. **Member 3, Mac (secondary), 5 min** (shortened from 30, deviation 1):
   `evaluation/benign/mac-heldout-w11-5min.jsonl`, 60 ticks, v3 recorder.
   0 elevated ticks, max THREAT 0.353 (Layer 1, ready from tick 49), every
   other layer ≤ 0.022, retransmission 0 (median 5 segments per tick, so
   below the 50-segment minimum), 0 lost probes, CPU ≤ 0.56. The Week 11
   Python reference reproduces the live Rust client's logged THREAT on 56/60
   ticks; the other 4 differ by ≤ 0.004 (the unlogged warm-up sample). This
   shows the live client runs as designed. It is too short to count toward
   the per-hour targets.

## Still open

- `CONN_TYPE` reads "wired" on Windows (`Wi-Fi` has a hyphen;
  `classify_connection_type` looks for `wifi`). Member 1 is fixing it.
- The `0.85 × THREAT` reward change: Member 2 signed off conditional on a
  false-alarm fix. It needs a policy retrain; worth doing once the Windows
  held-out run confirms the fix.
