# THREAT false alarms, Week 11: results (Member 3)

Pre-registration: `evaluation/PREREGISTRATION_threat_fp_2.md` (frozen
2026-11-30T11:30:54Z, sha256 `39c8cbb0…`). Replay:
`evaluation/analysis/attribute_threat.py` ("before" = Week 10 detector
`397d973`, "after" = Week 11). Elevated = THREAT ≥ 0.5; onset = ≥ 3
consecutive elevated ticks. Targets: ≤ 1% elevated, ≤ 0.5% at ≥ 0.99, 0
onsets.

## Verdict

**Held out: met.** On Member 2's held-out Windows re-recording (recorded
after the freeze with the v3 recorder, and run through the frozen analysis
unchanged), both benign sessions meet every target and every detection
floor holds.
- **Benign:** 0 of 720 ticks elevated. The Week 10 detector, replayed on the
  same ticks, elevates 15.3% (eduroam) and 55.3% (hotspot).
- **Attacks:** the scan was caught on its first tick and the upload on its
  last.
- **The margins are thin; § Held-out lists them.**

The tuning-set results below show that the four causes are removed. The
held-out results show that the targets hold on new recordings from the
same laptop and networks.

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

1. **Member 2, Windows (primary): passes.**

   **Data:** `evaluation/raw/member2/*-heldout.jsonl` (commit `1fc6852`).
   The header is v3, every tick logs `tcp_segments_sent`, and the
   recordings started at 12:28:57Z, 12:59:22Z and 15:31:10Z. The freeze was
   11:30:54Z.

   **How it was replayed:** `attribute_threat.py`, per section 7. Two
   checks:
   - the replay at the frozen commit `35d8601` and at this branch's HEAD
     gave byte-identical JSON (the detector edits since then don't touch
     THREAT);
   - the extra columns come from `evaluation/analysis/heldout_w11_readout.py`
     (output in `evaluation/results/heldout_w11_readout.json`), which
     imports the frozen script and changes nothing.

   **A label to read carefully:** on v3 traces, `attribute_threat.py`'s
   "before (logged)" column is the live **Week 11** Rust client. The Week
   10 column below is the read-out's replay of `397d973`.

   | session (ticks) | Week 10 replay: elevated / ≥0.99 / onsets/h | **Week 11**: elevated / ≥0.99 / onsets/h | Week 11 max THREAT (layer) | Rust–Python parity |
   |---|---|---|---|---|
   | eduroam, 30 min (360) | 15.3% / 6.4% / 16 (retransmission 29, layer1 26) | **0.0% / 0.0% / 0** | 0.400 (layer1, at its cap) | 356/360 exact, max diff 0.036 ¹ |
   | Jazz 4G hotspot, 30 min (360) | 55.3% / 16.9% / 62 (mitm 98, retransmission 79, layer1 22) | **0.0% / 0.0% / 0** | **0.492 (mitm_latency)** | 360/360 exact |
   | targets | | ≤ 1% / ≤ 0.5% / 0 | | |

   ¹ Ticks 2–3 and 50–51: the replay's stand-in for the unlogged warm-up
   sample (note a), and Layer 1 becoming ready on that baseline. All are
   below 0.04.

   **Attack session:**

   | floor | result |
   |---|---|
   | scan elevated on its first tick, credited to `port_scan` | **met**: tick 12 (13:00:22, the scan's first tick), 41 ports / 40 failed, `port_scan` 0.952 |
   | upload elevated on ≥ 1 tick | **met**: ticks 38–40 (13:02:33–42), `exfiltration` 1.0 via the sustained path |
   | other 68 ticks | max THREAT 0.367 (tick 13, the scan's tail; tick 37, the upload building up), never elevated |

   **Weak points:**
   - **The hotspot margin is 0.008.** That session was poor (median
     latency 275 ms, 72/360 probes lost, a ~50 s outage), and
     `mitm_latency` reached 0.492: ≥ 0.45 on 5 ticks, ≥ 0.4 on 16. A
     somewhat worse 4G session could cross 0.5.
   - **The upload was caught late.** It started at 13:02:15 and was first
     elevated at 13:02:33, 18 s into a 20 s upload, so the floor (≥ 1
     tick) is met only near the end. A 10 s upload at this rate would be
     missed.
   - **One laptop, two networks, one hour.** 0/720 benign ticks bounds the
     per-tick false-alarm rate below about 0.4% (95%, rule of three) only
     if ticks were independent. They aren't: consecutive ticks are
     correlated, so the true bound is wider.
   - **Member 2's own read-out agrees** (README, `1fc6852`). The numbers
     above come from this independent replay, not from that read-out.

   Nothing was tuned on these sessions. The detector is unchanged.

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

- `CONN_TYPE` on Windows: Member 1's fix (`0613a9c`, on `member1/main`)
  is reported working on Member 2's laptop (`WifiOrUnknown` on Wi-Fi).
  - Member 2's open note: the VirtualBox host-only adapter is named plain
    `Ethernet`, so the name filter misses it.
  - The v3 recorder writes `state[4] = 0.0` as a constant, so these traces
    can't test it.
- The `0.85 × THREAT` reward change: Member 2 signed off conditional on a
  false-alarm fix. It needs a policy retrain; the Windows held-out run now
  confirms the fix. Per Week 11 step 0c, though, retraining the KEM policy
  has no headroom (`evaluation/STEP0C_HEADROOM.md`).
