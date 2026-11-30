# Pre-registration: THREAT false alarms on benign networks (Week 10, Member 3)

Written 2026-11-30, **before** any detector constant or scoring rule was
changed and **before** the held-out benign recordings below were opened.
Separate from `PREREGISTRATION.md` (that campaign is frozen and describes the
detector as it was; its traces are this study's "before" detector and are not
re-run). The sha256 of this file at freeze time goes in the commit message
that adds it; edits after freeze go in the deviations log at the end, never
in place.

## 1. Question

Teammates saw `THREAT = 1.000` on ordinary Wi-Fi, attributed to system-wide
TCP retransmits, while the policy stayed on ML-KEM-512. Phase 1 attribution
(`evaluation/analysis/attribute_threat.py`) found, on the only raw traces in
the repo (two Linux VM `threat` traces, 167 ticks, every tick reproduced):

- no high tick came from `retransmission` (max logged rate 5.3%);
- high ticks came from `exfiltration` (the injected 200 MB uploads: true
  positives) and `mitm_latency`. The `mitm_latency` hits are one timed-out
  ping fed to the layers as 1000 ms (`threat.rs` `UNREACHABLE_LATENCY_MS`)
  next to ordinary 50 ms readings, i.e. a "jitter" of ~950 ms from one lost
  ICMP echo;
- structurally: the combined score is the max of each layer's **raw** ratio
  score. The 2-consecutive-tick rules only gate the `anomalous` flag, which
  the policy never reads. Week 9's 0% false-positive floors
  (`tests/test_phase9.py`) measure that flag, not the score.

## 2. Outcome measures (fixed now)

Per benign session, with "elevated" as already defined in
`PREREGISTRATION.md` §4.3 (`THREAT ≥ 0.5`) and "onset" as there (first tick
of ≥ 3 consecutive elevated ticks):

- **B1** fraction of ticks elevated;
- **B2** fraction of ticks with `THREAT ≥ 0.99`;
- **B3** number of onsets per session-hour;
- **attribution**: the layer that set each elevated tick (`threat_source`).

Per attack recording:

- **A1** real nmap self-scan (`models/real_capture/raw/port_scan.pcap`):
  `port_scan` flag rate **and** fraction of ticks with that signature's
  score ≥ 0.5;
- **A2** real bulk upload (`bulk_upload.pcap`): same, for `exfiltration`;
- **A3** the VM `threat` traces' injected episodes (upload ticks with
  ≥ 2 MB/s up; scan ticks with ≥ 15 distinct ports): fraction of episodes
  with at least one elevated tick (an episode = maximal run of consecutive
  injected ticks).

## 3. Targets (pass/fail, fixed now)

On **every held-out benign session** (§4):

| | target |
|---|---|
| B1 elevated ticks | ≤ 1% |
| B2 ticks ≥ 0.99 | ≤ 0.5% |
| B3 onsets | 0 per session-hour |

Detection floors, all must hold after the change:

| | floor | source |
|---|---|---|
| A1 scan flag, scan score ≥ 0.5 | ≥ 95%, ≥ 95% | existing `test_phase9.py` floor (flag); score added |
| A2 upload flag, upload score ≥ 0.5 | ≥ 80%, ≥ 80% | same |
| A3 injected episodes caught | ≥ 90% of upload episodes, ≥ 90% of scan episodes | VM `threat` traces |

Plus the Week 9 benign flag floor (≤ 10% per signature on idle/browsing) and
every contract/parity test.

## 4. Data split (fixed now)

**Tuning set** (may be looked at while designing): Week 8 real captures
`idle.pcap`, `browsing.pcap` (Mac en0, per-flow pcap features); the two VM
`threat` traces (`evaluation/pilot/threat-pilot.jsonl`,
`evaluation/discarded/2026-11-30-traces-run1/threat-1.jsonl`); the five
contract scenarios.

**Held-out benign set** (not opened before this file is frozen):

1. `evaluation/benign/mac-wifi-warp-1.jsonl`: 30 min, this Mac, its real
   network with Cloudflare WARP on, detector-only recorder
   (`record_detector.rs`), started before this file was written;
2. the `idle` sessions of the other session's frozen campaign
   (`evaluation/raw/traces/idle-*.jsonl`) once complete: replayed only;
3. Soaem's raw tick JSONL, if provided; Members 1/2's if provided.

Held-out data the change fails on is reported as a failure, not moved into
the tuning set. Any later tuning after looking at held-out data is a
deviation and the touched session stops counting as held-out.

## 5. The change being tested (fixed now; constants frozen at these values)

1. **Unreachable probe is a missing reading, not a 1000 ms reading.** In
   `ThreatMonitor` (`core/src/session/threat.rs`), a `None` latency feeds the
   anomaly layers the last reachable reading (0.0 before any). The state
   vector's `LATENCY` still saturates to 1.0, unchanged. (Live wiring only:
   no Python counterpart, no contract change.)
2. **Persistence applies to the score, for the two noise-driven signatures
   only.** `retransmission` and `mitm_latency` contribute the **2nd-largest
   of their last 3 raw scores** (2-of-3): one tick alone can't raise THREAT,
   one quiet tick inside an attack doesn't drop it. `port_scan`,
   `exfiltration`, `dns_change`, Layer 1 and Layer 3 are unchanged (their
   benign score never reached 0.5 on the tuning set, and a real scan or a
   200 MB upload can be one tick long).
3. **Per-session adaptive retransmit threshold.** The `retransmission`
   threshold becomes `clip(median + 4 × 1.4826 × MAD, 0.25, 0.50)` over the
   last 60 raw rates (5 min); with fewer than 12 rates seen (1 min warm-up)
   it is the fixed 0.25 floor. The floor keeps today's sensitivity on clean
   networks; the 0.50 ceiling stops a slow attack from teaching the baseline
   that half its segments being resent is normal.

Not changed: every other constant, the reward, the policy.

## 6. Analysis

`attribute_threat.py` replays each trace through the Python reference
before and after (§5.1 is applied in the replay the same way it is in
`threat.rs`). Results are reported per session, per network, as a table:
before/after B1, B2, B3, the source of every old elevated tick, and A1–A3.
Failures are reported as failures.

## Deviations log

Frozen at 2026-11-30T07:22:14Z, sha256
`8d3ed7636d4125dc07957adbbc9d786da0320c3058dc85b59f83da1346c9abc7`
(this section excluded: the hash is of the file as it stood with
"(none yet)" here).

1. **07:3x UTC, held-out exposure, no tuning followed.** While checking that
   the `mac-wifi-warp-1` recorder was still running, two of its progress
   lines were seen: tick 72 "threat 1.00 source layer1" and tick 84 "threat
   0.19 source retransmission". No constant or rule was changed afterwards;
   the §5 values are the ones frozen above. Reported so a reader can weigh
   it.
2. **Contract scenario wording.** The scenario first written as "one lost
   ping does not raise the mitm score" was renamed before any run. One
   latency outlier stays in the 3-tick jitter window for 3 ticks, so 2-of-3
   persistence does *not* suppress it in the MitM signature. Lost pings are
   handled by §5.1 alone. A real (answered) single slow ping of ≥ 560 ms
   still saturates the MitM score. This is a property of the frozen design,
   stated here rather than fixed.
