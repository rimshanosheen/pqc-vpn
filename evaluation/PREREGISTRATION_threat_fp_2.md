# Pre-registration 2: THREAT false alarms, Week 11 detector (Member 3)

Written 2026-11-30, after the design below was built and tuned, and
**before** any of the held-out recordings in §4 exist. Follows
`PREREGISTRATION_threat_fp.md` (Week 10), whose change failed its benign
targets (`THREAT_FP_RESULTS.md`). The sha256 of this file at freeze time is
in the deviations log; edits after freeze go there, never in place.

## 1. What is different from Week 10's pre-registration

Week 10 froze its constants before looking at held-out data. This one
cannot: every recording that exists was used to design the change (§3).
What is frozen now is the design and its constants; the claim that it meets
the targets rests only on recordings made after this file (§4). Results on
the tuning set are reported separately and labelled as such.

## 2. Question

Member 2 ran `record_detector.rs` on a Windows 11 laptop (Jazz 4G hotspot,
university eduroam; `evaluation/raw/member2/`). On the Week 10 detector
THREAT was elevated on 23.6% / 22.6% of benign ticks (26-32 onsets/h), from
retransmission, MitM and Layer 1; their 50-port scan was credited to
retransmission; their 20 s upload was not detected. Does the Week 11
detector meet the Week 10 benign targets on networks it was not tuned on,
without losing any detection floor?

## 3. Tuning set (looked at; results on it are not evidence)

- `evaluation/raw/member2/win-jazz-hotspot-benign.jsonl`,
  `win-hotspot-then-eduroam-benign.jsonl`, `win-eduroam-attacks.jsonl`
- `evaluation/benign/mac-wifi-warp-1.jsonl` (Week 10's held-out; now seen)
- the VM `threat` traces (`evaluation/pilot/threat-pilot.jsonl`,
  `evaluation/discarded/2026-11-30-traces-run1/threat-1.jsonl`)
- Week 8 real captures (`models/real_capture/raw/*.pcap`, via
  `tests/test_phase9.py`), the contract scenarios.

## 4. Held-out set (none of it exists at freeze time)

1. **Member 2, Windows, re-recorded with the Week 11 recorder** (header
   `v: 3`, logs `tcp_segments_sent` per tick): 30 min benign on the Jazz 4G
   hotspot, 30 min benign on eduroam, then the same scan (50 ports) and
   upload (20 s) against the team droplet. Primary evidence: the only
   held-out data on the platform (Windows segment counters) and networks
   the false alarms came from.
2. **Member 3, this Mac**, a 30-min benign `record_detector --macos-retx`
   run started after this file was frozen. Its retransmit input is the
   `nettop` byte stand-in (segments estimated as bytes / 1448); the shipped
   client reads no retransmit counter on macOS. Secondary evidence.
3. Any other teammate's v3 recording, if provided.

A held-out session the change fails is reported as a failure, not moved
into the tuning set. Tuning after seeing one is a deviation, and that
session stops counting as held-out.

## 5. The change (constants frozen at these values)

Python `client/rl_agent/anomaly_detector.py` is the source of truth; Rust
`core/src/anomaly/mod.rs` is parity-pinned to it by
`contracts/anomaly_vectors.json`.

1. **Retransmission needs a sample.** `RETRANS_MIN_SEGMENTS = 50`: a tick
   that sent fewer TCP segments has no retransmit reading (score 0, streak
   broken, kept out of the adaptive baseline). `traffic.rs` now reports the
   segment count with the rate (`TrafficSample::tcp_segments_sent`); `None`
   (no counter) takes the rate at face value as before.
2. **Port-scan failure score saturates at 100% failure**
   (`ceiling = 1 / PORT_SCAN_FAILURE_RATIO`), so a fully failed scan scores
   1.0 instead of at most 0.714.
3. **MitM jitter is robust and must last.** Jitter = 2nd-largest minus
   2nd-smallest latency over `MITM_WINDOW_TICKS = 5`; the score counts when
   elevated in `MITM_PERSIST_K = 6` of the last `MITM_PERSIST_WINDOW = 9`
   windows (~45 s). The 280 ms threshold is unchanged and fixed (no
   learning baseline, so a persistent relay can't be learned as normal).
4. **Exfiltration gets a sustained path.** The Week 10 burst path is
   unchanged (>= 2 MB/s and >= 3:1, per tick). Added: >= 256 KB/s and
   >= 3:1 in `EXFIL_PERSIST_K = 3` of the last `EXFIL_PERSIST_WINDOW = 4`
   ticks (flag after `EXFIL_SUSTAINED_TICKS = 3` consecutive). Score = the
   larger.
5. **Layer 1 is capped below "elevated".** Its score is scaled into
   `[0, LAYER1_MAX_SCORE = 0.4]`; the Z-score itself is the Week 10 one.

Not changed: CPU gates, Layer 3, the DNS signature, the reward, the policy.

### Why each, in one line (full measurements in the code comments)

1. Every Windows tick with rate >= 0.25 was an exact small fraction
   (1/1, 1/2, 1/3, 1/4...): reduced denominators <= 8 on 140 of 145.
2. Member 2's scan: 50/50 failed, scored 0.71, credited to retransmission.
3. The hotspot's ordinary congestion episodes: 4-6 consecutive 300-700 ms
   pings, up to ~25 s. Any 3-tick max-min rule fires on them.
4. Eduroam uplink <= 0.77 MB/s; benign one-way bursts last <= 2 ticks
   (up to 0.99 MB/s); the VM's injected uploads last 1-2 ticks at many
   MB/s. Lowering the one line fails one way or the other.
5. Injected into the recordings, a sustained +300 ms latency shift
   reached 0.5 on 3 of 24 ticks and a 20x packet-rate flood on 0 of 24,
   while bursts saturated it ~20 times per 30 min. Robust (median/MAD),
   log-space and change-point variants were measured: no better, or
   firing as often on benign shifts (network switch, a download).

## 6. Outcome measures and targets (unchanged from Week 10)

Per held-out benign session (elevated = THREAT >= 0.5; onset = first tick
of >= 3 consecutive elevated):

| | target |
|---|---|
| B1 elevated ticks | <= 1% |
| B2 ticks >= 0.99 | <= 0.5% |
| B3 onsets | 0 per session-hour |

Detection floors, all must hold:

| | floor |
|---|---|
| real nmap self-scan / real bulk upload (`test_phase9.py`) | as Week 10 |
| VM injected upload / scan episodes caught | >= 90% / >= 90% |
| Member 2's held-out scan | elevated on its first tick, credited to `port_scan` |
| Member 2's held-out upload | elevated on >= 1 tick |

## 7. Analysis

`evaluation/analysis/attribute_threat.py` (Week 10's replay, now with
`--before`, default the Week 10 detector `397d973`) replays each held-out
trace through the Week 10 and Week 11 detectors. v3 traces carry
`tcp_segments_sent`, so nothing is inferred. Reported per session: before
and after B1-B3, the source of every elevated tick, and the floors.

## 8. Known limits, stated now

- MitM on the hotspot peaked at 0.46 (ticks 105-111): under 0.5, but close.
- A real DNS-server change (switching networks) still scores 1.0 for one
  tick. One tick is not an onset; it is 0.3% of a 30-min session.
- With Layer 2 gated off (CPU >= 0.7) and no Layer 3 packets, THREAT is
  at most 0.4.
- Volume heuristics can't tell intent: a benign one-way upload >= 256 KB/s
  lasting >= 15 s (cloud backup, video upload) reads as exfiltration.

## Deviations log

Frozen at 2026-11-30T11:30:54Z, sha256
`39c8cbb06fb6298c6df64ac1b483d7ef7859141d89dd4f8b719a1c044e8328ca`
(of this file with "(none yet)" here).

1. **11:33 UTC, §4.2 shortened.** The 30-min Mac run was stopped at tick
   ~27 on the team's request and replaced by a 5-min run
   (`evaluation/benign/mac-heldout-w11-5min.jsonl`, 60 ticks); the stopped
   partial file is kept, unopened, in
   `evaluation/discarded/2026-11-30-mac-heldout-w11-stopped/`. Five minutes
   checks that the live v3 client runs as designed; it is too short for the
   per-hour onset target and gives Layer 1 only 12 ready ticks. No constant
   was changed.

2. **2026-11-30, combined `anomalous` flag redefined (no effect on any
   outcome measure).** The combiner's flag, which drives only the
   dashboard badge and event log, is now `THREAT >= 0.5` instead of "any
   ready layer flagged" (`ANOMALOUS_THREAT_THRESHOLD`,
   `contracts/DECISIONS.md`). B1-B3 and the detection floors are defined on
   THREAT, which is unchanged tick for tick; no constant in section 5 changed.
   Prompted by the tuning-set replay: 35 / 28 badge ticks on Member 2's
   benign traces, none of them elevated.
