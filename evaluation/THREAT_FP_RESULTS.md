# THREAT false alarms: results (Week 10, Member 3)

Pre-registration: `evaluation/PREREGISTRATION_threat_fp.md` (frozen
2026-11-30T07:22:14Z, sha256 `8d3ed763…`). Replay tool:
`evaluation/analysis/attribute_threat.py` ("before" = detector at `41d55e2`,
"after" = working tree). Elevated = THREAT ≥ 0.5; onset = ≥ 3 consecutive
elevated ticks (`PREREGISTRATION.md` §4.3).

## Verdict

**The pre-registered change fails its benign targets on the one held-out
network measured so far.** It removes every MitM false alarm and keeps every
detection floor, but on this Mac's network (Wi-Fi + Cloudflare WARP) THREAT
is still elevated on 12.8% of ticks (target ≤ 1%), ≥ 0.99 on 4.2% (target
≤ 0.5%), with 12.0 onsets per hour (target 0). What's left comes from
`retransmission` and Layer 1, which the change leaves alone. Per the
pre-registration, nothing has been re-tuned on this data.

## Per network: where the old high scores came from, and the new scores

| Network / trace | Ticks | Old elevated (≥0.5) | Old ≥0.99 | Old onsets/h | Old elevated ticks came from | New elevated | New ≥0.99 | New onsets/h | New elevated ticks come from |
|---|---|---|---|---|---|---|---|---|---|
| Linux VM, `threat` pilot (attacks injected; tuning set) | 94 | 19.1% | 18.1% | 23.0 | exfiltration 13 (injected uploads), mitm_latency 9 | 14.9% | 13.8% | 0.0 | exfiltration 13, layer1 1 |
| Linux VM, `threat-1` discarded run (attacks injected; tuning set) | 73 | 37.0% | 13.7% | 9.9 | port_scan 13 (injected scans), exfiltration 10, mitm_latency 4, layer1 1 | 31.5% | 11.0% | 0.0 | port_scan 14, exfiltration 8, layer1 1 |
| **Mac, Wi-Fi + WARP, benign (held-out, 30 min)** | 360 | **27.8%** | **18.1%** | **28.0** | **retransmission 48, mitm_latency 36, layer1 16** | **12.8%** | **4.2%** | **12.0** | **retransmission 29, layer1 17** |

On the VM traces "new elevated" is mostly true positives: every injected
upload and scan episode still reaches ≥ 0.5 (18/18 upload, 7/7 scan).

## Detection floors (all hold)

| | Before | After | Floor |
|---|---|---|---|
| Real nmap self-scan (`port_scan.pcap`, 1 tick): flag / score ≥ 0.5 | 100% / 100% | 100% / 100% | ≥ 95% |
| Real bulk upload (`bulk_upload.pcap`, 25 ticks): flag / score ≥ 0.5 | 92% / 96% | 92% / 96% | ≥ 80% |
| VM injected upload episodes caught | 18/18 | 18/18 | ≥ 90% |
| VM injected scan episodes caught | 7/7 | 7/7 | ≥ 90% |
| Real benign captures (`idle`/`browsing`): any signature score ≥ 0.5 | 0% | 0% | ≤ 1% |

The scan floor rests on a single tick, so it's a thin check.

## What each finding means

1. **"From system-wide TCP retransmits" is partly right.** On the Linux VM no
   elevated tick came from retransmission (max rate 5.3%). On this Mac's
   network the retransmit signal (macOS stand-in: `nettop` re-tx bytes /
   bytes out, *not* the Windows/Linux segment counter) was ≥ 0.25 on 18% of
   ticks in the first 18 min and caused 48 of 100 elevated ticks over 30 min. The 0.50 ceiling on the
   adaptive threshold is what keeps it elevated after the change.
2. **The other half was lost pings.** 6.5% of probes went unanswered here.
   The old wiring fed each one in as 1000 ms, which read as ~950 ms of MitM
   "jitter" (27 elevated ticks). Treating a lost probe as a missing reading
   removes all of them (36 elevated ticks over 30 min).
3. **Layer 1 is a third source nobody had named.** After its 50-tick
   warm-up (~4 min) its mean/std z-score saturates on ordinary Wi-Fi
   variation (16 elevated ticks before, 17 after). Any session longer than 4
   minutes will show this.
4. **The persistence rules never protected THREAT.** The 2-consecutive-tick
   rules gated only the `anomalous` flag; the policy reads the raw score.
   Week 9's 0% false-positive floors measured the flag. `test_phase9.py` now
   also pins the score.

## Why the policy stayed on ML-KEM-512 (Phase 4)

This is the reward working as designed, not the agent ignoring THREAT.
`security_need = 0.4·THREAT + 0.3·CONN_TYPE + 0.3·TIME_SINCE_REKEY`, and
ML-KEM-512's security is 0.7. With `CONN_TYPE` = wired (0), need never
exceeds 0.7, so **512 is the reward-optimal action in every wired state**
(exhaustive grid check), and the trained agent matches. On Wi-Fi (0.5) it
escalates only once THREAT = 1 *and* keys are > ~30 min old (robustness
report: 33.5 min). And `classify_connection_type` looks at every
interface present: a Windows laptop with both "Wi-Fi" and an "Ethernet"
adapter, or a Mac (`en0`), classifies as **wired**.

**Smallest change proposed (not applied, needs a retrain and your sign-off):**
`security_need = max(current_need, 0.85 × THREAT)`. ML-KEM-768 becomes
optimal for THREAT ≥ 0.83 on any connection type. 9.5% of the training state
space changes its optimal action, all of it with THREAT ≥ 0.827. Single-tick
noise is held off by the detector's 2-of-3 persistence plus the gate's
existing 3-tick confirm (`CONFIRM_TICKS`).

## Not yet done

- Soaem's raw tick JSONL (and Members 1/2's, if kept): not in the repo. It is
  the only data on the networks that started this.
- The same-window comparison of the system-wide counter against per-flow
  pcap retransmits (needs `sudo tcpdump` next to `record_detector`).
- The other session's frozen `idle` traces (after ~11:40 UTC): replay only.
- A follow-up pre-registration for Layer 1 (robust median/MAD + persistence)
  and for the retransmit ceiling. Not tuned on this held-out data.
