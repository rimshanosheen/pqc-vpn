# Week 11 step 0b: what a KEM switch really costs (Member 3)

- **Pre-registration:** `evaluation/PREREGISTRATION_switch_cost.md`
  (frozen 2026-11-30T16:31:42Z). Deviations are logged there: an interim
  look, host load during 9 phase C trials, and the real-path run.
- **Testbed:** `evaluation/testbed_w11/`. Analysis:
  `evaluation/analysis/switch_cost.py`, frozen and run unchanged.
- **Raw data:** `evaluation/raw/switch_cost/full/`, with checksums in
  `MANIFEST.sha256`. The pcap and ping log are kept locally, not in git.
- **Run:** 16:32–18:56 UTC. **1,250 measured switches and 367 setup
  handshakes, 0 failures.**

## Verdict: all three predictions hold

| | prediction | result | rule | verdict |
|---|---|---|---|---|
| **P1** data gap | a switch causes no traffic gap | median excess gap −0.5 to +1.3 ms at 0, 50 and 150 ms RTT; 95% CI upper bound ≤ 7.4 ms; p95 ≤ 47 ms | CI upper < 20 ms and p95 < 100 ms at every RTT | **holds** |
| **P2** protection latency | a new key protects only from WireGuard's next handshake, U(0, 120) s later | 30 random-phase rekeys: mean 63.2 s, range 1.7–119.8 s, KS vs U(0, 120) p = 0.89 | all in [0, 130] s and KS p > 0.05 | **holds** |
| **P3** mismatch window | a WireGuard handshake in the server-install → client `wg set` window costs about 5 s of protection, not traffic | 20/20 trials hit the window; mismatched response seen in 20/20; protection 5.00–5.02 s later; excess gap ≤ 0 ms | ≥ 15 hits; ≥ 90% within 5 ± 1 s and gap < 100 ms | **holds** |

Sensitivity check (pre-registered in the deviations log): P1 at 0 ms with
phase C trials 9–17 excluded (host CPU load) gives n = 21, median −0.5
ms, CI [−3.2, 3.1] ms, p95 11 ms. It still holds. The largest gap at 0 ms
(634 ms) came from one of those loaded trials.

## M1: handshake time does not depend on the ML-KEM level

Medians over 30 per cell, in ms. The level makes no difference beyond
about ±1.5 ms, rekey or fresh handshake, with or without 1% loss.

| RTT, loss | 512 hs | 512 rekey | 768 hs | 768 rekey | 1024 hs | 1024 rekey |
|---|---|---|---|---|---|---|
| 0 ms, 0% | 6.9 | 6.4 | 6.9 | 6.5 | 6.6 | 7.0 |
| 0 ms, 1% | 6.1 | 6.4 | 7.1 | 7.0 | 7.1 | 6.9 |
| 50 ms, 0% | 163.6 | 162.8 | 163.1 | 164.0 | 162.0 | 162.5 |
| 50 ms, 1% | 162.4 | 162.5 | 161.7 | 162.4 | 163.5 | 163.3 |
| 150 ms, 0% | 462.9 | 463.5 | 463.2 | 462.4 | 463.2 | 464.0 |
| 150 ms, 1% | 462.5 | 464.2 | 464.0 | 463.4 | 463.4 | 462.8 |

A handshake costs 3 round trips plus about 13 ms of computation, at every
level.

## Phase E: forcing a WireGuard handshake after `rotate_psk` (reported, not judged)

| RTT | protection latency (median) | excess traffic gap (median / max) |
|---|---|---|
| 0 ms | 0.2 ms | 0.6 / 15 ms |
| 50 ms | 52 ms | 87 / 96 ms |
| 150 ms | 151 ms | 286 / 295 ms |

Removing and re-adding the peer after the PSK change makes the new key
protect traffic within **one RTT, instead of 0–120 s**. The cost is a
one-off pause of about two RTTs.

## What this means

1. **For the product (Member 1, `desktop/src-tauri/src/wg_tunnel.rs`
   `rotate_psk`): today, every rekey and escalation takes effect 63 s
   later on average, and up to 2 minutes later.** An escalation to 1024
   during an attack protects nothing for that long.
   - **Fix:** force WireGuard's handshake right after the PSK change
     (phase E), at the cost of a pause of about 2 RTTs.
   - **Option:** force only on escalation, and let routine hourly rekeys
     wait for the timer.
2. **For the RL agent:** a switch costs no traffic and no measurable
   time, and the level costs nothing. That is consistent with step 0c's
   result: switching the ML-KEM level is not a trade-off. The agent's job
   moves to the step-down decision (`PREREGISTRATION_stepdown_k2.md`).
3. **The PSK-mismatch window is about 51 ms per switch**, a 0.04% chance
   per switch. When it is hit, protection arrives 5 s later, and traffic
   never stops.

## Section 6, the real-path confirmation: not done

The run aborted by its own check, before any trial. The network the Mac
was on blocks WireGuard's UDP:
- 7 initiations sent, 1 reached the droplet (148 B received, 92 B sent by
  its WireGuard), and no answer came back;
- other UDP works.

Everything is in the deviations log. Two ways to complete it:
- re-run on a network that passes WireGuard UDP (home Wi-Fi did in Week
  10);
- or run through Member 2's `wg-relay` (TCP 443, already running on the
  droplet), which is a different path and needs a new frozen script.

**Until then, the macOS WireGuard implementation and real network paths
remain untested** for P1 and P2.

## Weak points

- **Synthetic path:** netem RTT and loss, with Linux kernel WireGuard at
  both ends.
- **`rotate_psk`'s command, not the desktop app:** the app's delay
  between ServerFinish and `wg set` is not measured.
- **Phase D's injected 3 s delay** makes the window hit on purpose. The
  natural rate is the 51 ms window.
- **Host load:** the test suite ran during 9 phase C trials. That is
  disclosed, and P1 holds with them excluded.
