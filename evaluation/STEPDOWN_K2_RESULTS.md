# Week 11: when should the agent step down from ML-KEM-1024? Results (Member 3)

- **Pre-registration:** `evaluation/PREREGISTRATION_stepdown_k2.md`
  (frozen before the full run; deviations logged there).
- **Code:** `evaluation/testbed_k2/` and
  `evaluation/analysis/stepdown_headroom.py`.
- **Data:** `evaluation/raw/stepdown_k2/full/`, 1,170 handshakes, with
  checksums in `MANIFEST.sha256`.
- **Results:** `evaluation/results/stepdown_headroom.json` (frozen) and
  `stepdown_headroom_posthoc_k0.json` (post-hoc).

## Verdict

1. **Measurements: 6 of 7 judged predictions hold.**
   - Without the MSS clamp, a black hole makes 1024 fail outright on a
     client without black-hole detection (0/20, 10.3 s timeout), or stall
     6.4 s with detection. 768 and 512 pass.
   - If both directions are holed, **every level fails**, so stepping
     down does not help.
   - **With the clamp, every level passes in every condition** (360/360).
2. **Headroom: the frozen rule says yes, but the whole gap comes from one
   rule missing from my rule set ("connect at 768 at once").** With that
   rule added (post-hoc), the largest gap between the best rule and C1 is
   **16.9 per session-hour, against a bar of 60**, in all 24 settings. C1
   is a generous bound on any learner (it knows when an adversary appears).
   **No learner using the agent's observations can add value to the
   step-down decision.**
3. **The step-down choice is set by a preference, not by data:** how much
   a second without a tunnel costs relative to a second of exposure (w),
   and how much 1024's extra margin is worth (ε). It is a setting to agree
   on as a team, not a policy to learn.

## Part 1: measurements (n = 20 per cell; B2 and B3 n = 30)

| | condition | result | rule | verdict |
|---|---|---|---|---|
| K1 | path clean | 12 cells: 20/20; medians 5.7–7.5 ms | ≥ 19/20; spread < 5 ms | **holds** |
| K2 | `up`, no clamp, no detection | **1024: 0/20, failing at 10.27 s**; 512/768: 20/20, 7.3/7.8 ms | as stated | **holds** |
| K3 | `up`, no clamp, detection | 1024: 20/20 after a **6.39 s** stall; 512/768: 6.7/7.5 ms | ≥ 18/20 ok and > 200 ms | **holds** |
| K4 | `both`, no clamp | **0/20 at every level**, both detection settings | ≥ 18/20 fail | **holds** |
| K5 | clamp on | 18 cells: 20/20, medians 6.0–7.5 ms | ≥ 19/20, < 100 ms | **holds** |
| K6 | loss 0/5/10/20% | failures 768 vs 1024: 0/0/0/1 vs 0/0/0/1. Medians: 1024 is 53% of 768's at 10% and 96× at 20% | Fisher p > 0.05 **and** medians within 25% | **fails** (see below) |
| K7 | 5% of one CPU | 1024 7.2 ms vs 768 6.6 ms | < 10 ms | **holds** |
| K8 | data plane, `up` path | tunnel MTU 1420: 1200 B ping 20/20, **1392 B 0/20**; MTU 1358: 1200 B and 1330 B 20/20 | reported | **data-plane black hole confirmed** |

**K6 failed on a poorly chosen statistic.** Under loss, a handshake
either avoids a retransmission timeout (about 10 ms) or hits one (≥ 1 s).
With about half the trials stalled, the median jumps between the two
modes. Exploratory, not pre-registered:
- the share of slow-or-failed trials does not differ between 768 and 1024
  at any loss rate (Fisher p = 1.0, 1.0, 1.0, 0.07);
- at 20% loss, 1024 trends worse: 19/30 against 11/30, mean 1.9 s against
  1.1 s. That is consistent with its ServerHello needing one more segment.

**Sum:** on very lossy links, 1024 may cost about 0.5 s more per
handshake, which is negligible at one handshake an hour.

## Part 2: headroom

Settings: P(black hole) ∈ {0.05, 0.2, 0.5}, P(adversary) ∈ {0.004,
0.033}, client detection, and clamp. 2,000 sessions each, w from 10^-2
to 10^3.

- **Frozen rule set** (never; fallback k ∈ {1, 2, 3, 5}; guard): the
  bar is cleared in 16 of 24 settings, so the frozen verdict is
  **"learnable headroom: yes"**.
- **Why:** at every w where the gap is large, C1's chosen policy is
  k = 0, connect at 768 without ever trying 1024. That policy uses none
  of C1's oracle knowledge; it is a fixed rule. My rule set started at
  k = 1, so it lacked it.
- **Post-hoc, the same code with k = 0 added** (fallback(0) = 768 at
  connect; guard(0, τ) = 768 unless path evidence, then 1024): the bar is
  cleared in **0 of 24 settings**. The largest gap is 16.9 (a black-hole
  share of 0.2, an adversary share of 0.033, no detection, no clamp);
  everywhere else it is ≤ 6.6.

Which rule is best (post-hoc, over all settings × w): "connect at 768"
248 times, "never step down" 173, "fallback after 1 failure" 70, a guard
10, other 3. Its pattern:

| w (outage s vs exposure s) | best rule |
|---|---|
| < 1 (security first) | never step down (1024 only, fail closed) |
| ≈ 1–2 | step down after one failure, or guard(k=5, τ=0.1) |
| > 2 (connectivity first) | connect at 768. This only wins because ε = 0.001 values 1024's extra margin at almost nothing |

## Consequences

1. **Ship the clamp** (Member 2: `TCP_MAXSEG` 1200 on the handshake
   listener). In emulation it removes every handshake black hole, in both
   directions, for every level. It also makes the step-down question
   nearly moot: only a deliberate dropper can still block 1024.
2. **Set the WireGuard tunnel MTU to fit 1438 B paths** (1358 measured
   here). At the default 1420, packets of 1392 B and up are dropped
   silently on a campus-like path, whatever the KEM. This is a real
   data-plane bug for whoever owns the tunnel config (client
   `wg_tunnel.rs`, server `wg0`).
3. **Step-down policy:** agree on w as a team.
   - **Recommendation:** never step down below 1024 automatically while
     the clamp ships. Under path evidence, fail closed and alert. That
     follows the TLS lesson (RFC 7507; insecure fallback removed).
4. **RL:** neither the escalation decision (step 0c) nor the step-down
   decision (here) has learnable headroom with the agent's inputs. The
   frozen "yes" is explained entirely by a missing trivial baseline, so I
   recommend not building steps 1–5 for this job. **That is the user's
   decision**, recorded in PROGRESS.md.
5. **What would give a learner real headroom** (unchanged from the
   proposal, now with evidence): **path selection**. On the night of this
   run, the network the Mac was on blocked WireGuard UDP while TCP 443
   worked (step 0b, section 6). Choosing direct UDP or the relay per
   network is a decision where:
   - the costs are real both ways (a dead tunnel, against relay
     overhead);
   - the answer is unknown until tried;
   - and it repeats across networks.
   It needs first-connect recordings from more networks.

## Weak points

- **The two design errors above** (the K6 statistic and the missing k = 0
  rule) were found after the data. Both the frozen and the post-hoc
  results are reported.
- **Emulation:** one kernel, an iptables clamp instead of Member 2's
  code, Linux `tcp_mtu_probing` standing in for Windows (not verified on
  Windows), and a modelled (not real) dropper that is persistent per
  session.
- **C1's generosity:** C1 knows the adversary from its first relay window.
  That makes "no headroom" conservative, so the conclusion is robust to
  it.
- **ε and w are preferences** that I chose. The headroom verdict holds
  across the w grid; which rule is best depends on both.
