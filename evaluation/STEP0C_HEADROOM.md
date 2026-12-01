# Week 11 step 0c: is there headroom for a learned KEM policy? (Member 3)

Pre-registration: `evaluation/PREREGISTRATION_headroom_w11.md` (frozen
2026-11-30T16:14:52Z). Code: `evaluation/analysis/headroom_w11.py`. Numbers:
`evaluation/results/headroom_w11.json`.

## Verdict

**No. A learned policy that switches between ML-KEM-768 and 1024 is not
justified.**
- At every handshake weight (10^-2 to 10^4) and every protection latency
  (0, 60, 120 s), the best non-learning policy is within **1.0–3.9%** of
  the clairvoyant optimum. The bar was 10%.
- That best policy is **"always ML-KEM-1024"** for every weight up to
  w ~ 1600, and "always 768" above it.
- This bounds *any* learner, RL included: none can beat the clairvoyant,
  and the clairvoyant barely beats a constant.

## Why

1. **1024 costs almost nothing, and only at a handshake.**
   - Measured: +1.4% handshake time, CPU within noise, +14.6% bytes
     (about 864 B).
   - Between handshakes, traffic is identical at either level.
   - With the 1-hour key timer, always-1024 costs about 864 B per hour.
2. **Switching policies pay for detection.** A threshold or CUSUM rule
   must first see the attack. Every second before that is exposure, and
   weak relays (200–400 ms jitter) are never detected at all. The best
   tuned switching rule is 25–60 times worse than always-1024 at small w
   (at w = 1: threshold 167, CUSUM 70, always-1024 2.9).
3. **Protection latency only widens the gap.** At L = 120 s, switching
   rules get worse (threshold 303, CUSUM 178 at w = 1), while always-1024
   is unaffected.

| L | w | clairvoyant | always-1024 | always-768 | best threshold | best CUSUM | gap |
|---|---|---|---|---|---|---|---|
| 0 s | 1 | 2.85 | 2.87 | 1010 | 167 | 70 | 1.0% |
| 0 s | 100 | 285 | 288 | 1258 | 777 | 638 | 1.0% |
| 0 s | 1585 | 4378 | 4557 | 4970 | 6609 | 6795 | 3.9% |
| 120 s | 1 | 2.85 | 2.87 | 1010 | 303 | 178 | 1.0% |

J is exposure seconds plus w × handshake units, per episode-hour. The
episodes are 52, covering 20.8 h, with attacks 28% of the time.

## Sensitivity to prevalence (exploratory, not pre-registered)

Real attacks are far rarer than 28% of the time. Re-weighting the benign
episodes gives:

| attack share of time | max gap | where | headroom by the rule |
|---|---|---|---|
| 28% | 3.9% | w = 1585 | none |
| 17% | 7.6% | w = 1585 | none |
| 3.3% | 11.7% | w = 251 | one weight only, not a decade |
| 0.4% | 12.9% | w = 0.16 (absolute 0.1, below the 60 floor) | none |

- **The verdict stands.** The gap that appears at low prevalence is the
  clairvoyant saving 1024's extra bytes on hourly rekeys, by knowing when
  no attack is happening.
- **No real policy could capture it:** any detector pays detection
  exposure first.
- **The pre-registration was partly wrong on this point.** It predicted the
  opposite direction; the correction is in its deviations log.

## Weak points

- **Synthetic attack windows:** injected relays, not real ones.
- **One library:** this is the step 3 world's trace library. No held-out
  data was used, and none was needed: this is a bound, not a claim about
  a trained model.
- **Workloads not covered:** devices or servers where handshakes are
  genuinely expensive (very large fleets, very constrained devices), and
  where w would sit far above what our measurements suggest.

## Consequences

1. **The RL agent's current job is not a real decision.** Choosing the KEM
   level is not a trade-off in this architecture. This also explains both
   failed retrains: there was nothing to learn but a threshold, and the
   threshold itself is worse than a constant.
2. **Decision D-A (768 by default) should be revisited** on these numbers
   (proposal in `evaluation/RL_NEXT_JOB_PROPOSAL.md`). That is the user's
   decision, not changed here.
3. **Per the Week 11 prompt, step 0 stops here.** Steps 1–5 are not built
   for the KEM decision. Candidate jobs where a learned policy could have
   real headroom, each with its own step 0 test, are in the proposal.
