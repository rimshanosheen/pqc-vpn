# RL headroom from "bytes since last key change" (B) and "time since WireGuard's last handshake" (W): results

2026-12-17, Member 3. Protocol: `PREREGISTRATION_headroom_volume.md`. Data:
`results/headroom_volume.json`. Nothing was trained for shipping. All numbers
are simulator cost per hour (lower is better) on re-augmented *training*
recordings. The simulator copy matched `world_cryptoperiod` to 1e-11.

## Verdict

Both frozen gates pass, but the gain did not hold on every unseen recording.
**There is headroom, mostly from B. Four recordings are too few to show that a
learner would keep it on a new network.** Recommendation: record more sessions
before retraining.

## Primary world (corrected accounting)

| policy | cost/h | saving vs best current-input rule |
|---|---|---|
| fixed 10 min | 12.82 | -17.6% |
| square-root rule x2 (best current-input rule) | 10.90 | - |
| volume rule, timed to WireGuard's handshake (B and W) | 10.25 | 6.0% [4.3, 7.7] |
| learner, today's 7 inputs | 11.87 | -8.8% [-11.4, -6.4] |
| learner, +W | 11.56 | -6.0% [-7.8, -4.3] |
| learner, +B | 9.76 | 10.5% [8.7, 12.3] |
| learner, +B+W | 9.55 | **12.4% [10.9, 13.9]** |
| clairvoyant (knows the future) | 7.76 | 28.9% |

- **G1 (at least 5%): pass**, 12.4%.
- **G2 (learner at least 3% better than the best volume rule): pass**, 6.8%
  [5.5, 8.1], subject to the unseen-recording check below.

## Unseen-recording check (deviation 2)

Learner +B+W, trained and tuned without the recording it is tested on:

| recording left out | vs best volume rule | vs best current-input rule |
|---|---|---|
| Windows, Jazz hotspot | +5.0% | +3.6% |
| Windows, hotspot then eduroam | +12.7% | +11.9% |
| Mac, Wi-Fi | **-4.1%** | **-3.4%** |
| pooled | +4.9%, about [3.9, 5.9] | +4.4%, about [3.8, 5.1] |

The pooled intervals resample simulated episodes (normal approximation from the
per-recording intervals), and by that frozen rule the check passes. Treating
each *recording* as one observation, which is the fairer test of a new user,
gives [-16%, +25%] against the volume rule: not distinguishable from zero. The
saving against today's rules also falls below the 5% bar used for G1.

## Other findings

1. **Accounting error in the Week 12 world, confirmed in the code.** In
   `CryptoperiodEnv.advance()`, `x_prot = x_since` at adoption charges the new
   key for traffic the old key protected. It inflates every cost and changes
   the ranking: with it fixed, the square-root rule beats the fixed timer by
   about 15%; as written it was about 8%. The shipped agent was trained, and
   the 14.64 vs 14.50 tie measured, in the uncorrected world.
2. **W is worth little to a learner** (about 2% in the primary world, 0.4% on
   unseen recordings), but matters to the volume rule (11.61 to 10.25). The
   pre-run prediction that W is worth almost nothing was wrong for rules.
3. **The result depends on the declared V_REF, but not its sign.** Learner
   +B+W against the best current-input rule: 13.0% at 5 KB/s, 13.3% at 125 KB/s.
4. **Counting downloads makes B matter far more:** 44.8% against the rule
   chosen on tuning (about 30% against the best current-input rule on test).
   There the volume rule gets most of it; the learner adds 2.9%, under the 3%
   bar. A recorded key exposes both directions, so this world is arguably the
   more realistic one.

## Limits

Four recordings, two laptops, no tunnel. The learner is a stand-in, not PPO:
on today's inputs it lost to a rule that uses the same inputs, so it is not an
upper bound. Cost constants are declared, not measured.

---

# Second round: simulator fixed, downloads counted (2026-12-17)

Protocol: section 9 of the pre-registration. Data:
`results/headroom_volume_v2.json`. Still simulated costs on the same four
recordings, all seen before.

| policy | cost/h | saving vs rule on today's inputs |
|---|---|---|
| per-network timer (best on tuning) | 17.91 | - |
| learner, today's inputs | 15.99 | 10.7% |
| volume rule (B, timed to WireGuard) | 13.23 | 26.1% |
| learner +B | 12.92 | **27.9% [25.5, 30.2]** |
| learner +B+W | 12.40 | 30.8% |
| clairvoyant | 10.19 | 43.1% |

- **G1 (5%): pass.** Bytes since the last key change are worth a lot.
- **G2 (learner +B at least 3% better than the best volume rule): fail**,
  2.3% [0.7, 3.9].
- **Every unseen recording: fail.** Against the volume rule: Jazz hotspot
  +18.3%, hotspot then eduroam +0.2% [-1.1, 1.5], Mac -8.7%.
- V_REF, learner +B against the volume rule: -3.0% at 5 KB/s, +6.9% at
  125 KB/s. The sign depends on a constant we chose.

**Decision by the frozen rule: no retrain until there are recordings from more
people.** The comparison is slightly hard on learner +B, because the best volume
rule also uses W. Against the rule on B alone it is 10.8% better in the main
world and 8.8% worse on the Mac, so the Mac failure stands either way.
