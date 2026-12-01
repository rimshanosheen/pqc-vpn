# Week 11 policy retrain, attempt 1: results (Member 3)

Pre-registration: `evaluation/PREREGISTRATION_retrain_w11.md` (frozen
2026-11-30T12:22:44Z). Raw numbers: `client/rl_agent/models/retrain_w11_results.json`.

## Verdict

**Failed. No seed passed every gate, at 500k or at the pre-declared fallback
F1 (1.5M timesteps). Nothing was promoted;** the shipped policy is unchanged.

## Every run

| run | G1 | G2 | G3 | G4 | G4b | G5 | G6 | G6b | G7 | G8 |
|---|---|---|---|---|---|---|---|---|---|---|
| gate | >=.995 | >=.990 | >=.990 | >=.995 | 1.0 | <=.001 | >=.97 | <=.001 | >=.98 | >=.5 |
| s0, 500k | .985 | .780 | .837 | .789 | .807 | .000 | .362 | .062 | .988 | .980 |
| s1, 500k | .965 | .791 | .761 | .860 | .869 | .000 | .589 | .107 | .988 | .974 |
| s2, 500k | .987 | .774 | .708 | .922 | .924 | .000 | .317 | .055 | .983 | .983 |
| s0, 1.5M | .953 | .821 | .878 | .833 | .843 | .000 | .651 | .124 | .980 | .965 |
| s1, 1.5M | .990 | .804 | .767 | .943 | .961 | .000 | .362 | .057 | .984 | .983 |
| s2, 1.5M | .997 | .836 | .899 | .915 | .935 | .000 | .351 | .049 | .988 | .992 |
| min / max | .953 / .997 | .774 / .836 | .708 / .899 | .789 / .943 | .807 / .961 | 0 / 0 | .317 / .651 | .049 / .124 | .980 / .988 | .965 / .992 |

Passed by every run: G5 (512 never chosen), G8 (decisive). G7 (return within
2% of the solved policy) on 5 of 6.

## Why (exploratory diagnosis, after the fact)

Errors on the stress grid separated by cause (best run, s2 at 1.5M; s1 at
1.5M similar):

1. **The key-age rule is the dominant failure.** At age 1.0 (due) with path
   threat far from 0.5, the policy fails to rekey on 76% (s1: 67%) of states;
   at age 0.99 it rekeys early on 15% (25%). Due states are **0.12%** of
   training ticks: a correct agent is at the cap for one tick per hour.
   PPO doesn't learn a step at one exact value it almost never sees, and
   three times the training didn't change that.
2. **The KEM decision is nearly right.** With a young key, the only errors
   are within +/-0.02 of the 0.5 line (0.49: 14% wrong, 0.51: 26%). At
   Member 2's hotspot plateau (0.463) and at every level further from the
   line: 0% wrong. 9.6% of training ticks have path threat in [0.45, 0.55].
3. **Invariance holds:** errors are flat across CPU, RAM, latency, upload
   and connection type (s0 at 500k: 20-23% at every level of each).

More training made G1 *worse* for s0 (.985 -> .953). The budget wasn't
the problem.

## What a second attempt would change (needs a new pre-registration)

- **The key-age rotation becomes a rule in the client, not a learned
  action.** R4 is a timer (rekey at 3600 s, at the level in force), the same
  as WireGuard's own rekey timer. A rule the client enforces can't be missed.
  It is a decision-gate change (Members 1 and 2).
- **The 0.5 boundary:** either sample training states more densely near
  the line, or accept a band of +/-0.02 around it in the gates, justified by
  the decision gate's 3-tick confirm and 0.15 margin. Choosing this after
  seeing these results is exactly why it must be a new attempt, judged on
  its own pre-registered gates.
