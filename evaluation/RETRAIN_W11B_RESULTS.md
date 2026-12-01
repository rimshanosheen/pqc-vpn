# Week 11 policy retrain, attempt 2: results (Member 3)

Pre-registration: `evaluation/PREREGISTRATION_retrain_w11b.md` (frozen
2026-11-30T12:49:27Z). Raw numbers: `client/rl_agent/models/retrain_w11b_results.json`.

## Verdict

**Failed. No seed passed every gate, at 500k or at the fallback F1 (1.5M).
Nothing was promoted;** the shipped policy is unchanged.

| run | G1 | G2 | G3 | G4 | G4b | G5 | G6 | G7 | G8 |
|---|---|---|---|---|---|---|---|---|---|
| gate | >=.995 | >=.990 | >=.990 | >=.995 | 1.0 | <=.001 | <=.001 | >=.98 | >=.5 |
| s0, 500k | 1.000 | .984 | 1.000 | .948 | 1.000 | 0 | 0 | 1.000 | .999 |
| s1, 500k | 1.000 | .982 | .947 | 1.000 | 1.000 | 0 | 0 | 1.000 | .999 |
| s2, 500k | 1.000 | .968 | .988 | .908 | 1.000 | 0 | 0 | 1.000 | .999 |
| s0, 1.5M | .998 | .955 | .962 | .896 | .968 | 0 | 0 | 1.000 | .999 |
| s1, 1.5M | .996 | .923 | .937 | .820 | .873 | 0 | 0 | .996 | .997 |
| s2, 1.5M | 1.000 | .967 | .995 | .898 | 1.000 | 0 | 0 | 1.000 | 1.000 |

## What the change fixed, and what it didn't

- **Fixed:** the key-age failure of attempt 1. With rotation as the gate's
  timer, the policy asks for a rekey on 0 states and never picks 512, and
  matches the solved policy's return (G7 0.996-1.000).
- **Not fixed:** the 0.5 line. Every stress-grid error is at path threat
  0.45-0.52. Each seed learns the switch from 768 to 1024 in a slightly
  different place, typically 0.485 (s0, s2) or 0.515 (s1), against gates
  that require it within +/-0.01. The reward is a clean step there (768
  beats 1024 by 0.15 below the line; 1024 beats 768 by 0.45 above), so it
  is not a reward-shaping problem.
- **More training made it worse:** at 1.5M, s0 and s1 also misclassify
  Member 2's benign hotspot plateau (0.463) on 3% and 13% of states.

## Reading (after the fact, not pre-registered)

Under decisions D-A and D-B, the specified behaviour is a single
threshold on one input: 1024 if path threat >= 0.5, else 768. The policy has
no trade-off left to learn, and a learned approximation of a known
threshold can at best equal it. Two pre-registered attempts show PPO with
this network doesn't reproduce it to +/-0.01, and that extra training
doesn't converge toward it.
