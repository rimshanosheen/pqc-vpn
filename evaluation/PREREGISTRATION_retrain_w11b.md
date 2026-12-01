# Pre-registration: Week 11 policy retrain, attempt 2 (Member 3)

Written 2026-11-30, after attempt 1 failed every run
(`evaluation/RETRAIN_W11_RESULTS.md`) and **before any attempt-2 model was
trained** (no `models/runs/w11b_*` existed). Attempt 2 was designed after
seeing attempt 1's failures. That is why it is a separate attempt with its
own gates, not a change to attempt 1. Edits after freeze go in the
deviations log.

## 1. What changed from attempt 1, and why

| | attempt 1 | attempt 2 | why |
|---|---|---|---|
| Key rotation at the age cap (spec R4) | learned by the policy | **the decision gate's timer** (`DecisionGate.update(probs, key_due)`), at the level in force, under the 60 s cooldown | Attempt 1 missed the rekey on 67-76% of due states. Due states are 0.12% of training: a step at one exact value is not learnable that way, and it is a timer anyway, as WireGuard's is. |
| Policy reward | `action_rewards_w11` | `action_rewards_w11b`: KEM vs path threat only; rekey-now never optimal | The policy no longer owns R4 |
| Training episodes | trace-driven only | trace-driven, plus **30% piecewise-constant path threat at U(0.35, 0.65)** held 5-60 ticks | Attempt 1 saw 9.6% of ticks within 0.05 of the line and blurred it by +/-0.02 |
| Gates | G1-G8 | **Same KEM thresholds, none loosened** (0.49 and 0.51 still in G2-G4); G6/G6b -> G6 "policy rekey share <= 0.1%" | The fix targets the cause; the bar stays where it was |

Unchanged: network ([64, 64]), PPO settings, gamma 0.5, 200-tick episodes,
attack share 0.5, trace library seed 0, 500k timesteps, seeds 0/1/2, final
model scored, evaluation sets E1 (realistic world: no boundary
oversampling, timer on) / E2 / returns, selection rule, one pre-declared
fallback F1 at 1.5M.

## 2. Frozen inputs (sha256 at freeze)

| file | sha256 |
|---|---|
| `client/rl_agent/world_w11.py` | `64447de9357cb1de92ae32f09a46957f890c49d055b513281fb691085d702b15` |
| `client/rl_agent/evaluate_w11b.py` (gates, as code) | `2e76989129919a062a30751613f5fb3659018db1dca260258e17520cca35eebc` |
| `client/rl_agent/train_w11b.py` (config + selection) | `ab31a2ea5e5cd6631b82ec6f16afc10a21c0859e7a572b966d43d95d0da0a0f8` |
| `client/rl_agent/decision_gate.py` (the timer) | `53e72fc0816197e34f5f77d128cead03f8dbed9b0a13f3faa5ab6369c27ee6d6` |
| `contracts/RESPONSE_SPEC.md` (R4 amended to the timer) | `18fc3df4c48b03d395c06bdcf10d114b578ba6e2050aa291946b5d6a8fbe81e3` |

## 3. Gates (every one, per seed)

| gate | threshold |
|---|---|
| G1 E1 agreement with `spec_action_b` | >= 99.5% |
| G2 E2 agreement | >= 99.0% |
| G3 E2 path >= 0.51: 1024 | >= 99.0% |
| G4 E2 path 0.40-0.49: 768 | >= 99.5% |
| G4b E2 path = 0.463: 768 | 100% |
| G5 512 share, E1 + E2 | <= 0.1% |
| G6 rekey-now share, E1 + E2 | <= 0.1% |
| G7 discounted return / solved policy's | >= 0.98 |
| G8 E1 mean probability margin | >= 0.5 |

Checked before freeze to be able to fail: an always-768 policy fails G1, G2,
G3, G7. The shipped legacy policy fails 8 of 9. Attempt 1's best model (s2
at 1.5M) fails G2 (.884), G3 (.840), G4 (.853), G4b (.869), G6 (.043).

## 4. Selection, fallback, after promotion

As attempt 1 (sections 6-7 there): highest G2 among passing seeds; F1 at
1.5M once if none passes; otherwise nothing is promoted and that is
reported. The timer needs the Rust gate and agent changed too
(Member 1's port; reviewed with D-B by Members 1 and 2) before any export
reaches the client.

## Deviations log

Frozen at 2026-11-30T12:49:27Z, sha256 `cff58a07dfe667fbccf2c705676659eab382464990525fa2ff5a8ab9037bfdf2` (of this file with "(none yet)" here).

Outcome (not a deviation): no seed passed at 500k; F1 (1.5M) was run once
and no seed passed either. Nothing promoted. Results:
`evaluation/RETRAIN_W11B_RESULTS.md`.
