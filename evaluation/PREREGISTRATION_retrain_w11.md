# Pre-registration: Week 11 policy retrain (Member 3)

Written 2026-11-30, **before any Week 11 model was trained** (no
`client/rl_agent/models/runs/w11_*` existed). Edits after freeze go in the
deviations log, never in place.

## 1. Question

Does PPO, trained in the Week 11 world (`client/rl_agent/world_w11.py`),
learn the behaviour `contracts/RESPONSE_SPEC.md` specifies (ML-KEM-768 by
default, 1024 on path evidence, rekey at the key-age cap, 512 never,
indifferent to CPU / RAM / latency / upload / connection type) closely enough
to replace the shipped policy?

What this does **not** decide: closed-loop behaviour on real traces through
the live Rust path (detector, gating, persistence, decision gate). That is
step 5, and its own claims.

## 2. Frozen inputs (sha256 at freeze)

| file | sha256 |
|---|---|
| `client/rl_agent/world_w11.py` | `78d124f2c7e6973dafead34db7854be059026d41a7dcf4a2ce25cff0069e7236` |
| `client/rl_agent/evaluate_w11.py` (the gates, as code) | `600fd893afb9a5c642ee079a35ff1ec76fd4d93218593a4d31d968eb529b4e6b` |
| `client/rl_agent/train_w11.py` (config + selection rule) | `9ef1e339d291734c3001e54529f1fcd0cc2a4ef95e26b2abee54cd580398db8f` |
| `contracts/RESPONSE_SPEC.md` | `44c9d38e48a7dd242486ef07b90c36264fa7f4115e2820afb64553ac6ad43454` |

## 3. Training configuration

PPO (stable-baselines3), `MlpPolicy` [64, 64] (same network and ONNX
interface as the shipped policy), 8 envs x 1024 steps, gamma 0.5 (the solved
policy is identical at 0.5 and 0.99, `evaluation/ORACLE_W11.md`), entropy
coefficient 0, episodes of 200 ticks, attack share 0.5, trace library seed 0,
**500,000 timesteps, seeds 0, 1, 2**. The final model of each run is scored;
there is no checkpoint picking.

## 4. Evaluation sets (fixed seeds)

- **E1, on-distribution:** 20,000 states visited by the solved policy in the
  Week 11 world (100 episodes, seeds 9000-9099), excluding |path - 0.5| < 0.01.
- **E2, stress grid:** 14,904 states: path threat at 23 levels including
  0.46 / 0.463 / 0.47 / 0.48 / 0.49 / 0.51 / 0.52 (0.463 is Member 2's held
  hotspot plateau), key age {0, 0.25, 0.5, 0.75, 0.99, 1.0}, every other
  dimension at its extremes and middle.
- **Returns:** 200 fixed episodes (seeds 9100-9299). The exogenous path doesn't
  depend on actions, so the trained and solved policies meet identical
  episodes.

E1 and E2 come from the training world, so passing them shows the policy
learned the spec, not that it generalizes to unseen networks. Generalization
is step 5's closed-loop replay, including Member 2's held-out traces.

## 5. Promotion gates (every one, per seed)

| gate | threshold |
|---|---|
| G1 E1 agreement with the spec | >= 99.5% |
| G2 E2 agreement with the spec | >= 99.0% |
| G3 E2, path >= 0.51 and key not due: picks 1024 | >= 99.0% |
| G4 E2, path 0.40-0.49 and key not due: picks 768 | >= 99.5% |
| G4b E2, path = 0.463 (hotspot plateau), key not due: picks 768 | 100% |
| G5 share of 512 over E1 and E2 | <= 0.1% |
| G6 E2, key due: picks rekey | >= 97% |
| G6b E2, key not due: picks rekey | <= 0.1% |
| G7 mean discounted return / solved policy's | >= 0.98 |
| G8 E1 mean probability margin (top minus second) | >= 0.5 (decision gate needs >= 0.15) |

The gates were checked before freeze to be able to fail: the shipped legacy
policy fails 9 of 10 (G1 1.0%, 512 share 91.4%, margin 0.99: confidently
wrong in this world); an always-768 policy fails G1, G2, G3, G6, G7.

## 6. Selection rule

Among seeds passing every gate: highest G2; ties by G7, then the lowest seed.
Every seed is reported, with min / mean / max per metric.

**Pre-declared fallback F1 (at most once):** if no seed passes, retrain the
same three seeds at 1,500,000 timesteps, same gates and rule. If none passes
then, nothing is promoted and the failure is reported.

## 7. After promotion

Legacy model archived as `ppo_vpn_agent_legacy.zip`. Tests that pin legacy
behaviour (`test_phase3`/`test_phase4` Week 2-3 floors) are pointed at the
archive, so history still reproduces. New tests pin the promoted model to the
gates above. One `export_contracts` run regenerates ONNX + vectors +
manifest, with Rust parity.

## Deviations log

Frozen at 2026-11-30T12:22:44Z, sha256 `c9d2b713143adba74651e19982a7a183aab251d71ad5be37d26949b24a83b29a` (of this file with "(none yet)" here).

Outcome (not a deviation): no seed passed at 500k; the pre-declared fallback
F1 (1.5M) was run once and no seed passed either. Nothing promoted. Results:
`evaluation/RETRAIN_W11_RESULTS.md`.
