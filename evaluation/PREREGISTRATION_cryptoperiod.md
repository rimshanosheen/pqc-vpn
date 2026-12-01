# Pre-registration: the adaptive-cryptoperiod agent (Week 12, Member 3)

Written 2026-12-01, **before any final-seed model was trained and before any
policy was run on the held-out traces.** Three development runs (`d2A`,
`d2C`, `d2D`, seed 97) were trained and scored on the *training* library
only, to choose the recipe in section 3. Edits after freeze go in the
deviations log (section 8).

## 1. Why the agent's job changed

What the shipped policy (Week 3, `models/legacy/ppo_vpn_agent_week3.onnx`)
does live: it picks **ML-KEM-512 with probability ~1.0 on every logged tick,
including THREAT = 1.0**. Its rotation comes only from the 1 h age term.
Three causes:

- Its reward capped what threat could ask for: `need = 0.4·THREAT + ...`,
  and 512 scored 0.70 "security".
- It invented CPU costs for the level (0.5 / 1.0 / 2.0).
- It was trained on uniform random states, not live ones.

Week 11 measured that the level is not a trade-off:

- Every level takes 3 RTT + ~13 ms (STEP0B M1).
- Always-1024 is within 1-4% of the clairvoyant optimum (STEP0C).
- D-A therefore makes ML-KEM-1024 the default.

The Week 11 retrains could only reduce the agent to a one-input threshold.

Key **rotation** is a trade-off. Each PSK comes from its own ML-KEM instance,
so recovering one key exposes only the traffic sent under it. NIST SP 800-57
Part 1 §5.3 lists the factors that set a cryptoperiod. The agent now decides,
every 5 s tick, **keep or rotate**, from the 7-dim state. It always connects
and rotates at ML-KEM-1024. The contract, the decision gate and the Rust
client are unchanged: the two outputs are written into the frozen 4-logit
head (`contract_logits`, `export_onnx.contract_head`).

## 2. The world (`client/rl_agent/world_cryptoperiod.py`)

The cost per tick has two parts:

- **holding** = `LAMBDA · hazard · X · 5 s`
- **handshake** = 1 per attempt

The terms:

- **X** is the exposure under the key protecting traffic: seconds, each
  weighted by (1 + upload / 25 KB/s).
- **hazard** = (1 + 2·CONN) · (1 + 9·relay on path).
- **LAMBDA** is set so that wired, no relay and an idle link give a 1 h
  optimum (today's cap).

What is measured and used as measured:

- the 0-120 s WireGuard adoption lag (STEP0B P2)
- the gate's 60 s cooldown
- the traffic, CPU, latency and THREAT series: 4 training traces, replayed
  through the current Week 11 detector

What is declared, not measured (SP 800-57 leaves these to the operator):

- V_REF
- the network prior
- the ×10 relay multiplier

What the cost model deliberately does *not* price:

- **CPU_LOAD and RAM_AVAIL.** A handshake costs the same on a busy device
  (STEP0B M1/P1). The Week 2 reward invented that cost, and that is why its
  policy ignored threat.
- **THREAT.** The cost follows the ground truth, a relay injected on the
  path. The agent sees only THREAT, the live combined score. On the training
  library, P(relay | THREAT ≥ 0.5) = 0.31 and P(THREAT ≥ 0.5 | relay) =
  0.38, so how far to trust THREAT is part of what the agent must learn.

Augmentation (training library only: seed 1, 40 variants per trace):

- upload ×0.25-20
- the CPU series moved to a random mean level, U(0.02, 0.9), keeping its
  shape. The recorded level identifies the machine: the Mac trace has CPU
  0.43 and more traffic, the Windows traces ~0.07. Unrandomised, corr(CPU,
  log upload) = 0.29 and dev run d2C learned "busy CPU → rotate sooner"
  (log ratio −0.28); after re-levelling the correlation is 0.06.
- sustained uploads
- relay injection (latency +U(0, 200-1500 ms), 6-240 ticks)
- the network type persists per session and changes at 15% of trace
  boundaries
- unanswered probes fail a handshake with p = 0.5

## 3. Training recipe (frozen)

Chosen from the dev runs (seed 97, training library only):

| run | entropy | lr | rollout / batch | steps | best selection cost/h |
|---|---|---|---|---|---|
| d2A | 0.003 | 3e-4 | 2048 / 1024 | 6M | 11.45 (world before the CPU fix) |
| d2C | 0.01 | 3e-4 | 2048 / 1024 | 6M | 10.91 (world before the CPU fix; failed G1b on CPU) |
| d2D | 0.003, gamma 0.998 | 3e-4 | 2048 / 1024 | 6M | 11.31 (world before the CPU fix) |
| d3E | 0.01 | 3e-4 → 0 | 2048 / 1024 | 15M | 11.23 (CONN −0.19, fails G1a) |
| d3F | 0.02 | 3e-4 → 0 | 2048 / 1024 | 15M | 11.33 (CONN −0.18, fails G1a) |
| d3G | 0.01 | 3e-4 | 2048 / 1024 | 15M | 11.92 |
| **d4H** | **0.01** | **3e-4 → 0** | **4096 / 4096** | **30M** | **11.02** (THREAT −0.27, CONN −0.23, CPU −0.05, RAM −0.01) |
| d4I | 0.02 | 3e-4 → 0 | 4096 / 4096 | 30M | 11.32 |
| d4J | 0.01 | 3e-4 → 0 | 2048 / 1024 | 30M | 11.25 |
| d4K | 0.02 | 3e-4 → 0 | 2048 / 1024 | 30M | 11.50 |

Selection-set references (same 30 episodes, corrected world):

| reference | cost/h |
|---|---|
| best fixed interval (12.5 min) | 11.39 |
| per-network fixed interval (15 / 10 / 7.5 min) | 11.19 |
| clairvoyant | 6.96 |

**Final recipe (H):**

```
python -m client.rl_agent.train_cryptoperiod --seed {0,1,2} --steps 30000000 \
    --ent 0.01 --lr-decay --n-steps 4096 --batch 4096 --tag final
```

Fixed settings: PPO, `AsymmetricPolicy` (actor [64, 64] tanh on the 7-dim
state; critic on state + 11 privileged facts), gamma 0.999, GAE 0.95,
10 epochs, 8 envs, 2 h training episodes, rewards normalised (clip 20).

Selection inside a run: every checkpoint goes through the real `DecisionGate`
on 30 training-library episodes × 4 h (seed 10000); the cheapest is
`best_model.zip`. Across seeds: among the seeds whose `best_model` passes
G1 (the sweeps use constant synthetic conditions, no held-out data), the
lowest selection cost. If no seed passes G1, the lowest-cost seed is
evaluated and G1 is reported as failed. **No held-out data is used for
training, selection or tuning.**

## 4. Evaluation (`client/rl_agent/evaluate_cryptoperiod.py`)

- **Held-out library:**
  - traces: the 3 member2 `*-heldout` traces and `mac-heldout-w11-5min`
  - augmented as above with seed 2, 40 variants
  - 100 episodes × 4 h (seed 20000)
  - every policy sees the identical episodes
- **Baselines**, tuned on the training library (60 episodes, seed 10000):
  - fixed hourly (today's R4)
  - the best fixed interval (grid 5-60 min)
  - the best fixed interval per network type (coordinate descent on the
    same grid)
  - the square-root law with its best multiplier
  - the shipped Week 3 policy
  - a clairvoyant DP that knows the future (a reference, not a policy)
- **Responsiveness sweeps:**
  - constant conditions around a laptop on Wi-Fi (CPU 0.3, RAM 0.6,
    60 ms, 10 KB/s, Wi-Fi, THREAT 0)
  - one parameter swept at a time
  - no handshake failures
  - measured: the mean rotation period the agent produces through the gate

## 5. Gates (all must pass for the selected model)

| gate | threshold |
|---|---|
| **G1a** the parameters that matter | THREAT 0→1 and CONN_TYPE wired→cellular each shorten the period: log(period ratio) ≤ −0.2 |
| **G1b** the parameters that must not matter | CPU_LOAD 0→1 and RAM_AVAIL 0.1→0.9 each move the period by \|log ratio\| ≤ 0.2 |
| **G2** cost on held-out | RL < fixed hourly **and** RL < best fixed interval; paired 95% bootstrap CI of the difference entirely below 0 |
| **G3** ML-KEM-1024 | share of ticks at 1024 ≥ 0.99, 0 renegotiations on held-out |
| **G4** key age | worst max key age on held-out ≤ 65 min (today's 60 min cap + one 5 min margin) |
| **G5** deployment parity | `export_onnx` parity (max \|logit diff\| < 1e-5, argmax 100%), and Rust `matches_every_python_policy_vector` passes |

**Why UPLOAD is not in G1a** (decided from the dev runs, training library
only, before freeze):

- The draft listed UPLOAD with THREAT and CONN_TYPE. The dev agents did not
  respond to it between 1 and 200 KB/s.
- Rules measured on the training library (60 episodes, `tune` set):

  | rule | cost/h |
  |---|---|
  | per-network fixed interval | 11.06 |
  | the same, shortened on the current upload ×(…)^0.25 / ^0.5 / ^1 | 11.50 / 12.32 / 14.57 |
  | the same, shortened on the mean upload since the last rekey (^0.5) | 10.92 |

- The state carries the 5 s upload *rate*. On bursty traffic that is a poor
  estimate of volume, and reacting to it costs more than it saves.
- Volume since the last rekey does help, but it is not in the 7-dim state.
  Adding it would be a `state_vector.json` change and needs the team.
- A gate the optimum would fail is not a test of the agent, so UPLOAD is
  reported, not gated.
- Above 256 KB/s the training library's THREAT is ≥ 0.5 on 42-70% of ticks,
  but a relay is present on only 6-11% (the exfiltration layer). So an
  upload behind a high THREAT is evidence *against* a relay. That
  interaction is reported below.

Reported with no gate:

- RL vs the per-network interval, with its CI
- RL vs the square-root rule
- the share of the best-fixed → clairvoyant gap captured
- UPLOAD's sweep, and THREAT 0.8 at 10 KB/s vs at 1 MB/s (an upload
  explaining the threat away)
- LATENCY's sweep (in this world it is both relay evidence and, when
  unanswered, a sign a handshake may fail, so no direction is required)
- the shipped Week 3 policy

## 6. Decision rule

- **All gates pass:** the selected model becomes `models/ppo_vpn_agent.zip`
  and is exported, with contracts regenerated.
- **Any gate fails:** nothing is promoted. The shipped ONNX stays the
  Week 3 policy, and the result is reported as it is.
- **One pre-declared fallback (F1):** if only G2 fails, train the same
  recipe once on seeds 3, 4, 5, select by the same rule, and evaluate
  once. There is no further retry.

## 7. Frozen inputs (sha256 at freeze)

Frozen 2026-12-01, before `models/runs/final_s*` existed.

| file | sha256 |
|---|---|
| `client/rl_agent/world_cryptoperiod.py` | `22f12ead21f6a8d647b776d2ce50871804b6857d13528e8f6edfeb2638264c55` |
| `client/rl_agent/cryptoperiod_policy.py` | `8dfc97672497644dfbc890f690a4a5278480cef8f56ab53ecff46818b1b4defc` |
| `client/rl_agent/train_cryptoperiod.py` | `7d20037e3f151cd1c0618b2b2d0138a7cb815373cfe1d93512ae3cd1abbd3b99` |
| `client/rl_agent/evaluate_cryptoperiod.py` | `14e1d5ae94a2b795f634fc0ddf42d5f00e8e69627643419f379df2949f9ab273` |
| `client/rl_agent/decision_gate.py` | `53e72fc0816197e34f5f77d128cead03f8dbed9b0a13f3faa5ab6369c27ee6d6` |
| `client/rl_agent/export_onnx.py` | `3774f2f05a14aa51c87d509d08239d7c15f41384a376913a80ef33c2631141a6` |
| `evaluation/analysis/attribute_threat.py` | `383dab229466f907930ac66f61392d90452f968aad467ff310136809a9c401b9` |

## 8. Deviations log

1. **2026-12-01, during final training, before any held-out run:**
   - **The bug.** A dry run of `evaluate_cryptoperiod.main` on the
     *training* library (6 episodes, dev model d4H) crashed while printing
     the THREAT-explained-by-upload row: that row has no `analytic_s`.
   - **The fix.** It is print-only: `row.get('analytic_s', nan)`. No metric,
     gate or episode changes.
   - **New sha256 of `evaluate_cryptoperiod.py`:** `2f8dcb3f07c1d0fd1bc795596a222d1c31382c116c971017463e7347f4f62d35`.
2. **2026-12-01, after the held-out evaluation: promotion despite the
   decision rule.**
   - **What section 6 required.** The selected model (`final_s1`) failed
     G1a on CONN_TYPE (−0.19, bar −0.2) and G2 against the best fixed
     interval (+0.14 [−0.24, +0.56]), so section 6 said: promote nothing.
   - **What was done instead.** Member 3 (Hammad) decided to promote it
     anyway, as a product decision. The comparison that decides what ships
     is the policy that ships today: the Week 3 policy costs 109.6/h on the
     same episodes, connects at ML-KEM-512, and keeps a key up to 240 min.
     The new agent costs 14.6/h, connects at 1024, and keeps a key at most
     18.6 min.
   - **The research claim stays what the gates say.** The agent ties a
     tuned fixed rotation interval; it does not beat it. Its
     network-type response is below the pre-registered bar.
   - **G5, run for the promotion:**
     - `export_onnx` parity 1.9e-6, argmax 63/63.
     - The shipped ONNX equals the evaluated numpy actor to 3.8e-6 on 500
       random states.
     - Rust `matches_every_python_policy_vector` passes.
   - **Also shipped:** the gate's `key_due` timer, ported to the Rust
     client, so the 1 h cap no longer depends on the policy.

