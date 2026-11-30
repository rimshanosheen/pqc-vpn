# Week 11 step 3: the training world, and the decision problem solved exactly (Member 3)

Specification: `contracts/RESPONSE_SPEC.md` (D-A: ML-KEM-768 baseline; D-B:
the policy's THREAT is path threat). Code: `client/rl_agent/world_w11.py`
(world + reward), `client/rl_agent/oracle_w11.py` (value iteration), raw
numbers in `client/rl_agent/models/oracle_w11.json`, tests in
`tests/test_phase11.py`. No training has happened yet.

## 1. The legacy simulator trained on a world that doesn't exist

THREAT the shipped policy was trained on (legacy `VPNEnv`, its own training
configuration `F_ep4_full`, the shipped policy acting, 20,000 ticks) vs what
real sessions produce (the four tuning traces, 1,152 ticks, replayed through
the Week 11 detector):

| | median | 90th pct | share >= 0.5 |
|---|---|---|---|
| legacy simulator THREAT | 0.837 | 0.991 | **90.4%** |
| real combined THREAT | 0.055 | 0.284 | 3.3% |
| real path threat, benign (held 10 min) | 0.117 | 0.463 | **0%** |

Two-sample KS statistic, simulator vs real: 0.92 (combined), 0.93 (path).
The simulator starts episodes at Beta(4,1) and adds a +0.4-1.0 spike on 5%
of ticks. Real THREAT is near zero almost always.

## 2. The shipped policy is the correct answer to the wrong problem

The legacy problem, solved exactly on a grid (CPU, RAM, CONN_TYPE x 9
levels; age, THREAT x 17), compared with the shipped ONNX policy on the same
grid:

| solution | agrees with shipped policy | picks 512 | rekey share, THREAT >= 0.6 | matches the spec* |
|---|---|---|---|---|
| value iteration, gamma 0.5 (shipped model's training gamma) | **98.7%** | 88.2% | 2.7% | 1.3% |
| same, without "rekey cuts THREAT by 0.5" | 98.7% | 88.2% | 2.6% | 1.3% |
| value iteration, gamma 0.99 | 68.6% | 64.5% | 14.8% | 14.2% |
| same, without the cut | 68.3% | 64.1% | 13.2% | 14.6% |
| one-step argmax | 99.0% | 88.9% | 0.8% | 0.8% |

\* if THREAT were path threat.

- PPO learned the legacy world almost exactly (98.7%). The training was fine:
  the reward and the world were wrong, which is what Weeks 1-3 kept
  measuring as policy "weak points".
- Trained at gamma 0.5 on 4-tick episodes, the shipped agent is effectively
  a one-step bandit (99.0% agreement with the one-step argmax).
- **The rekey-cuts-THREAT effect was negligible** for the shipped
  configuration (2.7% vs 2.6%). It is removed in the new world on principle,
  but it wasn't what made the old agent wrong. Earlier write-ups, and this
  week's prompt, overstated it.

## 3. The Week 11 world

- **Path threat**: replayed from the tuning traces through the Week 11 MitM
  signature and a 10-minute hold, honouring the CPU gate. Half the episodes
  use copies with synthetic relay episodes injected into the real latency
  (U(0, A) ms per probe, A ~ U(200, 1500), 6-240 ticks; no real relay trace
  exists). 41% of injected ticks reach 0.5; 16% sit in [0.3, 0.5).
- **Key age** on the real clock: 1/720 per tick, reset by a rekey.
- **Reward = the spec**: 768 by default, 1024 at path threat >= 0.5, rekey at
  the cap (age 1.0) and not before, 512 never. CPU, RAM, latency, upload and
  connection type are observed (randomized) but don't enter it.
- **Held-out data is excluded**, pinned by a test (Member 2's v3 re-record and
  `mac-heldout-*`).

## 4. Solved exactly: matches the spec

Value iteration over (721 key-age states x 20 path-threat bins). That is the
full problem: the other five dimensions enter neither reward nor dynamics,
and no action moves the threat.

| gamma | iterations | cells | disagree with spec | disagree with one-step argmax | min Q margin |
|---|---|---|---|---|---|
| 0.5 | 34 | 14,420 | **0** | 0 | 0.150 |
| 0.99 | 2,292 | 14,420 | **0** | 0 | 0.150 |

512 is never chosen. Rekey happens only at the cap (0.14% of cells = the
age-cap row). **Why this is less impressive than it looks:** actions don't move
the path threat, and the reward separates into a KEM part and an age part,
so the optimum is essentially the spec by construction. What value iteration
rules out is a long-horizon effect (rekeying early, anticipating the cap)
pulling the optimum away from it. The real tests are training (step 4: does
PPO find this?) and the closed loop (step 5: does the live path, with gating,
persistence and the gate, behave like it?).

## 5. Risks carried into steps 4 and 5

1. **A thin margin on the hotspot.** The held benign path threat sits at
   **0.463 for long stretches** on Member 2's Jazz hotspot (the MitM peak,
   extended by the hold), 0.037 under the escalation line. The trained
   policy's boundary must be sharp there; step 5 measures false escalations
   on exactly that trace.
2. **Path evidence can't appear while CPU >= 0.7** (Layer 2 gated off). The
   hold keeps evidence already seen.
3. **The relay episodes are synthetic.** The detector's 280 ms line decides
   what counts as a relay; the training world inherits that choice.
4. **Renegotiation resets the key age live but not in the sim** (no in-force
   algorithm in the state). The sim never under-rekeys because of this.
