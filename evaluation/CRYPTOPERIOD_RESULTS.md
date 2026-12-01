# Results: the adaptive-cryptoperiod agent (Week 12, Member 3)

Pre-registration: `evaluation/PREREGISTRATION_cryptoperiod.md`. Raw numbers:
`evaluation/results/cryptoperiod_heldout.json`. Run 2026-12-01.

## Outcome: failed two gates, shipped as a logged deviation

The agent fails two gates:

- **G1:** CONN_TYPE moves the rotation period by log ratio −0.19, against a
  bar of −0.2.
- **G2:** it ties the best fixed interval instead of beating it.

Under the pre-registered decision rule, nothing would be promoted.
**Member 3 decided to ship it anyway**, as deviation 2 in the
pre-registration. The reason is a product comparison: against what ships
today, the agent is better on every axis measured here (table below).

The claim is limited to what the gates show. The agent learned a rotation
schedule from data that matches a tuned fixed interval, and it adapts the
schedule to threat and network type. It does not beat a tuned rule.

What changed in the client:

- **`client/rl_agent/models/ppo_vpn_agent.{zip,onnx}`** is `final_s1`
  (sha256 `afef6a91…` for the zip). The Week 3 policy is kept in
  `models/legacy/`.
- **Contracts regenerated:**
  - `policy_test_vectors.json`
  - `decision_gate_vectors.json`, with 3 new `key_due` cases
  - `manifest.json`
- **The R4 key-age timer is ported to the Rust gate.**
  `DecisionGate::update(probs, key_due)`, where `Agent::step` passes
  `TIME_SINCE_REKEY >= 1.0`. A key at the 1 h cap is rotated whatever the
  policy says.
- **Rust agent and session tests** now describe the new agent: connects at
  1024, rotates an ageing key on the same session, and the timer at the
  cap. These are Member 1's tests, so they should review them.
- **The `RESPONSE_SPEC.md` R4 amendment** needs Members 1 and 2 to sign off.

## What the Week 3 policy did (the status quo before Week 12)

These numbers come from the same held-out episodes, replayed through the
real `DecisionGate` as the Rust client runs it:

- It connects at **ML-KEM-512** and holds 1024 on 0.008% of ticks.
- It renegotiates about **7 times per 4 h**: level flips, not rotations.
- The worst key age is **240 min**, meaning some 4 h sessions never rotate.
  The 1 h rotation cap (R4) was a timer in the Python gate (`key_due`) only.
  Until Week 12 the Rust client had no equivalent, so nothing but the policy
  enforced it.
- It costs **109.6/h** in this world, 7.5× the RL agent.

## Gates (selected model: `final_s1`, chosen by the pre-registered rule)

None of seeds 0-2 passed G1 on the sweeps, so the lowest selection cost
(seed 1, 11.14/h) was evaluated.

| gate | threshold | result | |
|---|---|---|---|
| G1a THREAT 0→1 | log ratio ≤ −0.2 | −0.39 (14.1 → 9.5 min) | pass |
| G1a CONN_TYPE wired→cellular | ≤ −0.2 | −0.19 (15.4 → 12.8 min) | **fail** |
| G1b CPU_LOAD 0→1 | \|·\| ≤ 0.2 | −0.13 | pass |
| G1b RAM_AVAIL 0.1→0.9 | \|·\| ≤ 0.2 | +0.02 | pass |
| G2 vs fixed hourly | CI < 0 | −26.9 [−32.0, −22.4] | pass |
| G2 vs best fixed (10 min) | CI < 0 | +0.14 [−0.24, +0.56] | **fail** |
| G3 ML-KEM-1024 | ≥ 0.99, 0 renegotiations | 1.000, 0 | pass |
| G4 worst key age | ≤ 65 min | 18.6 min | pass |
| G5 parity | | not run (no promotion); the export path was verified on dev model d4H: 4,932 params, parity 3.8e-6 | n/a |

G1 on the other seeds:

| seed | THREAT | CONN_TYPE | CPU_LOAD |
|---|---|---|---|
| 0 | −0.15 | −0.16 | −0.10 |
| 2 | −0.05 | −0.16 | −0.02 |

Every seed has the right sign on every gated parameter; the magnitudes are
too small.

## Held-out cost (100 episodes × 4 h; baselines tuned on training traces only)

| policy | cost/h | rotations/h | median period | worst key age | 1024 share |
|---|---|---|---|---|---|
| fixed 60 min (R4 as specified) | 41.58 | 0.80 | 60.0 min | 62.9 min | 1.000 |
| fixed 10 min (best on training) | 14.50 | 6.10 | 10.0 min | 13.9 min | 1.000 |
| per network type, 20 / 10 / 7.5 min | 14.73 | 5.88 | 10.9 min | 21.9 min | 1.000 |
| square-root rule ×1.5 | 14.42 | 5.87 | 9.3 min | 45.0 min | 1.000 |
| shipped Week 3 policy | 109.57 | 1.79 | 56.1 min | 239.9 min | 0.000 |
| **RL agent** | **14.64** | **4.73** | **13.1 min** | **18.6 min** | **1.000** |
| clairvoyant (knows the future) | 8.16 | | | | |

Paired differences, RL minus baseline (95% bootstrap CI):

| baseline | RL − baseline, cost/h |
|---|---|
| hourly | −26.94 [−32.05, −22.36] |
| best fixed | +0.14 [−0.24, +0.56] |
| per-network | −0.09 [−0.52, +0.35] |
| square-root rule | +0.22 [−0.31, +0.77] |

The RL agent and the three tuned rules are statistically tied. The agent
reaches the tie with fewer handshakes (4.7/h against 5.9-6.1/h) and fewer
failed ones (0.87 against 1.39-1.73 per episode).

## What the agent learned

From recorded traces, with no rule telling it any of this:

- **Threat and network type shorten the key's life.** At THREAT 1.0 it
  rotates every 9.5 min, against 14.1 min at THREAT 0. On cellular it
  rotates every 12.8 min, against 15.4 min wired.
- **A threat explained by an upload counts less.** At THREAT 0.8 it rotates
  every 10.7 min at 10 KB/s but every 12.3 min at 1 MB/s. In the data, a
  high THREAT during a big upload is the exfiltration layer, not a relay:
  P(relay) is 6-11% there, against 31% overall. A new key buys nothing
  against exfiltration.
- **CPU and RAM are ignored.** A handshake costs the same on a busy device
  (STEP0B M1). The Week 2 reward invented that cost, which is why the
  shipped policy ignores threat.
- **The 5 s upload rate is ignored too.** On bursty traffic, reacting to it
  costs more than it saves: rules that do lose 4-30% on the training
  library.

## Why it ties instead of wins

1. **The headroom left is future knowledge.** The clairvoyant's advantage
   comes from knowing:
   - when WireGuard will next handshake (a new PSK takes effect only then,
     0-120 s later);
   - when the next upload burst comes;
   - when a handshake will fail.

   None of these is in the 7-dim state.
2. **The cost is flat near the optimum.** Under the square-root law, a
   period 30% off costs about 4% more. The training signal for "a little
   shorter on cellular" is correspondingly weak, which is why CONN_TYPE
   lands at −0.19 instead of the −0.5 to −0.7 the rules use.
3. **What the state can tell about volume is weak.** Volume *since the last
   rekey* helps (training library: 10.92 against 11.06 for the per-network
   rule), but the state carries only the 5 s rate.

## Findings to keep (they apply to any future agent on these traces)

- **The recorded CPU level identifies the machine.** The Mac trace runs at
  0.43 against ~0.07 for Windows, and has more traffic, so corr(CPU, log
  upload) = 0.29. Dev run d2C learned "busy CPU → rotate sooner" from it.
  Re-levelling CPU per augmented variant fixes it (correlation 0.06).
- **THREAT ≥ 0.5 means a relay only 31% of the time on the training
  library.** A world that prices THREAT directly teaches the agent to fight
  exfiltration with key rotation.

## What would give the agent real headroom

These are contract changes for the team, not new rewards:

1. ~~Port the `key_due` timer (R4) to the Rust gate.~~ Done in Week 12
   (above).
2. **Force a WireGuard handshake after `rotate_psk`** (STEP0B phase E). That
   removes the 0-120 s adoption lag, the largest piece of the clairvoyant
   gap.
3. **New state inputs.** Bytes since the last rekey, and time since
   WireGuard's last handshake (`wg show latest-handshakes`). Both are
   `state_vector.json` changes.
4. **Path selection as the next RL job** (`RL_NEXT_JOB_PROPOSAL`): a
   decision with a measured, state-dependent cost.

## Also changed this week

- **`desktop/src-tauri/src/device_state.rs` (Member 1's area, please
  review).** A Mac on Wi-Fi reported CONN_TYPE = 0.0 (wired), because the
  Wi-Fi interface is `en0`, which the name rule reads as wired. The client
  now reads `networksetup -listallhardwareports` once and classifies by
  hardware port. Three tests were added, and the 44 desktop unit tests
  pass. The recorded macOS traces can't show this bug: `record_detector.rs`
  writes 0.0 placeholders for RAM, UPLOAD, CONN_TYPE and key age in their
  `state` field. The world doesn't read that field; it uses the raw CPU,
  latency, upload and THREAT series.
