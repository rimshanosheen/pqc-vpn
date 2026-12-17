# Pre-registration: is there headroom in "bytes since last key change" and "time since WireGuard's last handshake"? (Member 3)

Written 2026-12-17, **before any policy below was run**. Nothing is trained
for shipping here. This decides only whether a retrain, and the contract
change it needs, is worth proposing. Edits after the freeze go in section 8.

## 1. Question

The shipped agent ties a fixed 10-minute timer (14.64 vs 14.50 cost/h). How
much could *any* policy gain from two new inputs:
- **B**: bytes sent since the last key change;
- **W**: time since WireGuard's last handshake (which tells it when a new key
  will take effect)?

## 2. Known before freezing (disclosed)

- Week 12 already reported, on the training library, 10.92 for a "volume since
  last rekey" rule against 11.06 for the per-network rule: about 1%.
- The clairvoyant optimum is about 7-8 cost/h. It knows the future, so it is a
  loose ceiling, not a target.
- **A suspected accounting error in the Week 12 world.** When WireGuard adopts
  a new key, `advance()` sets `x_prot = x_since`, which charges the new key for
  traffic sent between agreement and adoption. That traffic went out under the
  *old* key and was already charged to it. `clairvoyant_cost` does the same.
  With the correction (`x_prot = 0` at adoption), any rekey inside one 120 s
  WireGuard interval has the same effect, so W should be worth almost nothing.
  That is a prediction, made before running.

## 3. Data

- The four Week 12 *training* recordings only, as `build_segments`:
  learning and tuning seed 1, test seed 3 (new augmentation), 40 variants each.
- The Week 12 "held-out" recordings are not touched. They were scored once
  already, so they are no longer fresh; a retrain would need new recordings.
- **Limit:** four recordings from two laptops. Episode-level intervals
  describe this simulator, not the population of users.

## 4. Policies

Same episodes for all. Episodes are 4 h: 200 to learn, 100 to tune, 200 to test.

- **R0, rules on today's inputs:** fixed interval, per-network interval,
  square-root rule (grids as in Week 12). Best on tuning.
- **RV, volume rules on B:** rotate when exposure since the last key change
  (seconds + bytes / V_REF) reaches a threshold that may depend on network
  type and THREAT. Best on tuning.
- **RVW:** RV, allowed to act only late in the WireGuard interval.
- **L(inputs), a learner:** approximate policy iteration with gradient-boosted
  trees on exact simulator rollouts (rotate now against rotate 30 s later).
  It stands in for what an RL agent could learn from the same inputs. Input
  sets: today's 7; +B; +W; +B+W; and a generous set that adds 1, 5 and 15 min
  traffic averages, as a check that the conclusion isn't caused by the input
  choice. The best iterate is chosen on tuning episodes.
- **Clairvoyant:** exact dynamic programme over adoption points.

## 5. Decision rule (frozen)

Primary world: corrected accounting. Report the as-written world beside it.

- **G1, value of the inputs:** the best policy using B and W (rule or learner)
  costs at least **5%** less than the best R0, 95% paired interval excluding 0.
- **G2, value of learning:** L(+B+W) costs at least **3%** less than the best
  volume rule, 95% paired interval excluding 0.

| G1 | G2 | Action |
|---|---|---|
| yes | yes | propose the state change and a retrain |
| yes | no | the inputs help but a rule captures it: stop, report, user decides |
| no | any | little to gain: stop and tell the user |

Why 5%: cost is flat near the optimum, so a period about 35% off costs about
5%. Less than that is inside the error of the declared constants.

## 6. Sensitivity (reported, cannot rescue a failed gate)

- V_REF at 5, 25 and 125 KB/s (declared, not measured).
- Exposure counting upload **and download**. A recorded key exposes both
  directions, and the Week 12 world counts upload only.

## 7. Validity check, before any comparison

My vectorised simulator, with as-written accounting, must reproduce
`world_cryptoperiod.evaluate` for the fixed 10-minute rule on identical
episodes to within 1e-6 cost/h. If not, no result is reported.

## 8. Deviations log

Frozen text above: sha256 `16783b0cda84...103213`, 2026-12-17T09:42:25Z (with
this section reading "(none)").

1. Before the full run, a `--quick` smoke test (6 variants, 20 episodes, 2
   iterations) was run to check the code, and its output for the primary world
   was seen. No policy, grid or threshold was changed afterwards. The only code
   change was a `--world` switch, to run the five worlds in parallel.
2. 2026-12-17, after seeing the three sensitivity worlds and before the primary
   world finished: added `--loro`, a leave-one-recording-out check. Reason: all
   test episodes replay the same four recordings as the learning episodes
   (re-augmented), so a learner may recognise a recording and foresee it. Rule
   fixed now: **G2 counts as passed only if the learner also beats the best
   volume rule, pooled over the three 30-minute recordings left out in turn,
   with the 95% interval excluding 0.** This can fail the gate, not rescue it.
   The 6-minute attack recording is too short to stand alone and is always in
   the learning set.
3. The pooled unseen-recording interval was computed from the per-recording
   intervals by normal approximation, not by a bootstrap, because per-episode
   costs were not saved. "95% interval" above did not say whether episodes or
   recordings are the unit. Both are reported; they disagree.

## 9. Second round (written 2026-12-17, before it was run)

The simulator itself is now fixed (`world_cryptoperiod.py`, accounting
"corrected"): right key charged, and uploads **plus downloads** exposed.
Downloads are replayed as recorded and never scaled, unlike section 6's
approximation. The same four recordings are used, all already seen.

- Input proposed for the product: **B only**. W is run for reference.
- G1 and G2 as in section 5 (5% and 3%), applied to learner +B.
- Added: learner +B must beat the best volume rule **on each** of the three
  recordings when left out. Otherwise: no retrain until there are recordings
  from more people.
- V_REF at 5 and 125 KB/s is reported, not gating.
