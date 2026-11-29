# Week 10 evaluation — pre-registration

**Author:** Member 3 (RL agent & anomaly detection track)
**Written:** 2026-11-30, before any confirmatory data was collected.
**Frozen by:** the git commit that adds this file. Everything collected after
that commit is confirmatory; anything that departs from this plan is logged in
section 11 (deviations) with the reason, and is never silently folded in.

Pilot data (section 1) informed the sample sizes and some predictions. It is
kept under `evaluation/pilot/` and is **excluded** from every confirmatory
table.

---

## 0. The question

Does the trained RL agent beat three baselines — (a) classical WireGuard with
no post-quantum PSK, (b) static ML-KEM-768, (c) `rule_based_policy` — on
measures **outside its own reward function**: connection latency overhead,
CPU cost, and security exposure? Measured on the real system and on real
recorded session traces, not on `VPNEnv` samples.

Why outside the reward: `client/rl_agent/evaluate.py` compares the policies
on simulated episode return, which is the quantity PPO maximised, so the agent
wins it by construction. The registry's `security` scalar (0.70 / 0.85 / 1.00)
and `cpu_cost` (0.5 / 1.0 / 2.0) are the reward's own inputs and are not used
as outcome measures anywhere below.

## 1. What the pilot showed (2026-11-29/30, excluded from results)

| Pilot | n | Result | Consequence for the design |
|---|---|---|---|
| Per-call crypto, M2, `crypto_samples` | 300/op | ML-KEM ops 31–99 µs, sd ≤ 4 µs; ML-DSA-65 sign p50 0.37–0.45 ms, **p99 ≈ 2.5 ms**; whole-handshake crypto p50 0.76 ms (512) → 0.94 ms (1024) | Per-call raw samples, not criterion means, are the primary crypto data (the tail matters). n = 2000/op. |
| criterion, fixed message | — | ML-DSA sign 0.99 ms vs 0.16 ms on two single transcripts | Deterministic signing + rejection sampling: a fixed-message bench measures one draw. Bench fixed to sign a fresh transcript per iteration. |
| liboqs 0.15.0, same M2 | 300/op | ML-KEM ≈ 2–2.4× faster, ML-DSA sign ≈ 2.5–3× faster than `core`'s RustCrypto crates; verify slower | External check E1 needs an explanation of a ~2–3× gap, stated in advance (section 9). |
| WAN handshakes, Mac Wi-Fi → droplet | 6 rounds × 3 levels | ping RTT 145 ms; handshake ≈ 450–520 ms (≈ 3 RTT); paired 1024−512 robust sd ≈ 32 ms, raw sd 129 ms, outliers to 1 s | A 0.2 ms crypto difference cannot be resolved as a difference over the WAN. The level comparison over the WAN is an **equivalence** test (H2). n = 60 rounds. |
| Loopback handshakes, Mac | 3 rounds | 2.9–4.8 ms per handshake vs ~1 ms of crypto | Something other than crypto costs ~2–3 ms locally; the pcap decomposition must show what. |
| Hardware counters | — | `perf stat` cycles/instructions `<not supported>` in the OrbStack VM; macOS needs root (kperf) | Cycle counts are attempted on the droplet only; everywhere else CPU **time** (getrusage, task-clock) is the CPU measure. |
| Linux trace, `threat` (localhost scan + uploads), VM | 1 × 8 min, 94 ticks | Replay fidelity 100% (connect level, raw choice, in-force; TSR error 3e-4). THREAT bursty: ≥ 0.5 on 19% of ticks (uploads); `distinct_ports` 0–1 throughout: an nmap connect-scan of closed ports on 127.0.0.1 completes and is reset **between** the client's 5 s `/proc/net/tcp` snapshots, so Layer 2 never sees it. Agent stayed at 512 (wired, as Week 9 predicts); `rule_based` rekeyed 6× but never escalated (THREAT 1.0 > 0.7 picks rekey-now, whose escalation target from a one-hot is 512); with `CONN_TYPE` = 1.0 the agent escalates 180 s after onset. CPU_LOAD 0 on 82% of ticks (light load on 7 vCPUs). A ~30 s cargo build overlapped this pilot. | Scan target changed to 192.0.2.1 (RFC 5737, unanswered SYNs stay in `SYN_SENT`; checked: ~100 visible per snapshot at parallelism 100). The localhost blind spot is a finding (snapshot-based scan detection misses fast-reset scans). Session lengths and counts set in 6.1. |
| macOS client signal path | 1 short trace | Wi-Fi `en0` classified as wired (`CONN_TYPE` 0.0); `RAM_AVAIL` reads 0.0; `traffic.rs` has no macOS implementation of TCP connections, retransmits or DNS | Per-tick traces are recorded on Linux (the VM), where the full Layer 2 input path exists. The macOS gaps are reported as findings, not fixed here (Member 1's code). |

## 2. Policies under comparison

All four see the same input. Replay mechanics in `evaluation/analysis/replay.py`.

| Policy | Connect | Each 5 s tick |
|---|---|---|
| `agent` | `best_kem(logits)` on the first reading (`core/src/rl/agent.rs`) | shipped `ppo_vpn_agent.onnx` → softmax → `DecisionGate` (Python reference; parity with the Rust gate is pinned by `contracts/decision_gate_vectors.json`) |
| `rule_based` | same rule as `agent` on a one-hot vector | `client.rl_agent.evaluate.rule_based_policy` → one-hot probabilities → the **same** `DecisionGate`, so both adaptive policies get identical debouncing and rekey cooldowns |
| `static_768` | ML-KEM-768 | nothing; one PSK for the whole session |
| `classical` | no post-quantum handshake | nothing; WireGuard's own X25519 handshake only |

WireGuard's own 1-RTT handshake and its 2-minute session-key rotation run in
**all four** configurations and are identical across them, so they are not
counted as overhead of any policy. The PSK only enters WireGuard's handshake;
the data plane (ChaCha20-Poly1305 per packet) is identical in all four.
Therefore the policies differ only in **control-plane** costs: the PQ
handshakes they trigger and (for `agent`) one ONNX inference per tick.

## 3. Instruments and raw inputs

Nothing below takes a summary as input.

| Raw input | Instrument | Where |
|---|---|---|
| Per-call crypto durations | `core/examples/crypto_samples.rs` (one row per call, fresh inputs, shuffled op order) | `raw/crypto/*.csv` |
| Per-call liboqs durations (same CPU) | `evaluation/scripts/liboqs_reference.py` | `raw/crypto/liboqs_*.csv` |
| criterion samples (cross-check) | `cargo bench -p vpn_core --bench crypto`; per-sample `sample.json` copied verbatim | `raw/criterion/` |
| Per-handshake wall + process CPU time | `core/examples/hs_timing.rs` | `raw/hs/*.jsonl` |
| Packets of every measured handshake | tcpdump, client side (and server side where access allows), port 51821 only | `raw/pcap/` (hash + location in `raw/MANIFEST.json` when > 5 MB) |
| Server's own view of each handshake | droplet `/var/lib/pqc-vpn/sessions.jsonl`, raw lines for the measurement windows | `raw/server/` |
| Per-tick state sequences | `desktop/src-tauri/examples/record_trace.rs` under `scripts/vm_scenario.sh` | `raw/traces/*.jsonl` |
| Server CPU per handshake | `perf stat -e task-clock,cycles,instructions -p <server pid>` over a counted batch | `raw/server/perf_*.txt` |

Every raw file's SHA-256 is recorded in `raw/MANIFEST.json`.

## 4. Metrics — exact definitions

### 4.1 Latency (ms)

- **Connect latency** = `hs_timing` `wall_ns`: `TcpStream::connect` start →
  `ServerFinish` verified, on the client.
- **Overhead vs classical** = connect latency of the PQ handshake. The
  classical baseline performs no PQ handshake, so its overhead is 0 by
  construction; WireGuard's own handshake is common to all four (section 2).
- **Decomposition** (from pcaps, `analysis/pcap_decompose.py`): `syn_rtt`,
  `total`, `wire_minus_syn_rtt = total − syn_rtt`, `hello_exchange`,
  `client_gap`, `finish_exchange`, and on server-side captures
  `server_hello_proc` and `server_finish_proc`; bytes, data segments and
  retransmitted segments per message; MSS.
- **Round trips**: a handshake is "3-RTT" if `sh_spread < 0.25 × syn_rtt`
  and no retransmitted segment; otherwise the extra flights are counted.
- **Per-policy session overhead** = Σ over that policy's handshakes in a
  replayed session of the measured median connect latency at that level and
  scenario. Only the **connect** handshake is user-visible (rekeys hot-swap the
  PSK without dropping the tunnel); both totals are reported.

### 4.2 CPU (µs of CPU time)

- **Per-handshake crypto CPU** = `crypto_samples` op `handshake` (both sides,
  in protocol order, through `core::crypto::hybrid_kem`).
- **Per-handshake client process CPU** = `hs_timing` `cpu_user_ns + cpu_sys_ns`
  (includes TCP stack and syscalls).
- **Per-tick policy CPU** = criterion `policy/onnx_logits` (agent only; the
  rule-based baseline's few comparisons are counted as 0).
- **Per-policy CPU per session-hour** = Σ handshakes × per-level crypto CPU
  median + ticks × per-tick policy CPU, normalised to one hour.

### 4.3 Security exposure (no reward-function quantities)

- **NIST category** in force: classical 0, ML-KEM-512 1, ML-KEM-768 3,
  ML-KEM-1024 5 (FIPS 203 §8).
- **Time-weighted NIST category** = Σ category × tick interval / session length.
- **Elevated threat** = recorded `THREAT ≥ 0.5`.
- **Threat onset** = first tick of the first run of ≥ 3 consecutive (15 s)
  elevated ticks.
- **Onset → escalation** = seconds from onset until the category in force first
  exceeds the category at onset. If it never does before the trace ends, the
  value is **right-censored** at trace end and reported as such (never dropped,
  never imputed).
- **Onset → first key rotation** = same, for any rekey or renegotiation.
- **Fraction of elevated time at category ≥ 3** = Σ intervals with elevated
  threat and category ≥ 3 / Σ intervals with elevated threat.
- **Bytes under each key** = bytes sent + received by the device (recorded
  `upload_bytes_per_sec + download_bytes_per_sec` × interval) within each key
  epoch (connect → next handshake → …). Reported: max and mean bytes per key,
  number of epochs, and the fraction of bytes under any PQ key (classical: 0).
  *Assumption, stated in advance:* device traffic stands in for what a
  full-tunnel VPN would carry; the current client config routes only
  10.8.0.0/24.

## 5. Scenarios and how each is produced

All scripted in `scripts/vm_scenario.sh` (Linux VM, OrbStack `pqceval`,
Ubuntu 24.04 arm64, 7 vCPU, on the same Apple M2) unless stated. Every change is reverted on exit.

| Scenario | Produced by | Used for |
|---|---|---|
| `idle` | nothing added | traces; WAN latency (Mac Wi-Fi and VM) |
| `threat` | loop: `nmap -sT -p 1-1000 --min-parallelism 100 --max-rate 300 --max-retries 0 192.0.2.1` (RFC 5737 TEST-NET-1, nobody's address), 20 s pause, 200 MB upload to the host over eth0, 20 s pause | traces |
| `constrained` | `stress-ng --cpu $(nproc) --cpu-load 90 --vm 1 --vm-bytes 60%` (traces); `stress-ng --cpu $(nproc) --cpu-load 90` (handshake cell `cpu`) | traces; handshake latency under CPU load |
| `lossy1`, `lossy5` | `tc qdisc replace dev eth0 root netem loss 1%` / `5%` (VM egress only) | handshake latency over the real WAN path |

The droplet is never modified: no netem, no stress, only read-only
observation (section 3).

## 6. Design, sample sizes, warm-up, stopping rule

- **Ordering.** Handshake levels are interleaved as randomized complete blocks
  (every round runs each level once, order shuffled per round from a fixed
  seed), rather than strict ABAB, which would give one level a fixed position.
  Loss conditions in the VM are interleaved in blocks
  `0%, 1%, 5%, 0%, 1%, 5%, …` of 5 rounds each.
- **Crypto:** n = 2000 calls per (op, level) per host, 50 warm-up rounds
  discarded.
- **Handshake latency:** n = 60 rounds per cell (from the pilot: robust sd of
  paired differences ≈ 32 ms; TOST at ±15 ms, α = 0.05, power 0.8 needs ≈ 40).
  3 warm-up rounds discarded. Pace 2.5 s per handshake (under the droplet's
  30/min per-IP limit). Loopback/local cells: n = 300 rounds.
- **Traces:** fixed session count and length per scenario, set in section 6.1
  from the trace pilot, then not changed.
- **Stopping rule.** Fixed n, no optional stopping, no re-runs to "fix" a
  result. If more than 10% of a cell's handshakes fail, that cell is stopped
  and reported as failed with the error counts. A run interrupted by something
  outside the experiment (machine sleep, network outage) is discarded **whole**
  and re-run once; the discard and its reason are logged in section 11.
- **Drops.** Every table reports n collected, n warm-up discarded, n failed.

### 6.1 Trace sessions (fixed from the trace pilot)

| Scenario | Sessions | Length | Why |
|---|---|---|---|
| `threat` | 3 | 30 min | where the policies can differ; the pilot's threat cycle is ~1.5 min, so 30 min holds ~20 cycles |
| `idle` | 2 | 20 min | no rotation is triggered in 20 min by either adaptive policy unless THREAT rises (rule-based rekeys at TSR > 0.9 = 54 min; beyond any session here) |
| `constrained` | 2 | 20 min | above the 70% CPU gate Layer 2 is off by design, so THREAT comes from Layer 1 alone |
| `lossy5` | 1 | 20 min | the retransmit signature's input; `lossy1` dropped for time (1% loss is unlikely to cross the 0.25 retransmit threshold) |

Run order, interleaved so time-of-day drift spreads over scenarios: threat-1,
idle-1, constrained-1, threat-2, lossy5-1, idle-2, constrained-2, threat-3.
Each session connects to the droplet (real handshakes), 15 s after the
scenario's load starts. Nothing else runs in the VM during a session.

### 6.2 Other cells

| Cell | Where | n |
|---|---|---|
| Crypto per call | M2 (macOS) and VM (Linux) | 2000 / op / host |
| liboqs reference | M2 | 2000 / op |
| criterion cross-check | M2 | default 100 samples |
| `vm-wan-{loss0,loss1,loss5,cpu}` | VM → droplet, real WAN, `vm_handshake_cells.sh wan 60` | 60 rounds × 3 levels each |
| `vm-loopback` | VM → local server on 127.0.0.1 | 300 rounds × 3 levels |
| `wifi-home` | Mac Wi-Fi → droplet, client + server pcaps, `mac_capture_wifi.sh` | 60 rounds × 3 levels |
| Server CPU per handshake | droplet: `/proc/<pid>/stat` utime+stime over a counted batch (perf if already present) | the `wifi-home` batch |

## 7. Hypotheses (direction stated in advance)

Primary hypotheses are marked **P**. Every hypothesis is marked confirmed or
refuted in the write-up.

- **H1 (P, cost model).** The per-handshake crypto CPU ratio ML-KEM-1024 :
  ML-KEM-512 is **below 1.5×** on every host measured, whereas `algo_registry`
  assigns `cpu_cost` 2.0 : 0.5 = 4×. (Pilot: 1.23× on the M2.) Reason:
  ML-DSA-65 signing, identical at every level, dominates.
- **H2 (P, WAN latency).** Over Wi-Fi to the droplet with no added loss,
  connect latency is **equivalent** across the three levels: the 90% bootstrap
  CI of the paired HL shift (1024 − 512, and 768 − 512) lies within ±15 ms.
- **H3 (round trips).** Every level completes in 3 RTTs with no loss: no
  level's ServerHello exceeds 10 × MSS, and `sh_spread < 0.25 × syn_rtt`.
  Predicted on-wire sizes: ClientHello 905 / 1289 / 1673 B, ServerHello
  4168 / 4488 / 4968 B; with MSS 1448 that is 1 / 1 / 2 and 3 / 4 / 4 segments.
- **H4 (loss).** At 5% loss, p95 connect latency is higher than at 0% for
  every level, and the paired HL shift 1024 − 512 is **positive** (more
  segments, more chances to hit a loss), with a 95% CI excluding 0.
  *Low confidence; stated so that it can fail.*
- **H5 (P, security under threat).** On the recorded Linux traces (classified
  wired), in the `threat` scenario the agent's fraction of elevated-threat
  time at category ≥ 3 is **lower** than `rule_based`'s and `static_768`'s,
  and its onset → escalation time is censored (no escalation) in most sessions.
  Reason: Week 9 showed that on a wired link THREAT alone caps security need
  at 0.70, ML-KEM-512's own floor.
- **H6 (P, CPU is not a discriminator).** Every PQ policy's control-plane
  CPU is **below 50 ms per session-hour** in every scenario (≈ 0.0014% of one
  core), so CPU cost cannot separate the policies in practice.
- **H7 (bytes per key).** In `threat`, `rule_based` and `agent` each have a
  lower max-bytes-per-key than `static_768` (which has one epoch).
- **H8 (idle).** In `idle`, `agent` and `rule_based` both stay at category 1
  for the whole session, so `static_768` has the higher time-weighted
  category.
- **H9 (decomposition, loopback).** The ~2–3 ms of local handshake time beyond
  crypto is **not** crypto: in loopback pcaps, `client_gap` and the server
  processing intervals together account for < 1.5 ms, and the remainder sits in
  inter-message waits.

Secondary analysis (labelled as such, not hypothesis tests): replay of the
same traces with `CONN_TYPE` overridden to Wi-Fi (0.5) and cellular (1.0).
`CONN_TYPE` is a discrete interface classification, not a measured signal,
and the macOS client misclassifies Wi-Fi as wired (section 1), so how the
policies behave on a correctly classified link is decision-relevant.

## 8. Statistical methods

- Every latency and CPU result: n, p50, p95, p99, mean.
- CIs: percentile bootstrap, 2000 resamples, seed 20261130
  (`analysis/stats.py`).
- Paired comparisons: one-sample Hodges–Lehmann estimator of the per-round
  paired difference, with a bootstrap CI over rounds.
- Equivalence (H2): TOST at α = 0.05 via the 90% bootstrap CI of the HL shift,
  margin ±15 ms (≈ 10% of the measured Wi-Fi RTT).
- Trace metrics are deterministic given a trace; their variation is between
  sessions. With few sessions per scenario, between-policy comparisons are
  reported per session (paired, same trace) and as HL over sessions, and the
  CI width is reported without claiming significance where it includes 0.
- No multiple-comparison correction is applied to secondary results; they are
  labelled secondary.

## 9. External checks (pass/fail criteria fixed now)

- **E1 — published reference implementations.** PASS if each `core` op's
  median is within 3× of liboqs 0.15.0's median for the same op, run on the
  same CPU by `liboqs_reference.py`. The pilot already shows a 2–3× gap. The
  explanation stated in advance: `core` uses the portable RustCrypto `ml-kem`
  0.2 and `ml-dsa` 0.1 crates, while liboqs ships architecture-optimised
  (NEON / AVX2) implementations. Published eBACS / liboqs `speed_kem` figures
  for a comparable CPU are cited where found, as a secondary reference.
- **E2 — standards.** PASS if, in every captured handshake, the
  wire-dissected ML-KEM encapsulation key, ciphertext and ML-DSA-65 signature
  lengths equal FIPS 203 Table 3 / FIPS 204 Table 2 exactly (ek 800/1184/1568,
  ct 768/1088/1568, sig 3309) and both X25519 keys are 32 B.
- **E3 — two independent instruments.** For handshakes captured client-side
  with matching droplet `sessions.jsonl` records: the client-derived server
  interval `ch_to_sf_first − syn_rtt` vs the server's `handshake_ms`. PASS if the
  median absolute disagreement ≤ 5 ms and the p95 ≤ 20 ms. Not run if droplet
  access is unavailable (reported as not run, not as passed).
- **E4 — prior work.** PASS if the measured pattern matches the qualitative
  findings of Paquin, Stebila & Tamvada (PQCrypto 2020): at low loss,
  handshake latency is dominated by the network and the PQ parameter choice
  changes it negligibly; as loss rises, larger messages degrade the tail
  more. And of Hülsing et al., *Post-Quantum WireGuard* (IEEE S&P 2021): the
  post-quantum handshake's computational cost is small next to a WAN round
  trip. Any disagreement is reported and explained.
- **E5.** Every hypothesis in section 7 is marked confirmed or refuted.

## 10. Internal validity checks

- **Replay fidelity.** Replaying `agent` on each recorded trace must reproduce
  the live session: same connect level, ≥ 99% agreement on `raw_choice` and on
  `in_force`, recomputed TIME_SINCE_REKEY within 0.01 of the recorded value.
  Disagreements are reported per trace.
- **Server log vs client record.** Each `hs_timing` record must have a
  matching server `handshake` record (same peer key, same algo); unmatched
  records are counted.

## 11. Deviations

*(None yet. Every departure from this plan after the freeze commit is logged
here with date and reason.)*
