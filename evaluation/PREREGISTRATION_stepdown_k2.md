# Pre-registration: when should the agent step down from ML-KEM-1024? (Week 11, Member 3)

Written 2026-11-30, before any measurement below. Edits after the freeze go
in the deviations log.

## 0. The decision, and why it is the agent's new job

- **D-A is now ML-KEM-1024 by default** (user, 2026-11-30; `contracts/RESPONSE_SPEC.md`).
  The agent keeps choosing the algorithm, but the choice that matters is
  no longer when to escalate. It is:
  - when to **step down** to 768, because 1024 is not getting through
    (deliverability);
  - when it **must not** step down, because a path adversary may be
    blocking 1024 on purpose (a downgrade attack).
- **Code facts that shape the costs:**
  - **Timeouts:** client and server give up on a handshake after 10 s
    (`core/src/protocol/transport.rs:30`, `server.rs:35`; `test-client`
    uses the same 10 s).
  - **A failed rekey or escalation is silent:** the session keeps its old
    keys and algorithm (`core/src/session/mod.rs:149`).
  - **The server refuses a rekey that downgrades** (step 0b's smoke run).
  - **The desktop client has no fallback today.**
- **Prior art (to cite):** TLS's insecure version fallback (POODLE, 2014)
  was answered by RFC 7507 (`TLS_FALLBACK_SCSV`), and later by removing
  fallback altogether. A step-down policy is therefore a security
  mechanism, and is judged as one.

## Part 1. Testbed measurements (`evaluation/testbed_k2/`)

### Topology

- **Three containers on one kernel (OrbStack):** client, router, server.
  - The server is Member 2's image built unmodified (`testbed-w11` tag),
    plus `iptables`.
  - The router forwards between two Docker networks. Its interface MTU,
    with ICMP "fragmentation needed" dropped, makes a real PMTU black
    hole: packets over 1438 B with DF set are discarded, and nobody is
    told.
- **Client:** Member 2's `test-client`, with a fixed WireGuard key and the
  10 s timeouts.

### Factors

- **Path:**
  - `none`: MTU 1500;
  - `up`: client→server MTU 1438, the campus case;
  - `both`: both directions 1438.
- **Client black-hole detection:** `tcp_mtu_probing` = 0 (the Linux
  default, believed to match Windows' `EnablePMTUBHDetect=0`; not verified
  on Windows) or 1 (probing, closer to macOS).
- **Server MSS clamp:** off, or on. "On" emulates Member 2's
  `TCP_MAXSEG 1200` on the wire with `iptables TCPMSS --set-mss 1200` on
  the server, applied to the client's SYN and to the server's SYN-ACK.
- **Level:** 512, 768, 1024.
- **Fixed:** the server's own `tcp_mtu_probing` stays at 0 (Linux
  default). The droplet's value is observed in the real-path run.

### Blocks

| block | design | n |
|---|---|---|
| B1 deliverability | path × detection × clamp × level (36 cells), order shuffled within each path×detection×clamp block | 20 per cell |
| B2 loss | path none, clamp on, detection 0; loss {0, 5, 10, 20}% each way (netem on the router); level × loss | 30 per cell |
| B3 constrained CPU | path none, clamp on; client limited to 5% of one CPU (`--cpus 0.05`); level | 30 per level |
| B4 data plane (reported, not judged) | path up, clamp on; after a handshake, a WireGuard tunnel; pings through it with 1200 and 1392 B payloads at the default tunnel MTU (1420), then 1200 and 1330 B at tunnel MTU 1358 | 20 per size |

### Predictions (from the code and the sizes in step 0a)

ClientHello TCP payloads are 905, 1289 and 1673 B. Without the clamp, the
segments are at most 1448 B, i.e. 1500 B IP packets. The ServerHello
carries a 3309 B ML-DSA-65 signature, so it spans several full segments at
every level.

| id | cells | prediction | judged as |
|---|---|---|---|
| K1 | path none, any detection or clamp | all levels succeed; medians within 5 ms of each other | ≥ 19/20 ok per cell; max − min of medians < 5 ms |
| K2 | path up, clamp off, detection 0 | 1024 **fails** (10 s timeout); 512 and 768 succeed with no stall | 1024: ≥ 19/20 fail, median 10 ± 1 s; 512/768: ≥ 19/20 ok, median < 100 ms |
| K3 | path up, clamp off, detection 1 | 1024 succeeds after a stall; 512 and 768 do not stall | 1024: ≥ 18/20 ok and median > 200 ms; 512/768 median < 100 ms. The stall length is reported |
| K4 | path both, clamp off, any detection | **every level fails**: the server's ServerHello segments are dropped, and the server does not probe. Stepping down does not help | ≥ 18/20 fail in each of the six cells |
| K5 | clamp on, every path and detection | every level succeeds without a stall: the clamp fixes both directions | ≥ 19/20 ok and median < 100 ms in all 18 cells |
| K6 | B2 | 768 and 1024 do not differ materially at any loss rate | per loss rate: Fisher exact p > 0.05 on failures, and the median of 1024 is within 25% of 768's. A 20% loss failure is reported as such |
| K7 | B3 | the level costs little even on a starved CPU | the median of 1024 minus that of 768 is < 10 ms, or < 10% of 768's median |
| K8 | B4 | at tunnel MTU 1420, a 1392 B ping makes a 1480 B outer packet. If WireGuard's outer packets carry DF, the `up` path drops it (a data-plane black hole, whatever the KEM); if not, the router fragments it and it arrives. Which one happens is the measurement. At tunnel MTU 1358, every size fits the path | reported only (for Member 2) |

A prediction that fails is reported as failed, and Part 2 then uses the
measured numbers.

## Part 2. Headroom for a learned step-down policy

### Model (code: `evaluation/analysis/stepdown_headroom.py`, frozen with this file)

- **Session:** 1 hour on one network.
- **Decision epochs:** t = 0, 10, 20, … s, until connected. An attempt
  takes its measured time, or 10 s when it fails.
- **Actions:**
  - attempt at 1024;
  - attempt at 768;
  - wait one epoch (fail closed).
- **No disconnect, no background retries.** Once connected, a session
  stays connected. Classes are fixed within a session, so background 1024
  retries after a 768 connect could never succeed; they are left out.
  512 is excluded (D-A).
- **Session length:** the session is the library episode (5 s ticks), and
  J is scaled to per hour.
- **Hidden network class:**
  - `ok`;
  - `bh1024`: only 1024 is blocked. Its outcome comes from cell K2 or K3,
    depending on detection;
  - `bhall`: everything is blocked (K4). Every policy pays the same full
    outage here, so it can't create headroom. It is reported from Part 1
    and left out of the Part 2 prior.
- **Hidden adversary:**
  - `none`;
  - `dropper+evidence`: blocks 1024 and passes 768, and is also a relay,
    so the session's path-threat trace is a relay-window trace from the
    step 3 library;
  - `silent dropper`: blocks 1024 and passes 768, on a benign trace. Its
    observations are identical to `bh1024`.
- **Clamp:** with the clamp on, outcomes come from the K5 cells, and only
  the adversary can block 1024: a dropper can drop clamped segments too,
  by size or by flow.
- **Cost per session-hour:** J = w · outage_s + exposure_s + ε · benign768_s,
  with ε = 0.001.
  - outage_s: seconds with no tunnel;
  - exposure_s: seconds connected at 768 while an adversary is present
    (what the adversary wanted);
  - benign768_s: seconds at 768 with no adversary (1024's residual
    margin).
  - **w grid:** 10^-2 … 10^3, 21 log-spaced values.
- **Prior grid (fixed now; every setting reported):**
  - P(bh1024 | benign) ∈ {0.05, 0.2, 0.5};
  - P(adversary) per session ∈ {0.004, 0.033}, split evenly between the
    two dropper types;
  - detection ∈ {0, 1};
  - clamp ∈ {off, on}.
  - That is 24 settings, with 2,000 simulated sessions each (seeded).

### Policies

- **C0 clairvoyant:** knows the class and the adversary. Reference only.
- **C1 learnable bound:** knows everything a policy could ever infer from
  its observations, and is generous about it:
  - it learns the class only after its first attempt's outcome;
  - it cannot tell a silent dropper from `bh1024`;
  - it knows a `dropper+evidence` is present from the start of that
    session's first relay window, the earliest moment any evidence could
    exist. That is more generous than any detector.
  - **No learner using the agent's observations (outcome history,
    PathThreat, the other state dimensions) can beat C1.** None of those
    dimensions carries information about MTU (stated assumption; there is
    no feature for it).
- **Tuned rules**, best per setting and w (tuned on the same sessions, as
  in step 0c):
  - R-never: 1024 only, retried every epoch;
  - R-fallback(k): step down after k consecutive 1024 failures,
    k ∈ {1, 2, 3, 5};
  - R-guard(k, τ): as R-fallback, but never step down while the held path
    threat is ≥ τ, τ ∈ {0.05, 0.1, 0.2, 0.3, 0.5};
  - **C1 is the best policy in a family that contains these rules:**
    attempt 1024 until k failures (k ∈ {0, 1, 2, 3, 5, ∞}); then wait up
    to W s (W ∈ {0, 30, 60, 120, 300, 600, ∞}) for the oracle flag; then
    768. Once the flag is on, it connects at 768 if w > 1 (exposure is
    cheaper than outage) and fails closed otherwise. The hidden state is
    fixed and the observations are binary, so the Bayes-optimal policy is
    an attempt-or-wait schedule of this form. That is argued here, not
    proved.

### Decision rule (frozen)

- **Learnable headroom exists** only if, at some prior setting, the best
  rule's J exceeds C1's by ≥ 10% relative **and** ≥ 60 absolute, at every
  w across at least one full decade.
- **If it exists:** steps 1–5 are built for this job, and the RL policy
  must then beat the best tuned rule in its own pre-registered test. C1
  is a bound, not a promise.
- **If not:** report that no learner can add value with the agent's
  observations. Report the C0–C1 gap too, and name the observation that
  would be needed (a pre-attempt MTU signal, or evidence that separates a
  dropper from a black hole).

### Prediction (stated before any number exists)

**No learnable headroom.**
- **With the clamp on:** `bh1024` disappears (K5). Only a dropper can
  block 1024, and R-guard is a threshold on the same scalar C1 uses.
- **With the clamp off:** the C0–C1 gap is first-attempt failures on
  `bh1024` networks plus silent droppers. No observation can recover
  either, so it is outside C1 by construction.
- **The real result is then:** ship the clamp, and keep a guarded
  fallback rule. The agent's decision stays the choice of level, but a
  threshold on path threat makes it as well as anything can with today's
  inputs.

## Weak points stated in advance

- **One kernel, emulated paths:** the clamp is emulated with iptables,
  not Member 2's code.
- **Windows behaviour:** inferred from Linux `tcp_mtu_probing=0` (step 0a
  inference, still not measured on Windows).
- **The adversary is modelled, not run:** a persistent dropper per
  session. An intermittent one could change the picture and is not tested
  here.
- **C1's assumption:** nothing in the state predicts MTU. With three
  networks there is no data to test that.

## Frozen inputs

| file | sha256 |
|---|---|
| `evaluation/testbed_k2/run_k2.py` | `4070a3b1785b89965d47451925866cfe104110c6d0c9eb02019798696ce74596` |
| `evaluation/testbed_k2/trials.py` | `a198ac02d1ed1ffe2d27781f5e21e13cb198c09f95c5ac1304f41b6c000352da` |
| `evaluation/testbed_k2/Dockerfile` | `d759e90cf11c0122a9926476475bae2ed7e6bcce8fe8364f3498fa70dd390a27` |
| `evaluation/testbed_w11/server_start.sh` | `12ccc831a674401e55049b1bb263881c7f89ecf8e2c013caf1db24f38c0f5edf` |
| `evaluation/analysis/stepdown_headroom.py` | `e29c88be0b298421eae3d3600e731767dfca3181570edb4a21e657261eb3deaa` |
| `evaluation/analysis/headroom_w11.py` | `ab1863e9315ac616438c0ec0260bf4b08a70a9856da780625da18e417f45332a` |

Image `pqc-vpn/testbed-k2-tools` = `sha256:5a616199deda87c8606877acabc3c0a2223e2518378744222ebf5fa217f8a0b6`, built on the step 0b images
(server unmodified).

**Before the freeze:** one smoke run (2 trials per cell). It checked that
the topology, the black hole, the clamp, netem, the CPU limit and B4 all
work. Its data is discarded (`raw/stepdown_k2/smoke/`, git-ignored), and
nothing was changed after it. Part 2's code was run once on the smoke
data with N = 100, to check that it executes. Its output went to
/dev/null and was not read. It then passed logic checks on hand-built
sessions with known answers.

## Deviations log

Frozen at 2026-11-30T19:06:29Z.
- 2026-11-30T19:47:11Z: **two design errors, found after the data and
  reported, not hidden.**
  1. **K6's "median within 25%" statistic** suits bimodal (stall or no
     stall) handshake times badly. K6 is reported as failed. An
     exploratory comparison of slow-or-failed shares is reported beside
     it, labelled as such.
  2. **The rule family omitted k = 0** (connect at 768 without trying
     1024). That is a fixed rule, and C1 chose exactly it wherever the
     gap was large.
  - **The frozen verdict stays on record:** "learnable headroom: yes", in
    16 of 24 settings (`results/stepdown_headroom.json`).
  - **Post-hoc,** the same code with KS = (0, 1, 2, 3, 5) gives 0 of 24,
    with a largest gap of 16.9 (`results/stepdown_headroom_posthoc_k0.json`).
  - Both are in `STEPDOWN_K2_RESULTS.md`.
  - Whether to build steps 1–5 despite the frozen "yes" is left to the
    user; the recommendation is not to.
