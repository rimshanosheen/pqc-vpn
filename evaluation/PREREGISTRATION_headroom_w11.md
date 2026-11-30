# Pre-registration: is there headroom for a learned KEM policy? (Week 11 step 0c, Member 3)

Written 2026-11-30, before any headroom number was computed. **Already seen
when writing this:** step 0a's result, and the per-handshake cost of each
KEM level from the Week 10 raw handshake records (below). The trace-based
headroom computation had not been run.

## 1. Question

Can any policy that switches between ML-KEM-768 and 1024 on path evidence
(RL or otherwise) do meaningfully better than the best policy that needs
no learning?

The test: the best non-learning policy against the clairvoyant optimum,
which knows the true attack windows. That gap is the most any learner,
RL included, could gain. If the gap is small, building RL for this
decision is not justified (the step 0 rule of the Week 11 prompt).

## 2. Measured costs (Week 10 raw data, seen)

| | 768 | 1024 | difference |
|---|---|---|---|
| wall, home Wi-Fi (p50, n = 60) | 496 ms | 503 ms | +1.4% |
| client CPU, home Wi-Fi (p50) | 2.38 ms | 2.19 ms | within noise |
| client CPU, loopback (p50, n = 300) | 0.90 ms | 0.98 ms | +9% |
| bytes per handshake (ClientHello, ServerHello and finishes, from step 0a's pcap) | ~5919 | ~6783 | +14.6% |

- **Only at handshakes:** a level is paid for only when a handshake happens.
  Between handshakes, WireGuard traffic is identical at either level: the
  PSK is 32 bytes either way.
- **Conservative choice for the model:** a 1024 handshake costs 1 + delta
  handshake units, with delta = 0.15, the largest of the measured relative
  differences. Choosing the largest makes 1024 look costlier, which
  favours finding headroom.

## 3. Model

- **Episodes:** the step 3 world's trace library, built with the same
  procedure and seed. Each of the 4 tuning traces is one benign episode;
  48 copies get 1-2 synthetic relay episodes each, with their **true
  windows recorded**. No held-out data.
- **Tick:** 5 s. Every policy also rekeys at the level in force every 720
  ticks (the R4 timer). A connect counts as a handshake.
- **Protection latency L (step 0b):** a switch decided at tick t protects
  from tick t + L/5. Evaluated at L in {0, 60, 120} s.
- **Objective per episode-hour, for a weight w:**
  J(w) = exposure seconds (inside a true window with effective level
  below 1024) + w × handshake units.
  - w is a value judgement: seconds of attack exposure one handshake is
    worth avoiding.
  - Swept over 10^-2 to 10^4 (16 log-spaced values).

## 4. Policies

1. **Static 768.**
2. **Static 1024.**
3. **Threshold on the held path threat** (the current D-B input).
   Escalate after k ticks at or above tau, de-escalate after k ticks below.
   tau in {0.30, 0.35, …, 0.90}; k in {1, 2, 3, 4, 6}.
4. **CUSUM on the unheld MitM score** (ticks where Layer 2 ran).
   - S = max(0, S + x − mu0 − drift), where mu0 is the mean benign score.
   - Escalate when S >= h. De-escalate after m ticks with x < mu0 + drift,
     then reset S.
   - drift in {0.05, 0.1, 0.2, 0.3}; h in {0.5, 1, 2, 4, 8};
     m in {12, 60, 120}.
5. **Clairvoyant:** an exact dynamic program over (tick, level) with the
   true windows and the same costs. A lower bound on J for any policy.

Rules 3 and 4 are tuned **per w, in-sample** on these same episodes. That
is their best case. Because the clairvoyant is a bound, this only makes
the gap smaller, never fake.

## 5. Decision rule

- **Headroom at (w, L):** let J_rule be the minimum J over policies 1-4.
  Headroom exists if (J_rule − J_clairvoyant) / J_rule >= 10% and
  J_rule − J_clairvoyant >= 60 exposure-second-equivalents per
  episode-hour.
- **Judged at L = 0:** a forced WireGuard handshake makes the switch
  timing matter most, so this is the most favourable case for a learner.
  L = 60 and 120 are reported.
- **Verdict:** a learned KEM policy is **justified** only if headroom exists
  over at least one full decade of w. Otherwise step 0 ends here, and the
  write-up proposes where RL could add value instead.

## 6. Weak points stated in advance

- **Synthetic attacks:** the true windows come from injected relays, not
  real ones.
- **Prevalence:** the library's attack prevalence (48 of 52 episodes) is far
  above reality. Fewer attacks favour the static policies further, so
  this choice favours finding headroom.
- **Rule baselines:** only the rule baselines are tuned in-sample. The
  clairvoyant needs no tuning.

## Deviations log

Frozen at 2026-11-30T16:14:52Z. Code: `evaluation/analysis/headroom_w11.py` sha256 `ab1863e9315ac616438c0ec0260bf4b08a70a9856da780625da18e417f45332a` (DP checked equal to brute force on 150 random small cases before freeze).

Correction (after the run, 2026-11-30): section 6 claimed lower attack
prevalence "favours the static policies further". That is only partly
right. An exploratory re-weighting of benign time (labelled as such in
`evaluation/STEP0C_HEADROOM.md`) shows the clairvoyant gap grows as attacks
get rarer, up to ~13%. It is entirely 1024's extra bytes on the hourly
rekey. It clears the 10% bar at one weight only (w = 251 at 3% attack
time), never over a decade, so the verdict stands. The decision rule
itself was not changed.
