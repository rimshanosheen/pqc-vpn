# Where a learned policy could add value: proposal (Week 11, Member 3)

> **Update, 2026-12-01:**
> - **D-A** is now 1024.
> - **The step-down job was tested** (`STEPDOWN_K2_RESULTS.md`): no
>   learnable headroom once the trivial "768 at connect" rule is
>   included.
> - **Candidate A (path selection) has its first real-world evidence:**
>   on 2026-11-30 the Mac's network blocked WireGuard UDP while TCP 443
>   (the relay) was open (step 0b, section 6).
> - **A is now the recommended next job.**

**Status:** a proposal for the team. Nothing here has been built. Each
candidate needs its own pre-registered step 0 (headroom) test before any
training, the way step 0c tested the KEM decision.

## 1. What Week 11 established (evidence, not opinion)

- **The KEM level is not a real runtime decision**
  (`evaluation/STEP0C_HEADROOM.md`).
  - Always-1024 is within 1–4% of the clairvoyant optimum.
  - 1024 costs +1.4% handshake time and +864 B, once an hour.
  - Switching policies lose because they must detect first.
- **The campus "1024 is slow" effect is a TCP black hole**
  (`evaluation/STEP0A_DELIVERABILITY.md`). It is fixed by an MSS clamp, so
  there's nothing to learn there either.
- **The retrains failed for the same root cause** (attempts 1 and 2): the
  only thing to learn was a threshold, and the threshold is itself worse
  than a constant.

This is a useful result in its own right. Many proposals for RL-driven
adaptive cryptography never compare against the static strongest level.
We did, with an exact bound, and the comparison is decisive. It can be
presented as a finding, not hidden.

## 2. Decision D-A should be revisited (the user's call)

- D-A chose ML-KEM-768 as the default, following FIPS 203's general
  recommendation. In this VPN, 1024's cost is paid once an hour and is
  within noise, so the general trade-off behind that recommendation
  barely applies.
- **Recommendation:** default to ML-KEM-1024, keep 768 as the fallback,
  never 512.
  - The MSS clamp (step 0a) must ship first, or 1024 stalls 2 s on
    black-hole networks.
  - To verify before citing: NSA's CNSA 2.0 suite specifies ML-KEM-1024 for
    national-security systems, an external reference point for
    "always 1024".

## 3. Candidate jobs for the RL agent, with honest odds

A job is only worth learning if it has (a) a real cost on both sides,
(b) uncertainty that a fixed rule handles badly, and (c) consequences
that play out over time.

### A. Connection-path selection (direct UDP vs relay over TCP/443, MSS, endpoint)

- **Real costs:**
  - a failed or stalled attempt costs seconds (measured: the 1.98 s
    black-hole stall);
  - the TCP relay costs throughput and latency (TCP-over-TCP).
- **Real uncertainty:** networks differ (campus black hole, UDP-blocking
  networks: Member 2 built `wg-relay` for these in Week 8), and a new
  network is unknown until probed. Exploring has a cost, which makes it a
  contextual bandit.
- **Rule to beat:** try UDP for T s, then the relay, remembering the
  answer per network.
- **Honest odds:** moderate. A per-network memory rule is strong on known
  networks. A learner helps mainly on first contact with a new network, by
  predicting from features (CONN_TYPE, captive portal, DNS, first-packet
  behaviour).
- **Step 0 test:** clairvoyant (knows which transport works on each
  network) against the tuned fallback rule, on recorded first-connect
  attempts across networks. **It needs data from more networks than the
  three we have.**
- **Ownership:** overlaps with Member 2 (relay, deployment) and Rimsha
  (CONN_TYPE).

### B. Response to a suspected path relay with a real cost (route around, or alert)

- **Real costs:**
  - re-routing (relay transport or another endpoint) costs a reconnect
    gap, which step 0b phase E measures;
  - an alert costs user attention, and a false alarm costs trust.
- **What is at stake:** time spent sending through a suspected relay
  (traffic analysis, blocking). This is not cryptographic: a path relay
  cannot break either KEM level.
- **Rule to beat:** CUSUM with hysteresis.
- **Honest odds:** low to moderate. CUSUM is provably optimal for
  detecting a single change in independent, identically distributed data
  (Lorden 1971; Moustakides 1986). Our jitter evidence is autocorrelated
  and the relays vary, so some room is possible, but theory predicts it
  is small.
- **Step 0 test:** the same machinery as step 0c (exact clairvoyant DP),
  with the measured re-route cost. It can run in hours.
- **Ownership:** Member 3 (detector), building on this week's work.

### C. Fleet rekey budgeting (server side)

- Allocate a finite server handshake budget (ML-DSA signing dominates)
  across clients, more often for clients whose path is suspect.
- **Honest odds:** low for RL specifically. It is a constrained
  optimisation (water-filling) that does not need learning.
- **Ownership:** Member 2's server.

## 4. Recommendation

1. **Report the KEM negative result as Week 11's main finding,** with the
   bound, the rules and the numbers. It is rigorous and defensible.
2. **Run step 0 for B first:** it is cheap, uses our detector, and is
   entirely Member 3's area. Then A, once Member 2 can supply first-connect
   data from more networks. Build RL only for the candidate that clears
   its pre-registered bar.
3. **If neither clears it,** the honest framing for the project is
   "threat-aware VPN with an RL agent whose value we tested rigorously".
   The agent and gate infrastructure (shield, timer, Rust parity) remain
   reusable work.
