# When should the agent change its cryptography? (Week 11, Member 3)

This is the specification the reward, the simulator and the trained policy
are checked against (Week 11 steps 3-6). It is written from the code and from
measurements, not from the earlier write-ups. Status: **D-A and D-B chosen
by Member 3 (2026-11-30); D-B changes the meaning of `state_vector.json`
dimension 6 and still needs Member 1 and Member 2 to sign off.**

> **Week 12 (Member 3, 2026-12-01):**
> - **The shipped agent is the cryptoperiod agent.** It connects at
>   ML-KEM-1024 on every state (D-A) and decides, every tick, whether to
>   rotate the key. That replaces "rekey only at the age cap" (R4's MUST
>   NOT, "the policy asking for a rekey at all").
> - **The age cap is kept** as the gate's timer, now also in the Rust
>   client.
> - **Needs Members 1 and 2 to sign off.** See
>   `evaluation/CRYPTOPERIOD_RESULTS.md`, including why it shipped despite
>   missing two pre-registered gates.

## What the tunnel's cryptography actually protects

- The PQC handshake derives a WireGuard preshared key:
  `psk = HKDF(SHA256(x25519_shared ‖ mlkem_shared), nonces)`
  (`server/PROTOCOL.md` §5.3). WireGuard adds its own X25519 on top.
  Classical security therefore never depends on the ML-KEM level. **The
  level matters only against an adversary who records the ciphertext now and
  breaks ML-KEM later** (quantum computer or lattice cryptanalysis).
- FIPS 203 §8: ML-KEM-512 / 768 / 1024 are security categories 1 / 3 / 5.
  *"NIST recommends using ML-KEM-768 as the default parameter set, as it
  provides a large security margin at a reasonable performance cost."*
  Encapsulation key / ciphertext: 800/768, 1184/1088, 1568/1568 bytes.
- **Measured cost of the level:** full handshake p50 4.4 / 4.7 / 4.9 ms
  (`PROGRESS.md`, Member 2 Week 10 load test), i.e. < 0.5 ms between levels.
  The real cost of 1024 is size: on a path with MTU 1438 and no ICMP (campus
  eduroam), every ML-KEM-1024 handshake stalls ~2 s. The reward's
  `cpu_cost` 0.5 / 1.0 / 2.0 overstates the measured difference by orders
  of magnitude.
- **A rekey** runs a fresh handshake with new ephemeral X25519 + ML-KEM keys
  and swaps the PSK (§6). Each PSK depends on its own ML-KEM instance, so a
  future break of one instance exposes only the traffic sent under that PSK.
  A rekey is not debounced by the 3-tick confirm (60 s cooldown only), and
  with `REKEY_ESCALATES` it can raise the level on a single tick.
- **The tunnel is split.** It carries only `10.8.0.0/24`
  (`wg_tunnel.rs`). The detector reads system-wide counters
  (`traffic.rs`). The latency probe pings `1.1.1.1`, outside the tunnel
  (`device_state.rs`).

## What each response buys, per signal

| Signal (what fires it) | What it is evidence of | Stronger KEM buys | Rekey buys |
|---|---|---|---|
| **MitM jitter**: trimmed jitter ≥ 280 ms in 6 of 9 windows | Something on the shared access path adding variable delay: a relay or interceptor, or severe congestion | **Yes.** An on-path party can record the tunnel's UDP. Category 3 → 5 margin for traffic recorded *from now on* (never retroactive). | **A little.** It ends the current PSK's exposure; each later PSK is a separate break. |
| **Port scan**: many failed outbound ports from this host | A scanner running on this machine (malware recon, or the user's tool) | **Nothing.** A compromised endpoint reads plaintext and keys directly. The scan traffic is not in the tunnel. | **Nothing** while the compromise lasts; the detector can't tell when it ends. |
| **Exfiltration**: sustained one-way upload ≥ 256 KB/s | Bulk data leaving this machine (malware, or a backup) | **Nothing.** Tunnel encryption doesn't stop data leaving. Uploads to anywhere but `10.8.0.0/24` bypass the tunnel. | **Nothing**, as for a port scan |
| **Retransmission spike** | Loss or congestion; rarely, active interference | **Negative.** Larger handshakes are more fragile under loss. | **Nothing** |
| **DNS server change** | A network switch (every instance in our data) or a rogue DHCP | **Nothing.** DNS isn't in the tunnel. A new path isn't evidence that anyone is recording. | **Nothing.** The new path's observer never had the old PSK. |
| **Layer 1 "unusual"** (capped at 0.4) | A statistical outlier with no attack semantics | Nothing | Nothing |
| **Key age** (TIME_SINCE_REKEY → 1 at 3600 s) | Volume and time under one PSK | Nothing | **Yes.** Bounds the traffic exposed per ML-KEM instance. |
| **Connection type** (wired / Wi-Fi / cellular) | Who could be recording. Under the harvest-now model, every network is assumed recorded. | Not by itself | Not by itself |
| **CPU / RAM pressure** | Load on the device | Nothing (the level costs < 0.5 ms per handshake) | Nothing |

## Intended behaviour (the specification)

"Path evidence" = the MitM score ≥ 0.5. Nothing else counts.

| # | State | MUST | MUST NOT |
|---|---|---|---|
| R1 | No path evidence, any connection type, CPU, RAM, port-scan / exfiltration / retransmission / DNS / Layer 1 score | Keep ML-KEM-768 in force (D-A) | Change the algorithm; rekey before the age cap |
| R2 | Path evidence appears | Escalate to ML-KEM-1024 through the confirmed path, within `CONFIRM_TICKS` (3 ticks, 15 s) of the path threat crossing 0.5 (the detector itself needs ~45 s of sustained jitter, `test_phase10.py`; step 5a derives the bound) | Escalate by repeated rekeys: a rekey-driven escalation re-arms every 60 s while the evidence lasts, against R4 |
| R3 | Path evidence persists, then clears | Hold 1024 while it persists and for 10 min after it was last seen; implemented in the policy's input (`PathThreat`, `PATH_HOLD_TICKS` = 120), then return to 768 through the confirmed (3-tick) path | Downgrade on one quiet tick |
| R4 | Key age reaches the 3600 s cap | Rekey at the level in force, enforced by the client's timer (decision gate `key_due`, as WireGuard's own rekey timer), not learned: retrain attempt 1 couldn't learn it (`evaluation/RETRAIN_W11_RESULTS.md`). **Week 12 amendment (pending Member 1 and 2 sign-off):** the timer is now in the Rust gate too; *before* the cap, the agent decides when to rotate (`evaluation/CRYPTOPERIOD_RESULTS.md`) | Escalate because of age |
| R5 | Host signals (port scan, exfiltration, Layer 3 when live) | Show them: badge and event log (`anomalous` = THREAT ≥ 0.5) | Change the algorithm or rekey |
| R6 | A 1024 handshake fails or stalls on this path | Finish at 768 and report it; retry no more than once per rekey interval | Loop retrying 1024, or drop the tunnel |

## What this means for the current system (checked in steps 3 and 5)

1. **THREAT is one scalar mixing host and path signals.** The policy can't
   tell a MitM (R2) from an upload (R5), so no reward over today's state
   vector can satisfy both rows. That needs D-B.
2. **What the shipped policy does today** (ONNX argmax; CPU 0.3,
   RAM 0.6, latency 0.2, upload 0.05):

   | CONN_TYPE | key age | THREAT 0 / 0.4 / 0.6 / 0.85 / 1.0 |
   |---|---|---|
   | wired | any | 512 / 512 / 512 / 512 / 512 |
   | Wi-Fi | 0.05, 0.5 | 512 at every THREAT |
   | Wi-Fi | 1.0 | 512 / 512 / 512 / 768 / 768 |
   | cellular | 0.5 | 512 / 512 / 512 / 768 / 768 |
   | cellular | 1.0 | 512 / 768 / 768 / 1024 / rekey |

   It ignores THREAT unless the key is old, violating R2, and age drives the
   escalation, violating R4. One upside: a one-tick DNS change (THREAT 1.0)
   doesn't escalate today. **The planned `max(need, 0.85 × THREAT)` retrain
   would change that.** Fed today's combined THREAT, it would escalate on
   every network switch (one tick at 1.0, rekey is undebounced) and on every
   backup upload. It would fix R2 by breaking R1 and R5. That is the case
   for D-B.
3. **The reward escalates on key age and connection type**
   (`need = 0.4·THREAT + 0.3·CONN_TYPE + 0.3·AGE`), violating R1 and R4.
   Its 512 baseline is below the FIPS 203 default at a measured saving of
   < 0.5 ms per handshake.
4. **The planned demo threat (a sustained upload) shows a response R5 says
   is unjustified.** A defensible demo injects sustained path jitter, the
   symptom R2 responds to, and says plainly that it simulates a relay.
5. **What the latency probe measures:** jitter to `1.1.1.1` is evidence about
   the shared access hop, not the tunnel's own path. Probing the VPN server's
   public endpoint would make R2's evidence about the tunnel's path itself
   (Members 1/2).
6. **The level only protects tunnel traffic.** Until a full tunnel lands, the
   ML-KEM level protects only traffic to `10.8.0.0/24`.

**Viva risk, stated plainly:** under this specification the justified
behaviour is close to three rules (768 always, 1024 on path evidence, rekey
on age). The RL agent's remaining job is to do that robustly from noisy,
gated, persistence-smoothed inputs: not escalating on one-tick spikes,
holding through intermittent evidence, and trading hold time against
handshake failures. Step 5 must show it does that at least as well as the
three rules themselves, which are the baseline it's compared with.

## Decisions (chosen 2026-11-30: D-A = 768 baseline, D-B = path-threat input)

> **D-A revised, 2026-11-30 (Hammad, on Week 11 step 0 evidence): default
> ML-KEM-1024**, once Member 2's MSS clamp (step 0a) ships.
> - **The evidence:**
>   - always-1024 is within 1–4% of the clairvoyant optimum (step 0c);
>   - handshake time is identical across 512, 768 and 1024 at 0, 50 and
>     150 ms RTT, with and without 1% loss (step 0b, phase A);
>   - 1024's only measured cost is the campus PMTU black hole, which the
>     clamp removes.
> - **Fallback:** 768.
> - **The agent's job changes.** It stays the component that chooses the
>   algorithm, but per context: it decides when stepping down from 1024 is
>   worth it (deliverability, device) and when it must not step down (path
>   evidence: a forced downgrade is an attack). That job gets its own step 0
>   test before any training.
> - **What this supersedes:** rules R1–R3 below ("768 in force", "1024 on
>   path evidence") until that test is done.
> - **Members 1 and 2:** the default in the client and server config is
>   theirs to change.

- **D-A: baseline ML-KEM-768 instead of 512.** FIPS 203 §8 default; measured
  cost < 0.5 ms and +704 B per handshake (ek + ct: 1568 → 2272 B). 512 stays in
  the registry for a future constrained device. *Recommended.*
- **D-B: give the policy a path-threat input, not the combined THREAT.**
  State dimension 6 becomes the maximum of the path-evidence layers (today:
  MitM only). The UI keeps the combined THREAT and the badge. Same 7
  dimensions and ONNX shape, but the meaning of dimension 6 changes, so it is
  a contract change (`state_vector.json`) needing Member 1 and Member 2 to
  sign off. *Recommended.* The alternative, keeping one THREAT, means
  accepting that the agent escalates on uploads and scans, against R5.
