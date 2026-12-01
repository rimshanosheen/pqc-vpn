# Pre-registration: what a KEM switch really costs (Week 11 step 0b, Member 3)

Written 2026-11-30, before any testbed measurement. Edits after freeze go
in the deviations log. These numbers become the cost constants of the RL
world (step 2) and decide step 0c's headroom, so they are fixed in
advance like any other claim.

## 1. Mechanism, read from the code (the predictions come from here)

- **Server** (`server/handshake-server/src/server.rs`): installs the
  derived PSK with `wg set … preshared-key` (line 451), *then* sends
  `ServerFinish` (line 475).
- **Client** (`desktop/src-tauri/src/wg_tunnel.rs:311`, `rotate_psk`): after
  `ServerFinish`, runs `wg set <if> peer <server> preshared-key <file>`.
  Nothing on either side forces a WireGuard handshake.
- **WireGuard** mixes the PSK only into its own handshake (Noise IKpsk2).
  Existing transport keys stay valid until WireGuard rekeys:
  REKEY_AFTER_TIME is 120 s, REKEY_TIMEOUT 5 s, REJECT_AFTER_TIME 180 s.

## 2. Predictions (falsifiable)

- **P1, data gap:** a rekey or renegotiation causes no data-plane gap. The
  excess gap over baseline jitter is about 0 at every RTT.
- **P2, protection latency:** the new PSK first protects traffic at
  WireGuard's next handshake. The delay from our handshake's completion is
  distributed over [0, ~125] s according to the WireGuard timer phase,
  i.e. U(0, 120) for random-phase switches. So an escalation to 1024
  protects nothing for up to two minutes.
- **P3, mismatch window:** if WireGuard's handshake falls between the
  server's install and the client's, the client rejects the response
  (PSK mismatch) and retries after REKEY_TIMEOUT. The old keys keep
  carrying data, so: no gap, and protection arrives about 5 s later. The
  natural rate is (window length) / 120 s, with the window measured.

## 3. Testbed

- Two containers on a private Docker bridge, on one host kernel (OrbStack
  7.2.12), so there is **one clock**.
- **Server:** Member 2's image built unmodified from `server/Dockerfile`
  (tag `testbed-w11`), with its own `wg0`. Command-line overrides only:
  `--rate-burst/--rate-per-min/--max-peers` raised so the testbed isn't
  throttled.
- **Client:** the same image's `test-client`, plus kernel WireGuard. Our
  harness performs the product's exact `rotate_psk` command after each
  rekey.
- **Traffic:** a 100 Hz ICMP echo through the tunnel to 10.8.0.1.
- **Path:** `tc netem` on the client's egress sets RTT and loss.
- **Records:** a pcap on the server side (WireGuard message types and
  indices, via tshark's `wg` dissector) and the harness's own log. Every
  verdict uses the pcap where possible.

Everything lives in `evaluation/testbed_w11/`. No real tunnel on this Mac,
and nothing on the droplet, is touched.

## 4. Design

| phase | measures | factors | n |
|---|---|---|---|
| A | handshake wall time (M1) | KEM {512, 768, 1024} × action {rekey at the level in force, fresh handshake} × RTT {0, 50, 150 ms} × loss {0, 1%} | 30 per cell, order randomised within each RTT×loss block |
| B | P1, P2 | RTT 50 ms, rekey at 768, launched at a uniformly random WireGuard-timer phase | 30 |
| C | P1 across RTT | RTT {0, 150 ms}, rekey every 8 s | 30 per RTT |
| D | P3, fault injection | RTT 150 ms; client `wg set` delayed 3 s; rekey launched to land the server install ~1 s before the predicted WireGuard rekey | 20 |
| E | forced-handshake option (for Members 1/2) | after `rotate_psk`, remove and re-add the peer; RTT {0, 50, 150 ms} | 20 per RTT |

- **Excluded factor:** traffic type (TCP bulk vs ICMP). WireGuard keys are
  per peer session, not per flow, so the mechanism can't differ.
- **Excluded condition:** MTU 1500 throughout. The campus black hole is
  step 0a's subject.

## 5. Metrics and decision rules (as code: `evaluation/analysis/switch_cost.py`)

- **Gap:** the largest inter-arrival gap of echo replies in
  [switch start − 1 s, switch end + 5 s], minus the median of the same
  statistic over 200 equal-length windows from a 90 s quiet period
  (traffic, no switch). That quiet period is recorded at the same RTT,
  immediately before that condition's switches.
- **Phase D hits:** a trial counts only if a client WireGuard initiation
  falls inside the mismatch window, [handshake end − 0.05 s, client
  `wg set`]. Trials without one are misses and are reported as such. P3
  is judged on hits, and is **inconclusive** if fewer than 15 of the 20
  trials hit.
- **Rekeys run at the level in force:** the server refuses a rekey that
  would downgrade (protocol rule, found in the smoke run). The product
  rekeys at the level in force (the R4 timer). So when another level is in
  force, an unmeasured fresh handshake to the rekey's level comes first.
  It is logged as phase "setup" and excluded from every metric.
- **Smoke run:** a run of at most 3 trials per phase debugs the harness
  only. Its data is discarded, and nothing is tuned on it.
- **Protection latency:** from the client's `wg set` completing to the
  first WireGuard response (type 2), from the server, whose handshake is
  then confirmed by a type-4 packet from the client carrying the new
  receiver index.
- **P1 holds** if, at every RTT, the 95% bootstrap CI upper bound of the
  median excess gap is < 20 ms and the 95th percentile is < 100 ms.
- **P2 holds** if every latency in phase B lies in [0, 130] s and a KS test
  against U(0, 120) gives p > 0.05.
- **P3 holds** if, in phase D, the excess gap is < 100 ms in >= 18/20 trials
  and the protection delay exceeds the no-fault prediction by 5 s +/- 1 s.
- **Reported, not judged:** M1 (median with bootstrap CI per cell) and
  phase E (gap, latency).

## 6. Real-path confirmation (needs the user's OK before running)

After the testbed, there is one short run against the droplet: about 20
rekeys of our own session, spaced >= 60 s apart, with `uptime` and
`docker ps` checked first. It also covers the Mac's WireGuard
implementation, which is not the Linux kernel's. It passes if the P1 and
P2 verdicts hold there too. Handshake times are not compared (different
RTT).

## 7. Weak points stated in advance

- **Not the product binary:** the harness reproduces `rotate_psk`'s
  command, not the desktop app itself. The app's ServerFinish → `wg set`
  delay may differ; it is measured on the real path in section 6.
- **Kernel WireGuard on both ends:** in the testbed, both sides use the
  Linux kernel implementation; macOS and Windows use other WireGuard
  implementations.
- **Synthetic path:** RTT and loss come from netem, not a real network.

## Frozen inputs

| file | sha256 |
|---|---|
| `evaluation/testbed_w11/harness.py` | `584001a95ee8f9b8828014b8788dd837874ea57f195a37c0ff03aadc57c9e1bf` |
| `evaluation/testbed_w11/run.sh` | `e19046a226f4defd35b697c1f83f18b8bfddffc46d233cf5e9067f200ba1ecb0` |
| `evaluation/testbed_w11/server_start.sh` | `12ccc831a674401e55049b1bb263881c7f89ecf8e2c013caf1db24f38c0f5edf` |
| `evaluation/testbed_w11/Dockerfile` | `db48f523caa2dc16615096a8da95d1d3f5134f42595b05ae21891cdd9a1a4bdb` |
| `evaluation/analysis/switch_cost.py` | `fe05e75829ba62a5f2d4faf71d48236d96ea1633e2fec574d3fc75ddc762ac06` |

Images: server `pqc-vpn/handshake-server:testbed-w11` = `sha256:03da32cc16721e8bc26ba62d3d86a7b73d64ab01e4082929fc7df5fab803b775` (built
unmodified from `server/Dockerfile` at this commit's parent); tools layer
`pqc-vpn/testbed-w11-tools` = `sha256:f4aa79e49411e48d55d8b3c527c9ed2bf4ee9034b9807cb8f661d60bd3a7cc4f`.

Two smoke runs before freeze (data discarded, nothing tuned): the first
found the downgrade-rekey refusal (fixed, section 5); the second ran 50
switches with 0 failures.

## Deviations log

Frozen at 2026-11-30T16:31:42Z.

- 2026-11-30T17:49:33Z: **interim look**, at the user's request, while the
  run was in phase C. The frozen analysis was run on a read-only copy of
  phases A and B (1,476 switches) in the scratchpad. Nothing in the
  harness, analysis or design was changed, and no trial was stopped or
  repeated because of it. The final verdict uses the complete run.
- 2026-11-30T17:54:09Z: **extra host load during phase C.** The Python test
  suite (about 45 s of CPU) ran on the host while phase C trials 9–17 at
  RTT 0 were in progress. Extra load can only add jitter, which biases
  *against* P1 (no gap). The trials stay in the analysis as
  pre-registered. The results file also reports P1 with them excluded, as
  a sensitivity check only. No other host work runs until the run ends.
- 2026-11-30T18:06:30Z: **section 6 implementation, frozen before it runs.**
  The user approved the real-path run. Script:
  `evaluation/realpath_w11/realpath.py` (sha256 `9aaf8a2446bda17221d72dfe839d8da3bbbd4e844041c4621439fc037daacd04`).
  - **What it runs:** 20 rekeys at 768, using phase B's procedure (a random
    point of the WireGuard timer, the product's `wg set` after each), a
    90 s quiet baseline, and a 100 Hz ping through the tunnel. The pcap is
    taken on this Mac's side.
  - **The tunnel:** routes only the tunnel subnet, and leaves DNS alone.
  - **The droplet:** observed read-only before and after (uptime, docker
    ps, recently active peers, `tcp_mtu_probing`). The run aborts if the
    1-min load is > 1.0 or a load or soak container is running.
  - **Analysis:** the frozen `switch_cost.py`, unchanged, with RTT label
    "real".
  - **Pass rule:** section 6's: the P1 and P2 rules of section 5 both hold.
  - **Not tested here:** P3, and phases A and E.
- 2026-11-30T18:13:17Z: **starter for the real-path run.** The run needs root,
  and the user won't be at the keyboard when the testbed ends. So
  `evaluation/realpath_w11/start_when_ready.py` is started with sudo now
  and waits for a go-file, which is created after the testbed ends and
  `test-client` is rebuilt. The rebuild is needed because the existing
  binary predates `--psk-out` and `--session-out`; the wire protocol is
  unchanged. The starter refuses to run unless `realpath.py`'s sha256 is
  still the frozen value. `realpath.py` itself is unchanged.
- 2026-11-30T19:00:56Z: **real-path run aborted by its own check; no trial
  ran.**
  - **The droplet was quiet:** load 0.00, no other recent peers,
    `tcp_mtu_probing` = 0.
  - **The PQC handshake succeeded** (TCP 51821). WireGuard never
    completed.
  - **The evidence:** the Mac sent 7 initiations (148 B, every 5 s). The
    droplet's counters show 148 B received and 92 B sent for our peer, so
    1 initiation arrived and was answered. The answer never reached the
    Mac, and the other 6 never reached the droplet.
  - **The cause:** this network (gateway 10.202.24.1) blocks WireGuard's
    UDP. Other UDP works (DNS to 1.1.1.1 answered in 47 ms).
  - **Cleanup:** the tunnel was removed by the script's cleanup, and the
    throwaway keys were deleted. The data is kept under
    `raw/switch_cost/realpath_aborted_wg_udp_blocked/`.
  - **Section 6 is therefore not done.** Re-running needs either a network
    that passes WireGuard UDP, or Member 2's `wg-relay` (TCP 443, already
    running on the droplet). The relay is a different path and needs a
    new frozen script; that is the user's choice.
