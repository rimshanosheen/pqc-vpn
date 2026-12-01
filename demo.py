#!/usr/bin/env python3
"""
End-to-end demo of the Week 12 agent: live device state -> the shipped
RL policy decides whether to keep the post-quantum key or rotate it ->
a real hybrid X25519 + ML-KEM-1024 handshake runs, timed.

What the agent does (evaluation/CRYPTOPERIOD_RESULTS.md): every 5 s it
decides keep or rotate. The level is always ML-KEM-1024 (Week 11 showed
the level is not a trade-off: the same handshake time at every level,
+864 B for 1024). The learned part is the cryptoperiod, i.e. how long a
key lives. It is shorter under threat and on a public network. CPU and
RAM barely matter (within the pre-registered ±0.2 bar), because a handshake
costs the same on a busy device.

The policy is the one the clients run: client/rl_agent/models/
ppo_vpn_agent.onnx, the frozen contract (7 inputs, 4 logits
[512, 768, 1024, rekey-now]), read with argmax as the Rust client does.
The training checkpoint (.zip) is not used: its critic takes 11 extra
privileged inputs that only exist in the simulator.

What's live: the anomaly combiner (Layer 1 Z-score always on, Layer 2
signatures below 70% CPU, gated by this laptop's real CPU), the latency
ping, the agent's forward pass, and the crypto handshake.

What's staged, printed as [STAGED]: CPU, RAM, upload, connection type and
key age. A laptop demo can't switch to cellular or wait an hour for a key
to age. THREAT is staged in one scenario only; elsewhere the real
detectors produce it.

For each scenario the demo prints the decision now, and the key's
lifetime under those conditions: the first key age at which the agent
says "rotate". In the client the decision gate adds the 1 h cap timer
and a cooldown on top (core/src/rl/gate.rs).

Run with: python demo.py
"""
import time

import numpy as np
import onnxruntime as ort
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from client.rl_agent.anomaly_detector import AnomalyCombiner
from client.rl_agent.state_observer import REKEY_INTERVAL_CAP_SEC, StateObserver
from client.rl_agent.vpn_env import (
    ACTION_NAMES, CONN_TYPE, CPU_LOAD, RAM_AVAIL, REKEY_ACTION_IDX, THREAT,
    TIME_SINCE_REKEY, UPLOAD,
)
from client.vpn_daemon.auth import ServerAuthenticator
from client.vpn_daemon.hybrid_kem import HybridKEM

ONNX_PATH = "client/rl_agent/models/ppo_vpn_agent.onnx"
LEVEL = "ML-KEM-1024"
TICK_S = 5.0
IDLE_UPLOAD = 0.002   # an idle link, as in tests/test_phase12.py

NORMAL_LAYER2 = dict(
    distinct_ports=2, connection_attempts=2, failed_attempts=0,
    retransmit_rate=0.0, latency_ms=10.0,
    upload_bytes_per_sec=1_000.0, download_bytes_per_sec=1_000.0,
    dns_server="1.1.1.1",
)
PORT_SCAN_LAYER2 = {**NORMAL_LAYER2,
                    "distinct_ports": 20, "connection_attempts": 20, "failed_attempts": 18}

STATE_NAMES = {CPU_LOAD: "cpu", RAM_AVAIL: "ram_avail", UPLOAD: "upload",
               CONN_TYPE: "conn_type", TIME_SINCE_REKEY: "key_age", THREAT: "threat"}


def banner(text):
    print("\n" + "=" * 64)
    print(text)
    print("=" * 64)


class Policy:
    """The shipped ONNX contract, read the way the Rust client reads it."""

    def __init__(self, path):
        self.sess = ort.InferenceSession(path, providers=["CPUExecutionProvider"])

    def logits(self, state):
        x = np.asarray(state, np.float32)[None, :]
        return self.sess.run(["action_logits"], {"state": x})[0][0]

    def decide(self, state):
        return int(np.argmax(self.logits(state)))

    def lifetime_min(self, state):
        """Minutes until the agent first says rotate, all else held fixed
        (key age scanned in 5 s ticks up to the 1 h cap)."""
        s = np.array(state, np.float32)
        ticks = int(REKEY_INTERVAL_CAP_SEC / TICK_S)
        for k in range(ticks + 1):
            s[TIME_SINCE_REKEY] = k / ticks
            if self.decide(s) == REKEY_ACTION_IDX:
                return k * TICK_S / 60.0
        return REKEY_INTERVAL_CAP_SEC / 60.0


def run_handshake(algo_name=LEVEL):
    kem = HybridKEM()
    t0 = time.perf_counter()
    client_keys = kem.generate_client_keypairs(mlkem_algorithm=algo_name)
    server_priv = X25519PrivateKey.generate()
    server_pub = server_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ciphertext, server_secret = kem.server_encapsulate(
        client_keys["x25519_public"], client_keys["mlkem_public"],
        server_priv, mlkem_algorithm=algo_name,
    )
    client_secret = kem.client_decapsulate(
        client_keys["x25519_private"], server_pub, ciphertext,
        client_keys["mlkem_private"], mlkem_algorithm=algo_name,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000
    assert client_secret == server_secret, "handshake mismatch!"
    return elapsed_ms, len(client_keys["mlkem_public"]), len(ciphertext), client_secret


def demo_server_auth():
    banner("SERVER AUTHENTICATION: ML-DSA-65 (real, live)")
    auth = ServerAuthenticator()
    t0 = time.perf_counter()
    server_pub, server_priv = auth.generate_server_identity()
    dummy_mlkem_pub = b"placeholder-mlkem-public-key-bytes"
    sig = auth.sign_public_key(dummy_mlkem_pub, server_priv)
    valid = auth.verify_server_public_key(dummy_mlkem_pub, sig, server_pub)
    print(f"server identity generated, key signed, signature verified: {valid}")
    print(f"took {(time.perf_counter() - t0) * 1000:.2f} ms")
    forged_pub = b"attacker-substituted-key-bytesss!!"
    print(f"MitM substitution correctly rejected: "
          f"{not auth.verify_server_public_key(forged_pub, sig, server_pub)}")


def run_round(label, policy, observer, detector, *, staged,
              inject_anomaly=False, inject_port_scan=False):
    banner(f"SCENARIO: {label}")
    cpu = observer.cpu_load()
    if inject_anomaly:
        # A normal baseline, then one outlier: the real Layer 1 Z-score check.
        for _ in range(25):
            detector.update(cpu_load=cpu, latency=0.1, packet_rate=0.1,
                            packet_size=0.1, **NORMAL_LAYER2)
        result = detector.update(cpu_load=cpu, latency=0.1, packet_rate=0.1,
                                 packet_size=50.0, **NORMAL_LAYER2)
    elif inject_port_scan:
        # The real Layer 2 PortScanSignature, gated by this laptop's real CPU.
        result = detector.update(cpu_load=cpu, latency=0.1, packet_rate=0.1,
                                 packet_size=0.12, **PORT_SCAN_LAYER2)
    else:
        result = detector.update(cpu_load=cpu, latency=0.1, packet_rate=0.1,
                                 packet_size=0.12, **NORMAL_LAYER2)

    state = observer.read_state(threat_score=result["threat_score"], cpu_load=cpu)
    for idx, value in staged.items():
        state[idx] = value
    print("[STAGED] " + ", ".join(f"{STATE_NAMES[i]}={v:.2f}" for i, v in staged.items()))
    print(f"state  cpu={state[0]:.2f}  ram_avail={state[1]:.2f}  "
          f"latency={state[2]:.2f} (live ping)  upload={state[3]:.3f}  "
          f"conn_type={state[4]:.2f}  key_age={state[5]:.2f} "
          f"({state[5] * 60:.0f} min)  threat={state[6]:.2f}"
          + ("" if THREAT in staged else " (live detectors)"))

    z = policy.logits(state)
    action = int(np.argmax(z))
    level = ACTION_NAMES[int(np.argmax(z[:3]))]
    life = policy.lifetime_min(state)
    print(f"key level the agent ranks first -> {level}")
    print(f"this key's lifetime under these conditions -> {life:.1f} min")

    if action == REKEY_ACTION_IDX:
        observer.mark_rekey()
        print(f"agent decision -> ROTATE NOW: fresh handshake at {LEVEL}")
    else:
        print(f"agent decision -> keep the {LEVEL} key")
    ms, pub, ct, secret = run_handshake()
    what = "rotation" if action == REKEY_ACTION_IDX else "session"
    print(f"{what} handshake complete in {ms:.2f} ms  "
          f"(ML-KEM pubkey {pub}B, ciphertext {ct}B)")
    print(f"shared secret (first 8 bytes): {secret[:8].hex()}")
    return life


def main():
    banner("RL-PQC-VPN: live demo (Week 12 cryptoperiod agent)")
    print(f"Loading the shipped policy ({ONNX_PATH})...")
    policy = Policy(ONNX_PATH)
    observer = StateObserver()
    detector = AnomalyCombiner(window=20)

    demo_server_auth()

    calm = {CPU_LOAD: 0.2, RAM_AVAIL: 0.7, UPLOAD: IDLE_UPLOAD}
    lifetimes = {}
    lifetimes["wired, calm"] = run_round(
        "connect: laptop on a wired network, fresh key, nothing going on",
        policy, observer, detector,
        staged={**calm, CONN_TYPE: 0.0, TIME_SINCE_REKEY: 0.0})
    lifetimes["cellular, calm"] = run_round(
        "same laptop on cellular: a public network shortens the key's life",
        policy, observer, detector,
        staged={**calm, CONN_TYPE: 1.0, TIME_SINCE_REKEY: 0.05})
    lifetimes["Wi-Fi, traffic spike"] = run_round(
        "Wi-Fi + an anomalous traffic spike (Layer 1 Z-score fires live)",
        policy, observer, detector,
        staged={**calm, CONN_TYPE: 0.5, TIME_SINCE_REKEY: 0.05},
        inject_anomaly=True)
    lifetimes["Wi-Fi, port scan"] = run_round(
        "Wi-Fi + a port scan (Layer 2 signature fires live)",
        policy, observer, detector,
        staged={**calm, CONN_TYPE: 0.5, TIME_SINCE_REKEY: 0.05},
        inject_port_scan=True)
    lifetimes["Wi-Fi, max threat"] = run_round(
        "Wi-Fi, key 12 minutes old, maximum path threat: rotate now",
        policy, observer, detector,
        staged={**calm, CONN_TYPE: 0.5, TIME_SINCE_REKEY: 0.2, THREAT: 1.0})
    lifetimes["Wi-Fi, calm, busy CPU"] = run_round(
        "busy, low-RAM laptop: CPU and RAM barely change the key's life",
        policy, observer, detector,
        staged={CPU_LOAD: 0.9, RAM_AVAIL: 0.2, UPLOAD: IDLE_UPLOAD,
                CONN_TYPE: 0.5, TIME_SINCE_REKEY: 0.05, THREAT: 0.0})
    run_round(
        "a key at the 1 h cap is always rotated",
        policy, observer, detector,
        staged={**calm, CONN_TYPE: 0.0, TIME_SINCE_REKEY: 1.0, THREAT: 0.0})

    # The same calm Wi-Fi state at normal CPU/RAM, for the busy-CPU comparison.
    wifi_calm = np.array([0.2, 0.7, 0.15, IDLE_UPLOAD, 0.5, 0.0, 0.0], np.float32)
    lifetimes["Wi-Fi, calm"] = policy.lifetime_min(wifi_calm)

    banner("summary: key lifetime the agent chose")
    for name, life in lifetimes.items():
        print(f"  {name:<24} {life:5.1f} min")
    print(f"  {'old Week 3 policy':<24} up to 240 min, at ML-KEM-512")
    banner("done")


if __name__ == "__main__":
    main()
