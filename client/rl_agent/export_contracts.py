"""
Generates the machine-readable form of the interfaces frozen in
INTERFACE_FREEZE_PROPOSAL.md, so Members 1 and 2 consume them as data
instead of re-typing them into Rust.

The point is drift. The algorithm table currently exists in
algo_registry.py, in the freeze proposal's prose, and would shortly exist
again in Member 1's Rust core and Member 2's server — four copies, three
of them hand-maintained. Generating from the Python source of truth means
a change there either propagates or fails a test, rather than silently
disagreeing at integration time.

Writes contracts/algo_registry.json and contracts/state_vector.json, then
delegates to export_onnx for the model artifact and its test vectors.

Run with: python -m client.rl_agent.export_contracts
"""
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from client.rl_agent import export_onnx  # noqa: E402
from client.rl_agent import decision_gate  # noqa: E402
from client.rl_agent import export_forest_trees  # noqa: E402
from client.rl_agent.anomaly_detector import (  # noqa: E402
    LAYER2_CPU_GATE, LAYER3_CPU_GATE, AnomalyCombiner, layer_scores, PathThreat, PATH_HOLD_TICKS,
)
from client.rl_agent.state_observer import (  # noqa: E402
    CONNECTION_TYPE_SCORE,
    LATENCY_CAP_MS,
    REKEY_INTERVAL_CAP_SEC,
    UPLOAD_CAP_BYTES_PER_SEC,
)
from client.rl_agent.vpn_env import (  # noqa: E402
    CONN_TYPE,
    CPU_LOAD,
    LATENCY,
    RAM_AVAIL,
    STATE_DIM,
    THREAT,
    TIME_SINCE_REKEY,
    UPLOAD,
)
from client.vpn_daemon.algo_registry import ACTIVE_ACTIONS, ALGORITHMS  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACTS_DIR = REPO_ROOT / "contracts"

GENERATOR = "python -m client.rl_agent.export_contracts"

# Decided at the Week 1 sync and recorded here because Member 2's Week 6 task
# (accept a fresh handshake for an existing peer) needs it pinned. Week 2 pinned
# "a rekey rotates key material without changing strength"; the Week 4
# checkpoint approved the REKEY_ESCALATES amendment (contracts/DECISIONS.md
# Decision 1): a handshake that is happening anyway may pick the policy's
# top-ranked KEM if it is stronger, never a weaker one. Rotation alone is still
# not a threat escalation — stale session keys in RAM remain the reason to rekey.
REKEY_SEMANTICS = ("re-run the handshake at the algorithm in force, or at the "
                   "policy's top-ranked KEM if that is stronger; never weaker")


def build_algo_registry() -> dict:
    actions = []
    for action_index, (registry_key, algo) in enumerate(ACTIVE_ACTIONS.items()):
        is_rekey = algo["name"] == "rekey-now"
        entry = {
            "action_index": action_index,
            "registry_key": registry_key,
            "name": algo["name"],
            "standard": algo["standard"],
            "security": algo["security"],
            "cpu_cost": algo["cpu_cost"],
            "kind": "rekey" if is_rekey else "kem",
            # hybrid_kem.py passes `name` straight through to liboqs, so for the
            # KEM actions the name IS the liboqs algorithm identifier.
            "liboqs_id": None if is_rekey else algo["name"],
        }
        if is_rekey:
            entry["semantics"] = REKEY_SEMANTICS
        actions.append(entry)

    inactive = [
        {
            "registry_key": key,
            "name": algo["name"],
            "standard": algo["standard"],
            "reason_disabled": "draft NIST standard, not finalized",
        }
        for key, algo in ALGORITHMS.items()
        if not algo["active"]
    ]

    return {
        "schema_version": 1,
        "generated_by": GENERATOR,
        "source_of_truth": "client/vpn_daemon/algo_registry.py",
        "action_space_size": len(actions),
        "notes": [
            "action_index is the contiguous 0..N-1 index the RL policy emits; "
            "registry_key is the algo_registry.py key and is NOT contiguous "
            "(key 3 is the disabled HQC-256).",
            "Read action_space_size from the exported ONNX output shape rather "
            "than hardcoding it, so enabling HQC-256 later is a re-export "
            "instead of a Rust code change.",
        ],
        "actions": actions,
        "inactive": inactive,
    }


def build_state_vector() -> dict:
    fields = [
        (CPU_LOAD, "CPU_LOAD", "0=idle, 1=saturated",
         "Current CPU utilization", "StateObserver (psutil.cpu_percent)", None),
        (RAM_AVAIL, "RAM_AVAIL", "0=none free, 1=all free",
         "Fraction of RAM available", "StateObserver (psutil.virtual_memory)", None),
        (LATENCY, "LATENCY", "0=fast, 1=slow/unreachable",
         "ICMP round-trip; saturates to 1.0 if the host is unreachable",
         "StateObserver (single ping)", {"latency_cap_ms": LATENCY_CAP_MS}),
        (UPLOAD, "UPLOAD", "0=idle, 1=saturated",
         "Upload throughput", "StateObserver (psutil.net_io_counters delta)",
         {"upload_cap_bytes_per_sec": UPLOAD_CAP_BYTES_PER_SEC}),
        (CONN_TYPE, "CONN_TYPE", "0=wired, 0.5=wifi/unknown, 1=cellular",
         "Best-effort classification from interface names", "StateObserver",
         {"scores": CONNECTION_TYPE_SCORE}),
        (TIME_SINCE_REKEY, "TIME_SINCE_REKEY", "0=just rekeyed, 1=at or beyond cap",
         "Wall-clock since last key rotation; reset via mark_rekey()",
         "StateObserver", {"rekey_interval_cap_sec": REKEY_INTERVAL_CAP_SEC}),
        (THREAT, "THREAT", "0=no path evidence, >=0.5=path evidence",
         "Path threat (Week 11, decision D-B in contracts/RESPONSE_SPEC.md): "
         "the MitM jitter score, held at its peak for PATH_HOLD_TICKS ticks, "
         "updated only on ticks Layer 2 runs (CPU below 70%). Scans, uploads, "
         "retransmission, DNS changes and Layers 1/3 are in the combined "
         "anomaly score, which drives the UI, not this dimension",
         "anomaly_detector.PathThreat (Rust: anomaly::PathThreat via "
         "ThreatMonitor::path_threat)", {"path_hold_ticks": PATH_HOLD_TICKS}),
    ]

    return {
        "schema_version": 1,
        "generated_by": GENERATOR,
        "source_of_truth": "client/rl_agent/vpn_env.py, client/rl_agent/state_observer.py",
        "dim": STATE_DIM,
        "dtype": "float32",
        "range": [0.0, 1.0],
        "notes": [
            "Index order is frozen. Both VPNEnv and StateObserver clip to [0,1].",
            "The normalization caps below are reasoned first-pass choices, not "
            "calibrated against real traffic. They may be retuned; that changes "
            "the raw-metric mapping, not the interface.",
        ],
        "fields": [
            {
                "index": index,
                "name": name,
                "range": range_desc,
                "semantics": semantics,
                "produced_by": producer,
                **({"normalization": norm} if norm else {}),
            }
            for index, name, range_desc, semantics, producer, norm in fields
        ],
    }


# The tick shapes the scenarios are built from. Named because they were
# retyped ~15 times below, which meant telling two cases apart was a matter of
# diffing float literals by eye.
_AGREE_512 = [0.97, 0.02, 0.005, 0.005]      # in-force ML-KEM-512 wins clearly
_AGREE_768 = [0.02, 0.95, 0.02, 0.01]       # agrees, when ML-KEM-768 is in force
_CHALLENGE_768 = [0.02, 0.95, 0.02, 0.01]    # ML-KEM-768 challenges, wide margin
_CHALLENGE_1024 = [0.02, 0.02, 0.95, 0.01]   # ML-KEM-1024 challenges, wide margin
_AMBIGUOUS = [0.45, 0.52, 0.02, 0.01]        # challenger leads by under MIN_MARGIN
# rekey wins outright. NOTE the KEM mass is not flat (1024 at 0.10 beats 512
# at 0.05), so under the default rekey_escalates this tick ALSO escalates
# in-force to ML-KEM-1024 — the cooldown case below exercises both at once.
_REKEY = [0.05, 0.05, 0.10, 0.80]
_REKEY_PREFERRING_1024 = [0.02, 0.10, 0.28, 0.60]
_REKEY_PREFERRING_512 = [0.30, 0.05, 0.05, 0.60]
_CHALLENGE_512 = [0.85, 0.02, 0.03, 0.10]    # ML-KEM-512 challenges, wide margin
# rekey wins, but the KEM mass peaks at 1024 (0.05) which is never stronger
# than an in-force of ML-KEM-1024 itself — used starting from in_force=2 to
# exercise a rekey that fires without escalating.
_REKEY_NO_ESCALATE = [0.02, 0.03, 0.05, 0.90]

# Scenario names double as the failure message a Rust test prints, so they say
# what the tick sequence is exercising rather than "case 3".
_GATE_SCENARIOS = [
    ("steady state: policy agrees with the algorithm in force", 0,
     [_AGREE_512] * 4),
    ("single-tick noise spike is absorbed, no handshake", 0,
     [_AGREE_512, _CHALLENGE_768, _AGREE_512, _AGREE_512]),
    ("sustained escalation is confirmed on the third tick", 0,
     [_AGREE_512] + [_CHALLENGE_768] * 4),
    ("alternating challengers never accumulate a streak", 0,
     [_CHALLENGE_768, _CHALLENGE_1024] * 2),
    ("ambiguous state: margin below threshold blocks the change", 0,
     [_AMBIGUOUS] * 5),
    ("rekey fires immediately, then the cooldown holds", 0,
     [_REKEY] * 3),
    ("rekey escalates to the policy's top-ranked KEM", 0,
     [_REKEY_PREFERRING_1024]),
    ("rekey never downgrades the algorithm in force", 2,
     [_REKEY_PREFERRING_512]),
    ("a rekey resets a challenger streak, even when it does not escalate", 2,
     [_CHALLENGE_512, _CHALLENGE_512, _REKEY_NO_ESCALATE, _CHALLENGE_512]),
    # The Week 4 bug (tests/test_phase4.py::test_escalation_resets_the_confirm_streak):
    # two ticks bank a streak toward ML-KEM-768, a rekey escalates in-force to
    # ML-KEM-1024, and the challenger's next tick must start a fresh streak
    # rather than confirm a one-tick downgrade. None of the cases above
    # exercised the escalating branch with a streak live, so a port could pass
    # them all and still carry the bug.
    ("an escalating rekey resets a challenger streak", 0,
     [_CHALLENGE_768, _CHALLENGE_768, _REKEY_PREFERRING_1024, _CHALLENGE_768]),
    # Week 11 (RESPONSE_SPEC R4): a key at the age cap is rotated by the
    # gate's timer. A tick is `(probs, key_due)`; a bare list means not due.
    ("week11 a due key is rotated at the algorithm in force, whatever the policy says", 1,
     [(_CHALLENGE_1024, True), _CHALLENGE_1024, _CHALLENGE_1024, _CHALLENGE_1024]),
    ("week11 a timer rekey that keeps failing waits out the cooldown", 1,
     [(_AGREE_768, True)] * 14),
    ("week11 a due tick breaks a challenger streak", 1,
     [_CHALLENGE_1024, _CHALLENGE_1024, (_AGREE_768, True), _CHALLENGE_1024, _CHALLENGE_1024]),
]


def build_decision_gate_vectors() -> dict:
    cases = []
    for name, initial, ticks in _GATE_SCENARIOS:
        gate = decision_gate.DecisionGate(in_force=initial)
        steps = []
        for tick in ticks:
            probs, key_due = tick if isinstance(tick, tuple) else (tick, False)
            d = gate.update(probs, key_due=key_due)
            steps.append({
                "probs": [round(float(x), 6) for x in probs],
                "key_due": bool(key_due),
                "expect": {
                    "in_force": d.in_force,
                    "in_force_name": d.in_force_name,
                    "change_algorithm": bool(d.change_algorithm),
                    "rekey": bool(d.rekey),
                    "reason": d.reason,
                },
            })
        cases.append({"name": name, "initial_in_force": initial, "ticks": steps})

    return {
        "schema_version": 1,
        "generated_by": GENERATOR,
        "source_of_truth": "client/rl_agent/decision_gate.py",
        "purpose": (
            "Verify a port of the decision gate tick-for-tick. Feed each "
            "case's `probs` (softmax over the ONNX logits) to the gate in "
            "order, starting from `initial_in_force`, and assert every "
            "`expect` field after every tick (`reason` is one of the gate's "
            "fixed strings, so a port can compare it exactly). `key_due` (Week 11) "
            "is the caller's flag that the key reached the rotation cap. The gate is stateful, so a "
            "case only means anything replayed in sequence from a fresh gate."
        ),
        "constants": {
            "tick_seconds": decision_gate.TICK_SECONDS,
            "confirm_ticks": decision_gate.CONFIRM_TICKS,
            "min_margin": decision_gate.MIN_MARGIN,
            "rekey_cooldown_ticks": decision_gate.REKEY_COOLDOWN_TICKS,
            "rekey_escalates": decision_gate.REKEY_ESCALATES,
        },
        "cases": cases,
    }


# ---------------------------------------------------------- Anomaly vectors
#
# Mirrors build_decision_gate_vectors()'s pattern: named scenarios, each a
# tick sequence replayed through a fresh AnomalyCombiner, with every output
# field captured as ACTUAL run output (never hand-typed) — same as above,
# a port is correct when it reproduces this file, not when it satisfies a
# separately-typed expectation that could itself be wrong.
#
# Unlike the gate (4 floats), a tick here is ~14 named fields, so scenarios
# build on a few reusable fixtures instead of positional literals.

_QUIET_METRICS = dict(
    latency=20.0, packet_rate=50.0, packet_size=500.0,
    distinct_ports=2, connection_attempts=5, failed_attempts=0,
    retransmit_rate=0.0, latency_ms=20.0,
    upload_bytes_per_sec=1000.0, download_bytes_per_sec=5000.0,
    dns_server="1.1.1.1",
    # Week 11: busy enough that the retransmit rate is a reading.
    tcp_segments_sent=200,
)
_QUIET_PACKETS = dict(
    packet_sizes=[500, 520, 480, 510], arrival_times=[0.0, 1.0, 2.0, 3.0],
    outbound=[True, False, True, False],
)
_SPARSE_PACKETS = dict(packet_sizes=[60, 60], arrival_times=[0.0, 1.0], outbound=[True, True])
_SCAN_PACKETS = dict(
    packet_sizes=[58] * 10, arrival_times=list(range(10)), outbound=[True] * 10,
)


def _tick(cpu_load: float, packets: dict = _QUIET_PACKETS, **overrides) -> dict:
    t = {"cpu_load": cpu_load, **_QUIET_METRICS, **packets}
    t.update(overrides)
    return t


# cpu_load bands: 0.1 -> both layers active; 0.5 -> layer2 on, layer3 off
# (between the two gates); 0.9 -> both off.
_ANOMALY_SCENARIOS: list[tuple[str, list[dict]]] = [
    ("layer1 catches a latency outlier with layers 2 and 3 both gated off", [
        *[_tick(0.9, latency=20.0 + (i % 5)) for i in range(50)],
        _tick(0.9, latency=5000.0),
    ]),
    ("layer2 port_scan fires between the two gates (layer3 stays off)", [
        _tick(0.5, distinct_ports=20, connection_attempts=20, failed_attempts=16),
    ]),
    ("layer2 retransmission needs two consecutive elevated ticks", [
        _tick(0.5, retransmit_rate=0.5),
        _tick(0.5, retransmit_rate=0.5),
    ]),
    ("layer2 mitm jitter needs a full window then two elevated ticks", [
        *[_tick(0.5, latency_ms=20.0 + 400.0 * (i % 2)) for i in range(7)],
    ]),
    ("layer2 exfiltration needs two consecutive upload-heavy ticks", [
        _tick(0.5, upload_bytes_per_sec=3_000_000.0, download_bytes_per_sec=100_000.0),
        _tick(0.5, upload_bytes_per_sec=3_000_000.0, download_bytes_per_sec=100_000.0),
        _tick(0.5, upload_bytes_per_sec=3_000_000.0, download_bytes_per_sec=100_000.0),
        _tick(0.5, upload_bytes_per_sec=3_000_000.0, download_bytes_per_sec=100_000.0),
    ]),
    ("layer2 dns_change needs a prior baseline before it can fire", [
        _tick(0.5, dns_server="1.1.1.1"),
        _tick(0.5, dns_server="8.8.8.8"),
    ]),
    ("layer3 scores a benign-shaped tick when cpu is below its own gate", [
        _tick(0.1, packets=_QUIET_PACKETS),
    ]),
    ("layer3 scores a scan-shaped tick repeated across a session", [
        _tick(0.1, packets=_SCAN_PACKETS) for _ in range(20)
    ]),
    ("layer3 gate is strict-less-than: exactly at the threshold is inactive", [
        _tick(LAYER3_CPU_GATE, packets=_QUIET_PACKETS),
    ]),
    ("layer2 gate is strict-less-than: exactly at the threshold is inactive", [
        _tick(LAYER2_CPU_GATE, distinct_ports=20, connection_attempts=20, failed_attempts=16),
    ]),
    # Week 10 (Member 3): score persistence + adaptive retransmit threshold
    # (evaluation/PREREGISTRATION_threat_fp.md section 5).
    ("week10 one retransmit spike alone does not raise the score", [
        _tick(0.5, retransmit_rate=0.0),
        _tick(0.5, retransmit_rate=0.9),
        _tick(0.5, retransmit_rate=0.0),
        _tick(0.5, retransmit_rate=0.0),
    ]),
    ("week10 a sustained retransmit spike raises the score from its second tick", [
        _tick(0.5, retransmit_rate=0.6),
        _tick(0.5, retransmit_rate=0.6),
        _tick(0.5, retransmit_rate=0.0),
        _tick(0.5, retransmit_rate=0.6),
    ]),
    ("week10 a network whose ordinary retransmit rate is high adapts its threshold", [
        *[_tick(0.5, retransmit_rate=0.20 + 0.10 * (i % 3)) for i in range(20)],
        _tick(0.5, retransmit_rate=0.30),
        _tick(0.5, retransmit_rate=0.30),
        _tick(0.5, retransmit_rate=0.95),
        _tick(0.5, retransmit_rate=0.95),
    ]),
    ("week10 the adaptive threshold never exceeds its 0.50 ceiling", [
        *[_tick(0.5, retransmit_rate=0.45 + 0.30 * (i % 2)) for i in range(20)],
        _tick(0.5, retransmit_rate=1.0),
        _tick(0.5, retransmit_rate=1.0),
    ]),
    ("week10 one latency outlier spans the 3-tick jitter window, so 2-of-3 does not suppress it (lost pings are handled upstream in threat.rs)", [
        _tick(0.5, latency_ms=50.0),
        _tick(0.5, latency_ms=52.0),
        _tick(0.5, latency_ms=48.0),
        _tick(0.5, latency_ms=1000.0),
        _tick(0.5, latency_ms=50.0),
        _tick(0.5, latency_ms=51.0),
        _tick(0.5, latency_ms=49.0),
    ]),
    ("a not-ready sparse layer3 tick never masks a real layer1 hit", [
        *[_tick(0.1, latency=20.0 + (i % 5), packets=_SPARSE_PACKETS) for i in range(50)],
        _tick(0.1, latency=5000.0, packets=_SPARSE_PACKETS),
    ]),
    # Week 11 (Member 3): Member 2's Windows false alarms
    # (evaluation/PREREGISTRATION_threat_fp_2.md).
    ("week11 a retransmit rate over a handful of segments is no reading", [
        *[_tick(0.5, retransmit_rate=r, tcp_segments_sent=n)
          for r, n in [(1.0, 1), (0.5, 2), (0.3333333333333333, 3), (1.0, 2), (0.25, 4), (0.5, 49)]],
        _tick(0.5, retransmit_rate=0.6, tcp_segments_sent=50),
        _tick(0.5, retransmit_rate=0.6, tcp_segments_sent=50),
    ]),
    ("week11 an unknown segment count takes the rate at face value", [
        _tick(0.5, retransmit_rate=0.6, tcp_segments_sent=None),
        _tick(0.5, retransmit_rate=0.6, tcp_segments_sent=None),
    ]),
    ("week11 a fully failed scan scores 1.0 and is credited to port_scan", [
        _tick(0.5),
        _tick(0.5, distinct_ports=50, connection_attempts=50, failed_attempts=50,
              retransmit_rate=1.0, tcp_segments_sent=120),
    ]),
    ("week11 one slow ping is not mitm jitter; ten seconds of it is not either", [
        *[_tick(0.5, latency_ms=60.0 + (i % 3)) for i in range(6)],
        _tick(0.5, latency_ms=740.0),
        *[_tick(0.5, latency_ms=60.0 + (i % 3)) for i in range(5)],
        _tick(0.5, latency_ms=713.0), _tick(0.5, latency_ms=636.0),
        *[_tick(0.5, latency_ms=70.0 + (i % 3)) for i in range(8)],
    ]),
    ("week11 a relay's sustained jitter reaches the score after 6 of 9 windows", [
        *[_tick(0.5, latency_ms=60.0 + (i % 3)) for i in range(5)],
        *[_tick(0.5, latency_ms=60.0 + 400.0 * (i % 2)) for i in range(14)],
    ]),
    ("week11 exfiltration on a slow uplink: 500 KB/s one-way for 4 ticks", [
        _tick(0.5, upload_bytes_per_sec=2_000.0, download_bytes_per_sec=9_000.0),
        *[_tick(0.5, upload_bytes_per_sec=500_000.0, download_bytes_per_sec=30_000.0) for _ in range(4)],
    ]),
    ("week11 a two-tick upload burst is not exfiltration", [
        _tick(0.5, upload_bytes_per_sec=598_000.0, download_bytes_per_sec=60_000.0),
        _tick(0.5, upload_bytes_per_sec=993_000.0, download_bytes_per_sec=84_000.0),
        _tick(0.5, upload_bytes_per_sec=2_000.0, download_bytes_per_sec=9_000.0),
        _tick(0.5, upload_bytes_per_sec=1_500.0, download_bytes_per_sec=7_000.0),
    ]),
    ("week11 layer1 alone stays below the elevated line", [
        *[_tick(0.9, latency=20.0 + (i % 5), packet_rate=50.0 + (i % 7)) for i in range(50)],
        _tick(0.9, latency=5000.0, packet_rate=50_000.0),
        _tick(0.9, latency=9000.0, packet_rate=90_000.0),
    ]),
]


def build_anomaly_vectors() -> dict:
    cases = []
    for name, ticks in _ANOMALY_SCENARIOS:
        combiner = AnomalyCombiner()
        path = PathThreat()
        steps = []
        for tick in ticks:
            packets = {k: tick[k] for k in ("packet_sizes", "arrival_times", "outbound")}
            metrics = {k: v for k, v in tick.items() if k not in packets and k != "cpu_load"}
            r = combiner.update(tick["cpu_load"], **metrics, **packets)
            # Week 11, D-B: the policy's THREAT. MitM's score when Layer 2
            # ran (0 while its window isn't ready), None when gated.
            mitm = r["detail"]["layers"].get("mitm_latency")
            path_threat = path.update(
                None if not r["detail"]["layer2_active"]
                else (float(mitm["threat_score"]) if mitm["ready"] else 0.0))
            steps.append({
                "input": tick,
                "expect": {
                    "anomalous": bool(r["anomalous"]),
                    "threat_score": round(float(r["threat_score"]), 6),
                    "ready": bool(r["ready"]),
                    "layer2_active": bool(r["detail"]["layer2_active"]),
                    "layer3_active": bool(r["detail"]["layer3_active"]),
                    # Week 10: per-layer attribution. null = gated off or
                    # not ready (contributed nothing); a number = counted.
                    "layers": {
                        k: (None if v is None else round(v, 6))
                        for k, v in layer_scores(r["detail"]["layers"]).items()
                    },
                    "source": r["detail"]["source"],
                    "path_threat": round(float(path_threat), 6),
                },
            })
        cases.append({"name": name, "ticks": steps})

    return {
        "schema_version": 1,
        "generated_by": GENERATOR,
        "source_of_truth": "client/rl_agent/anomaly_detector.py",
        "purpose": (
            "Verify a port of AnomalyCombiner tick-for-tick, Layer 3 included, "
            "and of PathThreat (Week 11, D-B: `path_threat` is the policy's THREAT, "
            "fed the MitM score when Layer 2 ran, nothing when gated). "
            "Feed each case's ticks to a fresh combiner in order and assert "
            "`expect` after every tick. `threat_score` ties this file to "
            "whichever isolation_forest.joblib/calibration generated it -- "
            "regenerate after every retrain "
            "(isolation_forest_test_vectors.json carries the tree-level "
            "parity check for Layer 3 alone, independent of the combiner)."
        ),
        "constants": {
            "layer2_cpu_gate": LAYER2_CPU_GATE,
            "layer3_cpu_gate": LAYER3_CPU_GATE,
        },
        "cases": cases,
    }


def build_manifest(artifacts: list[str]) -> dict:
    """Checksums for everything a consumer copies out of this repo.

    The hazard this closes: `ppo_vpn_agent.onnx`, `policy_test_vectors.json`
    and `algo_registry.json` only agree with each other if they came from the
    same export. Once Member 1 copies them into a Rust crate's assets, nothing
    downstream can tell a matched set from a stale one — and a stale policy
    paired with a current registry fails silently, as wrong algorithm choices
    rather than an error. Hashing them together means the Rust build can
    assert the set is coherent before it ships.
    """
    entries = {}
    for rel in artifacts:
        path = REPO_ROOT / rel
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        entries[rel] = {"sha256": digest, "bytes": path.stat().st_size}

    return {
        "schema_version": 1,
        "generated_by": GENERATOR,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_commit": _git_commit(),
        "note": (
            "Verify every artifact against these digests after copying them "
            "into another repo. A mismatch means the set is not the one this "
            "manifest describes; re-run the generator rather than guessing "
            "which file is stale."
        ),
        "artifacts": entries,
    }


def _git_commit() -> dict | None:
    """HEAD, plus whether the tree was dirty when this ran.

    The commit alone would be misleading: these files are normally generated
    *before* the commit that ships them, so HEAD is the previous one. The
    dirty flag says so out loud instead of letting a consumer assume the
    artifacts correspond to that commit's contents.
    """
    def _run(*args: str) -> str | None:
        try:
            out = subprocess.run(["git", "-C", str(REPO_ROOT), *args],
                                 capture_output=True, text=True, timeout=5)
            return out.stdout if out.returncode == 0 else None
        except (OSError, subprocess.SubprocessError):
            return None

    head = _run("rev-parse", "HEAD")
    if head is None:
        return None
    status = _run("status", "--porcelain")
    return {
        "head": head.strip(),
        "tree_dirty": bool(status and status.strip()),
        "note": ("generated from the working tree; when tree_dirty is true the "
                 "artifacts do not correspond to `head` but to the commit made "
                 "immediately after it"),
    }


def write(name: str, payload: dict) -> None:
    CONTRACTS_DIR.mkdir(parents=True, exist_ok=True)
    path = CONTRACTS_DIR / name
    path.write_text(json.dumps(payload, indent=2) + "\n")
    print(f"wrote {path.relative_to(REPO_ROOT)}")


def main() -> int:
    write("algo_registry.json", build_algo_registry())
    write("state_vector.json", build_state_vector())
    write("decision_gate_vectors.json", build_decision_gate_vectors())
    rc = export_onnx.main()
    if rc != 0:
        return rc

    # After export_onnx: build_anomaly_vectors() constructs a real
    # AnomalyCombiner, which loads the shipped isolation_forest.joblib --
    # must exist and be current before this runs (train_isolation_forest.py).
    rc = export_forest_trees.main()
    if rc != 0:
        return rc
    write("anomaly_vectors.json", build_anomaly_vectors())

    # Last, so it hashes the files this run just wrote.
    write("manifest.json", build_manifest([
        "contracts/algo_registry.json",
        "contracts/state_vector.json",
        "contracts/policy_test_vectors.json",
        "contracts/decision_gate_vectors.json",
        "contracts/anomaly_vectors.json",
        "contracts/isolation_forest_test_vectors.json",
        "client/rl_agent/models/ppo_vpn_agent.onnx",
        "client/rl_agent/models/isolation_forest.joblib",
        "client/rl_agent/models/isolation_forest_calibration.json",
        "client/rl_agent/models/isolation_forest_trees.json",
    ]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
