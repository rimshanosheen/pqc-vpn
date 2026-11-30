"""Replay recorded real sessions through every policy under comparison.

Input: per-tick traces written by `desktop/src-tauri/examples/record_trace.rs`
(a real session: live device + traffic readings -> anomaly layers -> state
vector), one JSON object per line.

Why replay is valid here: of the 7 state dimensions, only TIME_SINCE_REKEY
depends on what the policy did (it resets on every key rotation). CPU, RAM,
latency, upload, connection type and THREAT are readings of the device and
its traffic, which the key-exchange policy does not change (a rekey swaps a
WireGuard PSK; it does not alter what traffic flows). So each policy sees the
recorded exogenous readings verbatim and its own TIME_SINCE_REKEY, recomputed
from the recorded tick timestamps and its own rotation history.

Fidelity check (pre-registered, PREREGISTRATION.md section 7): replaying the
learned agent on a trace must reproduce that same trace's live decisions,
which the live client recorded (`raw_choice`, `in_force`). Any disagreement
is reported, because it would mean the replay is not the real client.

Policies:
  agent       the shipped ONNX policy + the real DecisionGate (Python
              reference, parity-pinned to the Rust gate by
              contracts/decision_gate_vectors.json)
  rule_based  client.rl_agent.evaluate.rule_based_policy, as one-hot
              probabilities through the SAME DecisionGate, so both adaptive
              policies get identical debouncing and cooldowns
  static_768  connect at ML-KEM-768, never rotate the PSK
  classical   WireGuard without a PSK: no post-quantum handshake at all
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from client.rl_agent.decision_gate import DecisionGate  # noqa: E402
from client.rl_agent.evaluate import rule_based_policy  # noqa: E402

ONNX_PATH = ROOT / "client" / "rl_agent" / "models" / "ppo_vpn_agent.onnx"

LEVELS = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
REKEY_IDX = 3
# FIPS 203 section 8 / NIST PQC call for proposals: security categories.
# Classical X25519 is category 0 against a quantum adversary (Shor).
NIST_CATEGORY = {"classical": 0, "ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5}
CONN_TYPE, TIME_SINCE_REKEY, THREAT = 4, 5, 6
REKEY_CAP_S = 3600.0

# Pre-registered (PREREGISTRATION.md section 4.3).
ELEVATED_THREAT = 0.5
ONSET_RUN_TICKS = 3


def load_trace(path: Path) -> dict:
    header, connected, ticks, errors = None, None, [], []
    for line in Path(path).read_text().splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        kind = r.get("kind")
        if kind == "header":
            header = r
        elif kind == "connected":
            connected = r
        elif kind == "tick":
            ticks.append(r)
        elif kind == "error":
            errors.append(r)
    if header is None or connected is None or not ticks:
        raise ValueError(f"{path}: not a complete trace (header/connected/ticks)")
    return {"path": str(path), "header": header, "connected": connected, "ticks": ticks, "errors": errors}


def softmax(z: np.ndarray) -> np.ndarray:
    z = np.asarray(z, dtype=np.float64)
    e = np.exp(z - z.max())
    return e / e.sum()


class _Onnx:
    _session = None

    @classmethod
    def logits(cls, state) -> np.ndarray:
        if cls._session is None:
            import onnxruntime as ort
            cls._session = ort.InferenceSession(str(ONNX_PATH), providers=["CPUExecutionProvider"])
        x = np.asarray(state, dtype=np.float32).reshape(1, -1)
        name = cls._session.get_inputs()[0].name
        return cls._session.run(None, {name: x})[0][0]


@dataclass
class Step:
    level: str            # in force after this tick
    rotated: bool         # a handshake (renegotiate or rekey) ran this tick
    raw_choice: str | None = None


class Policy:
    name = "base"

    def connect(self, state) -> str:
        raise NotImplementedError

    def step(self, state) -> Step:
        raise NotImplementedError


class GatedPolicy(Policy):
    def probs(self, state) -> np.ndarray:
        raise NotImplementedError

    def connect(self, state) -> str:
        p = self.probs(state)
        idx = int(np.argmax(p[:REKEY_IDX]))       # agent.rs::best_kem
        self.gate = DecisionGate(in_force=idx)
        return LEVELS[idx]

    def step(self, state) -> Step:
        p = self.probs(state)
        d = self.gate.update(list(p))
        raw = int(np.argmax(p))
        return Step(
            level=LEVELS[d.in_force],
            rotated=bool(d.change_algorithm or d.rekey),
            raw_choice="rekey-now" if raw == REKEY_IDX else LEVELS[raw],
        )


class AgentPolicy(GatedPolicy):
    name = "agent"

    def probs(self, state):
        return softmax(_Onnx.logits(state))


class RulePolicy(GatedPolicy):
    name = "rule_based"

    def probs(self, state):
        p = np.zeros(4)
        p[rule_based_policy(np.asarray(state, dtype=np.float32))] = 1.0
        return p


class Static768(Policy):
    name = "static_768"

    def connect(self, state):
        return "ML-KEM-768"

    def step(self, state):
        return Step(level="ML-KEM-768", rotated=False)


class Classical(Policy):
    name = "classical"

    def connect(self, state):
        return "classical"

    def step(self, state):
        return Step(level="classical", rotated=False)


POLICIES = {p.name: p for p in (AgentPolicy, RulePolicy, Static768, Classical)}


@dataclass
class Replay:
    policy: str
    t_s: np.ndarray                 # tick time, seconds since connect
    dt_s: np.ndarray                # seconds this tick's reading covers
    level: list                     # in force during each tick's interval
    category: np.ndarray
    threat: np.ndarray
    bytes_tick: np.ndarray
    handshakes: list = field(default_factory=list)   # (t_s, level, kind)
    raw_choice: list = field(default_factory=list)
    tsr: np.ndarray | None = None


def replay(trace: dict, policy_name: str, conn_type_override: float | None = None) -> Replay:
    pol = POLICIES[policy_name]()
    t_connect = int(trace["connected"]["t_unix_ms"]) / 1e3
    ticks = trace["ticks"]

    def state_of(tick, t_now, t_rot):
        s = list(map(float, tick["state"]))
        s[TIME_SINCE_REKEY] = min(max(t_now - t_rot, 0.0) / REKEY_CAP_S, 1.0)
        if conn_type_override is not None:
            s[CONN_TYPE] = conn_type_override
        return s

    # Connect decision: the live client takes one reading at connect time
    # with TIME_SINCE_REKEY = 0 and does not record it; the first tick's
    # exogenous reading (5 s later) is the closest recorded proxy. The
    # fidelity check reports whether this reproduces the live connect level.
    level = pol.connect(state_of(ticks[0], t_connect, t_connect))
    handshakes = [] if level == "classical" else [(0.0, level, "connect")]
    t_rot, t_prev = t_connect, t_connect
    out_level, cats, ts, dts, thr, byt, raws, tsrs = [], [], [], [], [], [], [], []
    for tk in ticks:
        t_now = int(tk["t_unix_ms"]) / 1e3
        s = state_of(tk, t_now, t_rot)
        dt = t_now - t_prev
        # The interval (t_prev, t_now] was carried under the level in force
        # BEFORE this tick's decision.
        out_level.append(level)
        cats.append(NIST_CATEGORY[level])
        ts.append(t_now - t_connect)
        dts.append(dt)
        thr.append(float(tk["threat"]))
        byt.append((float(tk.get("upload_bytes_per_sec", 0.0)) + float(tk.get("download_bytes_per_sec", 0.0))) * dt)
        tsrs.append(s[TIME_SINCE_REKEY])
        st = pol.step(s)
        raws.append(st.raw_choice)
        if st.rotated:
            kind = "renegotiate" if st.level != level else "rekey"
            handshakes.append((t_now - t_connect, st.level, kind))
            t_rot = t_now
        level = st.level
        t_prev = t_now
    return Replay(
        policy=policy_name,
        t_s=np.array(ts), dt_s=np.array(dts), level=out_level, category=np.array(cats, dtype=float),
        threat=np.array(thr), bytes_tick=np.array(byt), handshakes=handshakes, raw_choice=raws,
        tsr=np.array(tsrs),
    )


# ------------------------------------------------------------------ metrics

def threat_onset_index(threat: np.ndarray, floor: float = ELEVATED_THREAT, run: int = ONSET_RUN_TICKS):
    """First tick of the first run of >= `run` consecutive ticks at or above
    `floor`; None if the trace never has one."""
    above = threat >= floor
    streak = 0
    for i, a in enumerate(above):
        streak = streak + 1 if a else 0
        if streak >= run:
            return i - run + 1
    return None


def metrics(r: Replay) -> dict:
    dur = float(r.dt_s.sum())
    tw_cat = float((r.category * r.dt_s).sum() / dur) if dur > 0 else float("nan")

    elevated = r.threat >= ELEVATED_THREAT
    el_time = float(r.dt_s[elevated].sum())
    frac_cat3_elev = float(r.dt_s[elevated & (r.category >= 3)].sum() / el_time) if el_time > 0 else None

    onset = threat_onset_index(r.threat)
    esc_s = rot_s = None
    esc_censored = rot_censored = None
    if onset is not None:
        t_on = r.t_s[onset]
        cat_on = r.category[onset]
        # category[i] is what was in force during tick i's interval, so an
        # escalation decided at tick j shows up in category[j+1].
        later = np.nonzero(r.category[onset:] > cat_on)[0]
        if later.size:
            esc_s, esc_censored = float(r.t_s[onset + later[0]] - t_on), False
        else:
            esc_s, esc_censored = float(r.t_s[-1] - t_on), True
        rots = [t for (t, _, k) in r.handshakes if k != "connect" and t >= t_on]
        if rots:
            rot_s, rot_censored = float(rots[0] - t_on), False
        else:
            rot_s, rot_censored = float(r.t_s[-1] - t_on), True

    # Bytes under each key. A key epoch runs from one handshake to the next;
    # the classical baseline has no post-quantum key, so its single "epoch"
    # is all traffic with no PQ protection.
    bounds = [t for (t, _, _) in r.handshakes] or [0.0]
    epoch_of_tick = np.searchsorted(np.array(bounds), r.t_s - r.dt_s, side="right") - 1
    epoch_bytes = np.bincount(np.clip(epoch_of_tick, 0, None), weights=r.bytes_tick, minlength=len(bounds))
    total_bytes = float(r.bytes_tick.sum())
    pq_bytes = float(r.bytes_tick[r.category >= 1].sum())

    hs_by_level = {lv: 0 for lv in LEVELS}
    for _, lv, _ in r.handshakes:
        hs_by_level[lv] += 1

    return {
        "policy": r.policy,
        "duration_s": dur,
        "tw_nist_category": tw_cat,
        "elevated_time_s": el_time,
        "frac_elevated_time_cat_ge3": frac_cat3_elev,
        "onset_tick": onset,
        "onset_to_escalation_s": esc_s,
        "escalation_censored": esc_censored,
        "onset_to_first_rotation_s": rot_s,
        "rotation_censored": rot_censored,
        "n_handshakes": len(r.handshakes),
        "handshakes_by_level": hs_by_level,
        "n_key_epochs": len(bounds) if r.policy != "classical" else 0,
        "max_bytes_per_key": float(epoch_bytes.max()) if r.policy != "classical" else None,
        "mean_bytes_per_key": float(epoch_bytes.mean()) if r.policy != "classical" else None,
        "total_bytes": total_bytes,
        "pq_protected_bytes_frac": pq_bytes / total_bytes if total_bytes > 0 else None,
    }


def fidelity(trace: dict) -> dict:
    """Replay the agent on its own trace and compare with what the live
    client recorded. Exact agreement is expected wherever the live handshake
    succeeded."""
    r = replay(trace, "agent")
    live_in_force = [tk["in_force"] for tk in trace["ticks"]]
    live_raw = [tk["raw_choice"] for tk in trace["ticks"]]
    # r.level[i] is what was in force BEFORE tick i's decision; the live
    # trace records in_force AFTER it. Shift by one to compare like for like.
    replay_after = r.level[1:] + [None]
    n = len(live_in_force)
    in_force_agree = sum(1 for i in range(n - 1) if replay_after[i] == live_in_force[i])
    raw_agree = sum(1 for a, b in zip(r.raw_choice, live_raw) if a == b)
    live_tsr = np.array([float(tk["state"][TIME_SINCE_REKEY]) for tk in trace["ticks"]])
    failed = sum(1 for tk in trace["ticks"] if str(tk.get("outcome", "")).startswith("failed"))
    return {
        "trace": trace["path"],
        "ticks": n,
        "connect_level_live": trace["connected"]["in_force"],
        "connect_level_replay": r.level[0],
        "raw_choice_agreement": raw_agree / n,
        "in_force_agreement": in_force_agree / max(n - 1, 1),
        "tsr_max_abs_err": float(np.max(np.abs(r.tsr - live_tsr))),
        "live_failed_handshakes": failed,
    }
