# client/rl_agent/world_w11.py
"""
Week 11 (Member 3): the training world and reward the retrained agent learns
from, built to satisfy `contracts/RESPONSE_SPEC.md`.

What is different from `vpn_env.VPNEnv` (left untouched, so every earlier
result and test still reproduces), and why:

1. THREAT is the *path* threat (decision D-B): the MitM jitter score held for
   `PATH_HOLD_TICKS` (anomaly_detector.PathThreat). It is not a random walk
   with 5%-per-tick spikes starting from Beta(4,1) (mean 0.8). It is replayed
   from the recorded tuning-set traces through the Week 11 detector,
   whole runs at a time so persistence is kept, with synthetic relay episodes
   injected into the real latency series (see `inject_relay`).
2. A rekey no longer cuts THREAT by 0.5. Rotating the PSK doesn't remove an
   on-path party (RESPONSE_SPEC.md), and teaching the agent that it does
   makes rekeying look like a threat response.
3. TIME_SINCE_REKEY runs on the real clock: +5 s / 3600 s per tick (it was
   +0.02, i.e. the cap in 4 minutes), reset by a rekey.
4. The reward is the specification: ML-KEM-768 by default (D-A), 1024 on path
   evidence, rekey when the key reaches the cap and not before, 512 never.
   CPU, RAM, latency, upload and connection type do not enter it: the level
   costs < 0.5 ms per handshake (Member 2's load test), so they are not
   reasons. They are still in the observation, randomized, so the policy
   learns to ignore them.

Known approximation: the live client also resets the key age on an
algorithm change (a renegotiation rotates the key, `session/mod.rs`). The env
has no in-force algorithm (the policy doesn't observe one), so it can't.
Effect: the sim reaches the age cap later after an escalation than the live
client does, so it never under-rekeys.
"""
import json
import sys
from pathlib import Path

import gymnasium as gym
import numpy as np
from gymnasium import spaces

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from client.rl_agent.anomaly_detector import (  # noqa: E402
    ANOMALOUS_THREAT_THRESHOLD, LAYER2_CPU_GATE, MitMLatencySignature, PathThreat,
)
from client.rl_agent.vpn_env import (  # noqa: E402
    ACTION_NAMES, ACTION_SECURITY, CONN_TYPE, CPU_LOAD, LATENCY, N_ACTIONS,
    RAM_AVAIL, REKEY_ACTION_IDX, STATE_DIM, THREAT, TIME_SINCE_REKEY, UPLOAD,
)

TICK_SECONDS = 5.0
REKEY_INTERVAL_CAP_SEC = 3600.0                 # state_vector.json
AGE_STEP = TICK_SECONDS / REKEY_INTERVAL_CAP_SEC  # 1/720 per tick
AGE_DUE = 1.0 - 0.5 * AGE_STEP                  # "at the cap", float-safe

# ---------------------------------------------------------------- reward

PATH_EVIDENCE = ANOMALOUS_THREAT_THRESHOLD      # MitM score "elevated" line
SECURITY_DEFAULT = float(ACTION_SECURITY[ACTION_NAMES.index("ML-KEM-768")])
SECURITY_PATH = float(ACTION_SECURITY[ACTION_NAMES.index("ML-KEM-1024")])
SHORTFALL_WEIGHT = 3.0     # as the legacy reward: too little security dominates
OVERSHOOT_WEIGHT = 1.0     # 1024 without evidence: R1's MUST NOT. Costs bytes
                           # and a ~2 s stall on path-MTU black holes, not CPU.
AGE_OVERDUE_PENALTY = 0.5  # per tick of holding a key past the cap (R4)
REKEY_COST = 0.1           # one handshake
EARLY_REKEY_PENALTY = 0.5  # rekeying before the cap buys nothing (R1)


def required_security(path_threat):
    return np.where(np.asarray(path_threat) >= PATH_EVIDENCE, SECURITY_PATH, SECURITY_DEFAULT)


def action_rewards_w11(states: np.ndarray) -> np.ndarray:
    """(N, 7) states -> (N, n_actions) rewards. Reads only THREAT (path
    threat) and TIME_SINCE_REKEY, by design (module docstring, point 4)."""
    states = np.atleast_2d(np.asarray(states, dtype=np.float64))
    need = required_security(states[:, THREAT])
    due = states[:, TIME_SINCE_REKEY] >= AGE_DUE
    cols = []
    for a in range(N_ACTIONS):
        if a == REKEY_ACTION_IDX:
            cols.append(1.0 - REKEY_COST - np.where(due, 0.0, EARLY_REKEY_PENALTY))
        else:
            sec = ACTION_SECURITY[a]
            cols.append(1.0
                        - SHORTFALL_WEIGHT * np.maximum(0.0, need - sec)
                        - OVERSHOOT_WEIGHT * np.maximum(0.0, sec - need)
                        - np.where(due, AGE_OVERDUE_PENALTY, 0.0))
    return np.stack(cols, axis=1)


def spec_action(path_threat: float, age: float) -> int:
    """The action RESPONSE_SPEC.md R1/R2/R4 call for, as an action index."""
    if age >= AGE_DUE:
        return REKEY_ACTION_IDX
    return ACTION_NAMES.index("ML-KEM-1024" if path_threat >= PATH_EVIDENCE else "ML-KEM-768")


# ------------------------------------------------- attempt 2 ("b") reward

# Retrain attempt 1 failed (evaluation/RETRAIN_W11_RESULTS.md): the policy
# couldn't learn "rekey exactly at the cap" (due states are 0.12% of
# training). In attempt 2 the key-age rotation is a rule the client enforces
# (decision gate, `key_due`), as WireGuard's own rekey timer is, and the
# policy chooses only the KEM. Its reward therefore ignores key age, and
# rekey-now is never the right answer: the timer rekeys, the policy doesn't.


def action_rewards_w11b(states: np.ndarray) -> np.ndarray:
    states = np.atleast_2d(np.asarray(states, dtype=np.float64))
    need = required_security(states[:, THREAT])
    cols = []
    for a in range(N_ACTIONS):
        if a == REKEY_ACTION_IDX:
            cols.append(np.full(len(states), 1.0 - REKEY_COST - EARLY_REKEY_PENALTY))
        else:
            sec = ACTION_SECURITY[a]
            cols.append(1.0
                        - SHORTFALL_WEIGHT * np.maximum(0.0, need - sec)
                        - OVERSHOOT_WEIGHT * np.maximum(0.0, sec - need))
    return np.stack(cols, axis=1)


def spec_action_b(path_threat: float) -> int:
    """RESPONSE_SPEC R1/R2 for the policy; R4 is the client's timer."""
    return ACTION_NAMES.index("ML-KEM-1024" if path_threat >= PATH_EVIDENCE else "ML-KEM-768")


def boundary_sequence(length: int, rng, lo: float = 0.35, hi: float = 0.65) -> np.ndarray:
    """Attempt 2 training aid: piecewise-constant path threat at levels
    U(lo, hi), held 5-60 ticks each, the shape the held MitM score has.
    Attempt 1 saw only 9.6% of ticks within 0.05 of the line and blurred it
    by +/-0.02."""
    out = []
    while len(out) < length:
        out += [rng.uniform(lo, hi)] * int(rng.integers(5, 61))
    return np.array(out[:length])


# ------------------------------------------------- trace-driven path threat

# The Week 11 tuning set (evaluation/PREREGISTRATION_threat_fp_2.md section 3)
# that has latency. The VM traces carry no latency. Held-out recordings
# (section 4: Member 2's v3 re-record, evaluation/benign/mac-heldout-*) must
# never be added: they judge the result.
TUNING_TRACES = (
    "evaluation/raw/member2/win-jazz-hotspot-benign.jsonl",
    "evaluation/raw/member2/win-hotspot-then-eduroam-benign.jsonl",
    "evaluation/raw/member2/win-eduroam-attacks.jsonl",
    "evaluation/benign/mac-wifi-warp-1.jsonl",
)


def load_trace(path) -> tuple[list, list]:
    """(latency_ms per tick with lost probes as the last reachable reading,
    the way threat.rs feeds them; cpu_load per tick)."""
    lat, cpu, last = [], [], None
    for line in open(ROOT / path):
        r = json.loads(line)
        if r.get("kind") != "tick":
            continue
        if r.get("latency_ms") is not None:
            last = float(r["latency_ms"])
        lat.append(last if last is not None else 0.0)
        cpu.append(float(r.get("cpu_load") or 0.0))
    return lat, cpu


def path_threat_series(latency_ms, cpu_load) -> np.ndarray:
    """Replay a latency series through the Week 11 MitM signature and the
    PathThreat hold, honouring the Layer 2 CPU gate tick by tick."""
    mitm, hold = MitMLatencySignature(), PathThreat()
    out = np.empty(len(latency_ms))
    for i, (lat, cpu) in enumerate(zip(latency_ms, cpu_load)):
        score = mitm.update(lat)["threat_score"] if cpu < LAYER2_CPU_GATE else None
        out[i] = hold.update(score)
    return out


def inject_relay(latency_ms, start, duration, amplitude_ms, rng) -> list:
    """A relay on the path adds a variable delay, U(0, amplitude) per probe,
    for `duration` ticks from `start`. Synthetic: no real relay trace exists.
    Amplitudes span both sides of what the 280 ms jitter line can see, so the
    agent meets path threat at every level, including just under 0.5."""
    out = list(latency_ms)
    for i in range(start, min(len(out), start + duration)):
        out[i] = out[i] + rng.uniform(0.0, amplitude_ms)
    return out


def build_library(seed: int = 0, injected_per_trace: int = 12):
    """Path-threat series: one benign series per tuning trace, plus
    `injected_per_trace` copies of each with 1-2 relay episodes
    (amplitude U(200, 1500) ms, duration log-uniform 6-240 ticks)."""
    rng = np.random.default_rng(seed)
    benign, injected = [], []
    for path in TUNING_TRACES:
        lat, cpu = load_trace(path)
        benign.append(path_threat_series(lat, cpu))
        for _ in range(injected_per_trace):
            l2 = lat
            for _ in range(rng.integers(1, 3)):
                dur = int(np.exp(rng.uniform(np.log(6), np.log(240))))
                start = int(rng.integers(0, max(1, len(lat) - dur)))
                l2 = inject_relay(l2, start, dur, rng.uniform(200.0, 1500.0), rng)
            injected.append(path_threat_series(l2, cpu))
    return benign, injected


# -------------------------------------------------------------------- env

class VPNEnvW11(gym.Env):
    """Same observation and action spaces as VPNEnv; Week 11 world."""

    metadata = {"render_modes": []}

    def __init__(self, episode_len: int = 200, seed: int | None = None, *,
                 library=None, attack_share: float = 0.5, attempt: str = "a",
                 boundary_share: float = 0.0):
        """`attempt="a"` is retrain attempt 1, unchanged. `"b"` (attempt 2):
        reward `action_rewards_w11b`, and the key is rotated by the client's
        timer when it reaches the cap (as the decision gate does live), not
        by the policy. `boundary_share` of episodes use `boundary_sequence`."""
        super().__init__()
        if attempt not in ("a", "b"):
            raise ValueError(f"attempt must be 'a' or 'b', got {attempt!r}")
        self.episode_len = episode_len
        self.attack_share = attack_share
        self.attempt = attempt
        self.boundary_share = boundary_share
        self.observation_space = spaces.Box(0.0, 1.0, shape=(STATE_DIM,), dtype=np.float32)
        self.action_space = spaces.Discrete(N_ACTIONS)
        self._rng = np.random.default_rng(seed)
        self._benign, self._injected = library if library is not None else build_library()
        self._threat = None
        self._t = 0
        self._ticks_since_rekey = 0
        self._state = None

    def _threat_sequence(self) -> np.ndarray:
        """Whole recorded runs, chained from a random offset, until the
        episode is covered. Never splices inside a run except at its start."""
        if self.boundary_share > 0.0 and self._rng.random() < self.boundary_share:
            return boundary_sequence(self.episode_len + 1, self._rng)
        pool = self._injected if self._rng.random() < self.attack_share else self._benign
        seq, need = [], self.episode_len + 1
        first = pool[self._rng.integers(len(pool))]
        seq.append(first[self._rng.integers(len(first)):])
        while sum(len(s) for s in seq) < need:
            seq.append(pool[self._rng.integers(len(pool))])
        return np.concatenate(seq)[:need]

    def _observe(self) -> np.ndarray:
        s = self._state
        s[THREAT] = self._threat[self._t]
        s[TIME_SINCE_REKEY] = min(1.0, self._ticks_since_rekey * AGE_STEP)
        return s.copy()

    def reset(self, *, seed: int | None = None, options=None):
        super().reset(seed=seed)
        if seed is not None:
            self._rng = np.random.default_rng(seed)
        self._threat = self._threat_sequence()
        self._t = 0
        # Just connected (age 0) 30% of the time, else anywhere up to past the cap.
        self._ticks_since_rekey = 0 if self._rng.random() < 0.3 else int(self._rng.integers(0, 761))
        s = self._rng.uniform(0.0, 1.0, size=STATE_DIM)
        s[CONN_TYPE] = self._rng.choice([0.0, 0.5, 1.0])
        self._state = s.astype(np.float32)
        return self._observe(), {}

    def step(self, action_idx: int):
        assert self.action_space.contains(action_idx)
        obs = self._observe()
        if self.attempt == "a":
            reward = float(action_rewards_w11(obs[None, :])[0, action_idx])
            rotated = action_idx == REKEY_ACTION_IDX
        else:
            reward = float(action_rewards_w11b(obs[None, :])[0, action_idx])
            rotated = action_idx == REKEY_ACTION_IDX or obs[TIME_SINCE_REKEY] >= AGE_DUE
        self._ticks_since_rekey = 0 if rotated else self._ticks_since_rekey + 1
        # The dimensions the reward ignores wander, so nothing is learned from them.
        for d in (CPU_LOAD, RAM_AVAIL, LATENCY, UPLOAD):
            self._state[d] = np.clip(self._state[d] + self._rng.normal(0.0, 0.05), 0.0, 1.0)
        self._t += 1
        truncated = self._t >= self.episode_len
        return self._observe(), reward, False, truncated, {"algo": ACTION_NAMES[action_idx]}
