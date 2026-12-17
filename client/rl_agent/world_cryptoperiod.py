# client/rl_agent/world_cryptoperiod.py
"""
Week 12 (Member 3): the adaptive-cryptoperiod world. The RL agent decides,
every 5 s tick, whether to keep the post-quantum key or rotate it now, from
the live 7-dim state.

Why this job
------------
The shipped Week 3 policy picks ML-KEM-512 with probability 1.0 on every
logged live tick, even at THREAT = 1.0: its reward capped what threat could
ask for, and it invented CPU costs for the level. Week 11 measured that the
level is not a trade-off at all: a handshake takes 3 RTT + ~13 ms at every
level (STEP0B M1), 1024 costs +864 B, and always-1024 is within 1-4% of the
clairvoyant optimum (STEP0C). So the level is ML-KEM-1024 (decision D-A).

Key rotation *is* a trade-off. Each PSK comes from its own ML-KEM instance,
so whoever recovers one key (a future break of that instance, a memory
scrape) gets only the traffic sent under it (RESPONSE_SPEC, "key age" row).
Rotating more often shrinks that, and costs handshakes. NIST SP 800-57
Part 1 section 5.3 names the factors that set a cryptoperiod; the ones the
client can observe:

  volume of information flow ............... UPLOAD
  operating environment .................... CONN_TYPE
  threat from adversaries (on the path) .... THREAT (its MitM / relay part)
  whether a re-key can complete now ........ LATENCY (unreachable = 1.0)
  how long the key has been in use ......... TIME_SINCE_REKEY

and two it can observe that do *not* matter here: CPU_LOAD and RAM_AVAIL.
A handshake is ~13 ms of computation with no traffic gap (STEP0B M1, P1), so
a busy device is no reason to defer one. The agent is expected to learn to
ignore them, and is tested for it.

The cost model (every constant is below, with its source)
--------------------------------------------------------
Per 5 s tick:

    holding   = LAMBDA * hazard(CONN, relay on path, level) * X * TICK_S
    handshake = HANDSHAKE_COST           (each attempt, failed or not)

X is the exposure under the key protecting traffic right now: seconds of
use, each weighted by (1 + upload / V_REF). `hazard * X` is the expected
loss rate if that key is ever recovered: the holding cost of a renewal
problem. Under constant conditions the optimum is the square-root law

    T* = sqrt(2 * HANDSHAKE_COST / (LAMBDA * hazard * (1 + v / V_REF)))

(`analytic_period_s`, also the strongest rule baseline). LAMBDA is set so
the safest conditions (wired, no relay, an idle 5 KB/s link) give
T* = 1 hour, today's fixed rotation cap (RESPONSE_SPEC R4).

The hazard follows the *ground truth* of the simulation (is a relay really on
the path?), not the detector. The agent only sees THREAT, the live combined
score; a port scan or an upload also raise THREAT, and rotating buys nothing
against those (an endpoint compromise reads every new key: RESPONSE_SPEC),
so the agent must learn how far THREAT is evidence of a relay.

Measured, and used as measured: the 0-120 s WireGuard adoption lag (STEP0B
P2), the decision gate's cooldown, and the traffic, CPU, latency and THREAT
series (recorded traces replayed through the current Week 11 detector, so
THREAT is exactly what the live client computes). Declared, not measured
(SP 800-57 leaves them to the operator's risk assessment): V_REF, the
network prior (wired 1 : Wi-Fi 2 : cellular 3) and the relay multiplier (x10,
i.e. a 10% baseline chance that traffic is being recorded, ~100% with a
relay on the path).

Not modelled: a forced WireGuard handshake after `rotate_psk` (STEP0B phase
E; not in the product).

Two accountings (2026-12-17, evaluation/HEADROOM_VOLUME_RESULTS.md):
- "corrected" (default): a key is charged only for traffic it protected, and
  for both directions (a recovered key opens downloads too).
- "week12": what the shipped agent was trained and judged on. It charged a new
  key for traffic sent before WireGuard adopted it, which the old key had
  protected, and counted uploads only. Kept to reproduce the Week 12 numbers.
"""
from __future__ import annotations

import copy
import json
import math
import sys
from dataclasses import dataclass
from pathlib import Path

import gymnasium as gym
import numpy as np
from gymnasium import spaces

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "evaluation" / "analysis"))

from client.rl_agent.decision_gate import REKEY_COOLDOWN_TICKS, DecisionGate  # noqa: E402
from client.rl_agent.vpn_env import (  # noqa: E402
    ACTION_NAMES, CONN_TYPE, KEM_ACTIONS, STATE_DIM, THREAT, UPLOAD,
)

# ------------------------------------------------------------ contract

TICK_S = 5.0                     # decision_gate.TICK_SECONDS
LATENCY_CAP_MS = 300.0           # contracts/state_vector.json
UPLOAD_CAP_BPS = 5_000_000.0     # contracts/state_vector.json
AGE_CAP_S = 3600.0               # contracts/state_vector.json (rekey_interval_cap)

MLKEM_512, MLKEM_768, MLKEM_1024 = (ACTION_NAMES.index(n) for n in
                                    ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"))

# ------------------------------------------------------------ measured

# WireGuard adopts a new PSK only at its next handshake, every 120 s
# (REKEY_AFTER_TIME). STEP0B P2: 30 rekeys, lag mean 63 s, U(0, 120), KS p=0.89.
WG_REKEY_TICKS = 24
# A handshake fails when the network is down. A probe that got no answer is
# the client's only sign of that; ICMP is also filtered on some networks
# (Member 2's hotspot: 20% of probes unanswered with traffic flowing), so an
# unanswered probe is a coin flip, not a certain failure.
P_FAIL_UNREACHABLE = 0.5
P_FAIL = 0.01

# ------------------------------------------------------------ risk appetite

V_REF = 25_000.0                 # B/s at which volume doubles the exposure rate
IDLE_UPLOAD = 5_000.0            # B/s: an idle link (keepalives, sync)
RELAY_HAZARD = 10.0              # a relay on the path: ~certain recording vs 10%
LEVEL_HAZARD = {MLKEM_512: 2.0, MLKEM_768: 1.4, MLKEM_1024: 1.0}
# One handshake: the unit of cost. Its client cost is ~13 ms and no traffic
# gap whatever the CPU, RAM or RTT (STEP0B M1/P1), so it is the same in every
# state; what it really spends is the server's handshake budget.
HANDSHAKE_COST = 1.0
# T*(wired, no relay, idle link) = AGE_CAP_S
ACCOUNTINGS = ("corrected", "week12")
LAMBDA = 2.0 * HANDSHAKE_COST / ((1.0 + IDLE_UPLOAD / V_REF) * AGE_CAP_S ** 2)


def hazard(conn, relay, level=MLKEM_1024):
    """Relative chance per second that the protecting key's traffic is
    recorded and that key later recovered. `relay` is 1.0 while a relay is
    really on the path (or, for a rule that only sees the client's state,
    its estimate of that). Wired 1, Wi-Fi 2, cellular 3; a relay x10."""
    return (1.0 + 2.0 * conn) * (1.0 + (RELAY_HAZARD - 1.0) * relay) * LEVEL_HAZARD[level]


def accrual(bps):
    """Exposure added in one tick: seconds of use, weighted by volume."""
    return (1.0 + bps / V_REF) * TICK_S


def analytic_period_s(obs) -> float:
    """Square-root-law cryptoperiod for the conditions in `obs`, reading
    THREAT as the chance a relay is on the path (the best a rule that sees
    only the client's state can do)."""
    v = float(obs[UPLOAD]) * UPLOAD_CAP_BPS
    h = hazard(float(obs[CONN_TYPE]), float(obs[THREAT]))
    return math.sqrt(2.0 * HANDSHAKE_COST / (LAMBDA * h * (1.0 + v / V_REF)))


# ------------------------------------------------------------ traces

# Same split as world_w11 / PREREGISTRATION_threat_fp_2.md: tuning traces
# train, held-out recordings only ever judge.
TRAIN_TRACES = (
    "evaluation/raw/member2/win-jazz-hotspot-benign.jsonl",
    "evaluation/raw/member2/win-hotspot-then-eduroam-benign.jsonl",
    "evaluation/raw/member2/win-eduroam-attacks.jsonl",
    "evaluation/benign/mac-wifi-warp-1.jsonl",
)
HELDOUT_TRACES = (
    "evaluation/raw/member2/win-jazz-hotspot-benign-heldout.jsonl",
    "evaluation/raw/member2/win-eduroam-benign-heldout.jsonl",
    "evaluation/raw/member2/win-eduroam-attacks-heldout.jsonl",
    "evaluation/benign/mac-heldout-w11-5min.jsonl",
)


@dataclass
class Segment:
    """One recorded trace, possibly augmented, ready to replay."""
    name: str
    cpu: np.ndarray        # [0, 1]
    lat_ms: np.ndarray     # nan = probe unanswered
    up_bps: np.ndarray
    threat: np.ndarray     # live THREAT, replayed through the current detector
    relay: np.ndarray      # ground truth: 1.0 while an injected relay is on the path
    down_bps: np.ndarray | None = None     # as recorded, never scaled; None = no download

    def __post_init__(self):
        if self.down_bps is None:
            self.down_bps = np.zeros(len(self.cpu))

    def __len__(self):
        return len(self.cpu)


def _load(path):
    header, ticks = {}, []
    for line in open(ROOT / path):
        if not line.strip():
            continue
        r = json.loads(line)
        if r.get("kind") == "header":
            header = r
        elif r.get("kind") == "tick":
            ticks.append(r)
    return header, ticks


def _replay_threat(ticks, header) -> np.ndarray:
    from attribute_threat import replay  # evaluation/analysis
    return np.array([r["threat"] for r in replay(ticks, "after", "hi", header)])


def build_segments(traces, n_variants: int, seed: int, relay_share: float = 0.5,
                   sustained_share: float = 0.3) -> list[Segment]:
    """Variant 0 of each trace is as recorded. The others scale its upload
    (log-uniform x0.25-x20: from a quieter user to a heavier one), move its
    CPU series to a random level, sometimes add a sustained upload (a video
    call or a backup: 50 KB/s-3 MB/s, +/-10% per tick, over 30-100% of the
    trace), and sometimes inject a relay on the path (the world_w11 shape:
    1-2 episodes, +U(0, 200-1500 ms) per probe, 6-240 ticks). The augmented
    ticks are replayed through the detector, so a big upload raises THREAT
    exactly as the exfiltration layer would live.

    Why the CPU level is randomised: the training traces come from two
    machines, and the busier one (the Mac, mean CPU 0.43 vs ~0.07) is also
    the one with more traffic, so the recorded CPU level identifies the
    trace. An agent trained on that learns "busy CPU = rotate sooner" from
    four recordings, not from anything a handshake costs (dev run d2C did:
    PREREGISTRATION_cryptoperiod.md, deviations). Re-levelling the series
    keeps its shape and removes the accident."""
    rng = np.random.default_rng(seed)
    out = []
    for path in traces:
        header, ticks = _load(path)
        for v in range(n_variants):
            tk = copy.deepcopy(ticks)
            if v > 0:
                scale = math.exp(rng.uniform(math.log(0.25), math.log(20.0)))
                cpu = np.array([float(t.get("cpu_load") or 0.0) for t in tk])
                cpu_shift = rng.uniform(0.02, 0.9) - float(cpu.mean())
                for t in tk:
                    t["upload_bytes_per_sec"] = float(t["upload_bytes_per_sec"]) * scale
                    t["cpu_load"] = float(np.clip(float(t.get("cpu_load") or 0.0) + cpu_shift, 0.0, 1.0))
                if rng.random() < sustained_share:
                    level = math.exp(rng.uniform(math.log(50_000.0), math.log(3_000_000.0)))
                    span = int(len(tk) * rng.uniform(0.3, 1.0))
                    start = int(rng.integers(0, len(tk) - span + 1))
                    for t in tk[start:start + span]:
                        t["upload_bytes_per_sec"] = level * rng.uniform(0.9, 1.1)
            relay = np.zeros(len(tk))
            if v > 0 and rng.random() < relay_share:
                for _ in range(int(rng.integers(1, 3))):
                    dur = int(math.exp(rng.uniform(math.log(6), math.log(240))))
                    start = int(rng.integers(0, max(1, len(tk) - dur)))
                    amp = rng.uniform(200.0, 1500.0)
                    relay[start:start + dur] = 1.0
                    for t in tk[start:start + dur]:
                        if t.get("latency_ms") is not None:
                            t["latency_ms"] = float(t["latency_ms"]) + rng.uniform(0.0, amp)
            threat = _replay_threat(tk, header)
            out.append(Segment(
                name=f"{Path(path).stem}#{v}",
                cpu=np.array([float(t.get("cpu_load") or 0.0) for t in tk]),
                lat_ms=np.array([np.nan if t.get("latency_ms") is None else float(t["latency_ms"])
                                 for t in tk]),
                up_bps=np.array([float(t["upload_bytes_per_sec"]) for t in tk]),
                threat=threat,
                relay=relay,
                down_bps=np.array([float(t.get("download_bytes_per_sec") or 0.0) for t in tk]),
            ))
    return out


PRIVILEGED_DIM = 11
X_LOG_SCALE = math.log1p(AGE_CAP_S * (1.0 + UPLOAD_CAP_BPS / V_REF))


CONN_CHOICES, CONN_P = (0.0, 0.5, 1.0), (0.3, 0.45, 0.25)
NETWORK_CHANGE_P = 0.15          # per trace boundary: the user changed networks


def constant_segment(*, cpu, lat_ms, up_bps, threat, relay=0.0, n=720) -> Segment:
    """Fixed conditions (tests, sweeps)."""
    return Segment("constant", np.full(n, cpu), np.full(n, lat_ms), np.full(n, up_bps),
                   np.full(n, threat), np.full(n, relay))


# ------------------------------------------------------------ keep or rotate

# Why the agent learns keep-or-rotate, and how that becomes the 4 outputs
#
# The client's state vector does not say which ML-KEM level is in force, so
# the policy cannot see whether a KEM output means "keep" or "renegotiate".
# Two training attempts with the 4 outputs found the two ways around that,
# both wrong: settle on one KEM whatever it is (it chose 512), or press
# rekey-now every tick, because a rekey inside the gate's cooldown is the
# only output that never renegotiates (a rotation every 60 s).
#
# The level ranking needs no learning: every level costs the same measured
# handshake (STEP0B M1) and 1024 is the strongest, so 1024 > 768 > 512
# whatever the state (this is decision D-A). The agent learns the decision
# that has a trade-off, keep or rotate, and `contract_logits` writes it into
# the frozen 4-logit head: "keep" is ML-KEM-1024's logit, 768 and 512 sit
# KEM_RANK_GAP and 2*KEM_RANK_GAP below it (never the gate's argmax, never
# within its 0.15 margin), and "rotate" is rekey-now. The client then
# connects at 1024 (Agent::for_connect), escalates any weaker level on the
# first rekey (REKEY_ESCALATES), and rekeys whenever the agent says rotate:
# the decision gate, the ONNX contract and the Rust code are unchanged.

TRAIN_KEEP, TRAIN_ROTATE = 0, 1
KEM_RANK_GAP = 8.0


def contract_logits(keep_rotate):
    """(..., 2) keep/rotate logits -> (..., 4) logits in the contract's
    action order [512, 768, 1024, rekey-now]."""
    z = np.asarray(keep_rotate, dtype=np.float64)
    keep, rot = z[..., TRAIN_KEEP], z[..., TRAIN_ROTATE]
    return np.stack([keep - 2 * KEM_RANK_GAP, keep - KEM_RANK_GAP, keep, rot], axis=-1)


# ------------------------------------------------------------ the world

class CryptoperiodEnv(gym.Env):
    """Same observation (frozen 7-dim state) and action space (512, 768,
    1024, rekey-now) as every earlier env, so the trained policy exports
    to the same ONNX contract and runs behind the same decision gate.

    `step` takes a training action (keep, or rotate: a rekey unless the
    gate's 60 s cooldown is running). Evaluation drives the real
    `DecisionGate` through `handshake` and `advance` instead, on the
    exported 4-logit policy.
    """

    metadata = {"render_modes": []}

    def __init__(self, segments, episode_len: int = 1440, seed: int | None = None, *,
                 start_levels=(0.2, 0.2, 0.6), mid_session_share: float = 0.5,
                 ram: float | None = None, conn: float | None = None, privileged: bool = False,
                 accounting: str = "corrected"):
        """`accounting`: see the module docstring. `privileged=True` (training only) appends PRIVILEGED_DIM facts the
        client cannot observe to the observation: the level in force, the
        exposure so far, the cooldown, WireGuard's phase. Only the critic
        reads them (asymmetric actor-critic); the actor, the part that
        ships, reads the first STATE_DIM entries and nothing else.

        Training actions are TRAIN_KEEP and TRAIN_ROTATE (see the module
        section "Why the agent learns keep-or-rotate")."""
        super().__init__()
        if accounting not in ACCOUNTINGS:
            raise ValueError(f"accounting must be one of {ACCOUNTINGS}")
        self.accounting = accounting
        self.segments = segments
        self.episode_len = episode_len
        self.start_levels = start_levels
        self.mid_session_share = mid_session_share
        self.fixed_ram = ram
        self.fixed_conn = conn
        self.privileged = privileged
        dim = STATE_DIM + (PRIVILEGED_DIM if privileged else 0)
        self.observation_space = spaces.Box(0.0, 1.0, shape=(dim,), dtype=np.float32)
        self.action_space = spaces.Discrete(2)
        self._rng = np.random.default_rng(seed)

    # -- episode construction
    def _chain(self, n):
        """Recorded traces back to back from a random offset. The network
        type is the user's, so it persists across traces and changes at a
        boundary with probability NETWORK_CHANGE_P (or is fixed by `conn`)."""
        cols = {k: [] for k in ("cpu", "lat_ms", "up_bps", "down_bps", "threat", "relay", "conn")}
        have, first = 0, True
        conn = self.fixed_conn if self.fixed_conn is not None else self._rng.choice(CONN_CHOICES, p=CONN_P)
        while have < n:
            seg = self.segments[self._rng.integers(len(self.segments))]
            start = int(self._rng.integers(len(seg))) if first else 0
            if not first and self.fixed_conn is None and self._rng.random() < NETWORK_CHANGE_P:
                conn = self._rng.choice(CONN_CHOICES, p=CONN_P)
            first = False
            sl = slice(start, len(seg))
            for k in ("cpu", "lat_ms", "up_bps", "down_bps", "threat", "relay"):
                cols[k].append(getattr(seg, k)[sl])
            cols["conn"].append(np.full(len(seg) - start, conn))
            have += len(seg) - start
        return {k: np.concatenate(v)[:n] for k, v in cols.items()}

    def reset(self, *, seed: int | None = None, options=None):
        super().reset(seed=seed)
        if seed is not None:
            self._rng = np.random.default_rng(seed)
        n = self.episode_len + 1
        x = self._chain(n)
        self.cpu, self.up, self.threat, self.conn = x["cpu"], x["up_bps"], x["threat"], x["conn"]
        self.relay = x["relay"]
        self.down = x["down_bps"]
        # bytes/s the key is charged for
        self.volume = self.up if self.accounting == "week12" else self.up + self.down
        self.unreachable = np.isnan(x["lat_ms"])
        self.lat = np.where(self.unreachable, 1.0, np.minimum(np.nan_to_num(x["lat_ms"]) / LATENCY_CAP_MS, 1.0))
        if self.fixed_ram is not None:
            self.ram = np.full(n, self.fixed_ram)
        else:
            r0 = self._rng.uniform(0.1, 0.95)
            self.ram = np.clip(r0 + np.cumsum(self._rng.normal(0.0, 0.005, n)), 0.05, 1.0)
        self.fail_draw = self._rng.random(n)
        self.wg_phase = int(self._rng.integers(WG_REKEY_TICKS))

        self.t = 0
        self.level_cfg = int(self._rng.choice(KEM_ACTIONS, p=self.start_levels))
        self.level_prot = self.level_cfg
        self.age_ticks = 0
        self.x_prot = 0.0
        if self._rng.random() < self.mid_session_share:
            # joined mid-session: an old key, with exposure to match
            self.age_ticks = int(self._rng.integers(0, int(AGE_CAP_S / TICK_S) + 1))
            self.x_prot = self.age_ticks * accrual(float(np.mean(self.volume)))
        self.x_since = self.x_prot
        self.pending = False
        self.cooldown = 0
        self.stats = dict(cost=0.0, holding=0.0, handshake=0.0, attempts=0, failures=0,
                          adopted_lifetimes=[], ticks_by_level=np.zeros(len(KEM_ACTIONS)),
                          max_age_s=0.0, renegotiations=0)
        self._last_adopt = 0
        return self._training_obs(), {}

    def obs(self) -> np.ndarray:
        """The frozen 7-dim state, encoded exactly as StatePipeline does."""
        t = self.t
        return np.array([
            self.cpu[t], self.ram[t], self.lat[t], min(self.up[t] / UPLOAD_CAP_BPS, 1.0),
            self.conn[t], min(self.age_ticks * TICK_S / AGE_CAP_S, 1.0), self.threat[t],
        ], dtype=np.float32)

    def _training_obs(self) -> np.ndarray:
        s = self.obs()
        if not self.privileged:
            return s
        onehot = lambda i, n: np.eye(n)[i] if i >= 0 else np.zeros(n)  # noqa: E731
        p = np.concatenate([
            onehot(KEM_ACTIONS.index(self.level_cfg), 3),
            onehot(KEM_ACTIONS.index(self.level_prot), 3),
            [float(self.pending),
             math.log1p(self.x_prot) / X_LOG_SCALE,
             math.log1p(self.x_since) / X_LOG_SCALE,
             self.cooldown / REKEY_COOLDOWN_TICKS,
             ((self.t - self.wg_phase) % WG_REKEY_TICKS) / WG_REKEY_TICKS],
        ])
        return np.concatenate([s, np.clip(p, 0.0, 1.0)]).astype(np.float32)

    # -- the two primitives evaluation drives directly
    def handshake(self, level: int) -> bool:
        """Run one PQC handshake (rekey or renegotiation) this tick."""
        t = self.t
        c = HANDSHAKE_COST
        self.stats["handshake"] += c
        self.stats["cost"] += c
        self.stats["attempts"] += 1
        self._tick_cost += c
        p_fail = P_FAIL_UNREACHABLE if self.unreachable[t] else P_FAIL
        if self.fail_draw[t] < p_fail:
            self.stats["failures"] += 1
            return False
        if level != self.level_cfg:
            self.stats["renegotiations"] += 1
        self.level_cfg = level
        self.age_ticks = 0
        self.x_since = 0.0
        self.pending = True
        return True

    def advance(self):
        """Let the tick's traffic flow under the protecting key, charge the
        holding cost, and adopt a pending key at WireGuard's handshake."""
        t = self.t
        a = accrual(self.volume[t])
        self.x_prot += a
        self.x_since += a
        hold = LAMBDA * hazard(self.conn[t], self.relay[t], self.level_prot) * self.x_prot * TICK_S
        self.stats["holding"] += hold
        self.stats["cost"] += hold
        self._tick_cost += hold
        self.stats["ticks_by_level"][KEM_ACTIONS.index(self.level_prot)] += 1
        self.stats["max_age_s"] = max(self.stats["max_age_s"], self.age_ticks * TICK_S)
        if self.pending and (t - self.wg_phase) % WG_REKEY_TICKS == 0:
            self.stats["adopted_lifetimes"].append((t - self._last_adopt) * TICK_S)
            self._last_adopt = t
            self.level_prot = self.level_cfg
            # This tick's traffic, and all of it since the rekey, went out
            # under the old key: the new one starts with nothing exposed.
            self.x_prot = self.x_since if self.accounting == "week12" else 0.0
            self.pending = False
        self.t += 1
        self.age_ticks += 1

    # -- training step: keep, or rotate under the gate's cooldown
    def step(self, action: int):
        self._tick_cost = 0.0
        if self.cooldown > 0:
            self.cooldown -= 1
        if action == TRAIN_ROTATE and self.cooldown == 0:
            self.cooldown = REKEY_COOLDOWN_TICKS
            # REKEY_ESCALATES: the exported policy ranks 1024 first, so a
            # rekey from any weaker level lands on 1024.
            self.handshake(MLKEM_1024)
        self.advance()
        truncated = self.t >= self.episode_len
        return self._training_obs(), -self._tick_cost, False, truncated, {}

    def begin_tick(self):
        self._tick_cost = 0.0


# ------------------------------------------------------------ policies

def softmax(z):
    z = np.asarray(z, dtype=np.float64)
    e = np.exp(z - z.max())
    return e / e.sum()


class GatedPolicy:
    """A trained policy behind the real DecisionGate, as the client runs it:
    connect at the policy's top-ranked KEM (Agent::for_connect), then each
    tick softmax -> gate -> handshake on a rekey or confirmed change, and
    reset_in_force when the handshake fails."""

    def __init__(self, logits_fn, name="RL agent"):
        self.logits_fn = logits_fn
        self.name = name

    def connect_level(self, obs) -> int:
        z = self.logits_fn(obs)
        return int(max(KEM_ACTIONS, key=lambda i: z[i]))

    def run(self, env: CryptoperiodEnv):
        obs = env.obs()
        level = self.connect_level(obs)
        env.level_cfg = env.level_prot = level
        gate = DecisionGate(in_force=level)
        while env.t < env.episode_len:
            env.begin_tick()
            d = gate.update(softmax(self.logits_fn(env.obs())))
            if d.rekey or d.change_algorithm:
                if not env.handshake(d.in_force):
                    gate.in_force = env.level_cfg     # reset_in_force
                    gate._candidate, gate._streak = -1, 0
            env.advance()


class RulePolicy:
    """Connect at 1024 and rotate when `due(obs, env)` says so, honouring the
    same 60 s cooldown the gate imposes."""

    def __init__(self, name, due):
        self.name = name
        self.due = due

    def run(self, env: CryptoperiodEnv):
        env.level_cfg = env.level_prot = MLKEM_1024
        last = -REKEY_COOLDOWN_TICKS
        while env.t < env.episode_len:
            env.begin_tick()
            if env.t - last >= REKEY_COOLDOWN_TICKS and self.due(env.obs(), env):
                last = env.t
                env.handshake(MLKEM_1024)
            env.advance()


def fixed_interval(period_s: float) -> RulePolicy:
    ticks = max(1, round(period_s / TICK_S))
    return RulePolicy(f"fixed {period_s / 60:g} min",
                      lambda obs, env: env.age_ticks >= ticks)


def sqrt_rule() -> RulePolicy:
    return RulePolicy("square-root rule",
                      lambda obs, env: env.age_ticks * TICK_S >= analytic_period_s(obs))


def clairvoyant_cost(env: CryptoperiodEnv) -> float:
    """Near-optimal cost with the whole episode known in advance (traffic,
    threat, failures, WireGuard's handshake phase): choose which WireGuard
    handshakes adopt a new 1024 key, each rekeyed at the latest tick in the
    12 ticks before that handshake whose handshake succeeds. Exact DP over
    adoption points. A reference for how much any policy could gain, not a
    policy (nothing real knows the future)."""
    n = env.episode_len
    H = hazard(env.conn[:n], env.relay[:n])
    a = accrual(env.volume[:n])
    A = np.cumsum(a)                            # A[t]: accrual through tick t
    P0 = np.concatenate([[0.0], np.cumsum(H)])
    P1 = np.concatenate([[0.0], np.cumsum(H * A)])
    k = np.full(n, HANDSHAKE_COST)
    p_fail = np.where(env.unreachable[:n], P_FAIL_UNREACHABLE, P_FAIL)
    ok = env.fail_draw[:n] >= p_fail

    def hold(start, end, base):
        """sum_{t=start}^{end} LAMBDA*H_t*(A_t - base)*TICK_S"""
        if end < start:
            return 0.0
        s1 = P1[end + 1] - P1[start]
        s0 = P0[end + 1] - P0[start]
        return LAMBDA * TICK_S * (s1 - base * s0)

    # adoption candidates: WG handshake ticks with a successful rekey tick before them
    cands = []                                  # (adopt tick w, rekey tick r)
    for w in range(env.wg_phase, n, WG_REKEY_TICKS):
        for r in range(w, max(-1, w - REKEY_COOLDOWN_TICKS), -1):
            if ok[r]:
                cands.append((w, r))
                break
    # node 0: the connect key (exposure from tick 0, base 0, protecting from tick 0)
    week12 = env.accounting == "week12"
    nodes = [(-1, 0, 0.0)] + [(w, r, (A[r - 1] if r > 0 else 0.0) if week12 else A[w]) for w, r in cands]
    best = np.full(len(nodes), np.inf)
    best[0] = k[0]                              # the connect handshake
    for j in range(1, len(nodes)):
        wj, rj, _ = nodes[j]
        for i in range(j):
            wi, _, base_i = nodes[i]
            if best[i] == np.inf or wi >= wj:
                continue
            c = best[i] + hold(wi + 1, wj, base_i) + k[rj]
            if c < best[j]:
                best[j] = c
    total = min(best[i] + hold(nodes[i][0] + 1, n - 1, nodes[i][2]) for i in range(len(nodes)))
    return float(total)


def evaluate(policy, segments, n_episodes: int, episode_len: int, seed: int, ram=None,
             accounting: str = "corrected") -> dict:
    """Mean per-hour figures over `n_episodes` reproducible episodes. Every
    policy sees the identical episodes (same seeds)."""
    rows = []
    for e in range(n_episodes):
        env = CryptoperiodEnv(segments, episode_len=episode_len, start_levels=(0, 0, 1),
                              mid_session_share=0.0, ram=ram, accounting=accounting)
        env.reset(seed=seed + e)
        env.stats["handshake"] += HANDSHAKE_COST        # the connect handshake
        env.stats["cost"] += HANDSHAKE_COST
        if policy == "clairvoyant":
            rows.append(dict(cost=clairvoyant_cost(env)))
            continue
        policy.run(env)
        s = env.stats
        hours = episode_len * TICK_S / 3600.0
        lt = s["adopted_lifetimes"]
        rows.append(dict(
            cost=s["cost"], holding=s["holding"], handshake=s["handshake"],
            rekeys_per_h=s["attempts"] / hours, failures=s["failures"],
            renegotiations=s["renegotiations"],
            median_period_s=float(np.median(lt)) if lt else float("nan"),
            max_age_s=s["max_age_s"],
            share_1024=float(s["ticks_by_level"][KEM_ACTIONS.index(MLKEM_1024)] / max(1, s["ticks_by_level"].sum())),
        ))
    hours = episode_len * TICK_S / 3600.0
    costs = np.array([r["cost"] for r in rows]) / hours
    out = dict(cost_per_h=float(costs.mean()), cost_per_h_each=costs.tolist())
    for key in ("holding", "handshake", "rekeys_per_h", "failures", "renegotiations",
                "median_period_s", "max_age_s", "share_1024"):
        vals = [r[key] for r in rows if key in r]
        if vals:
            v = np.array(vals, dtype=float)
            if key in ("holding", "handshake"):
                v = v / hours
            out[key] = float(np.nanmean(v))
            if key == "max_age_s":
                out["max_age_s_worst"] = float(np.nanmax(v))
    return out
