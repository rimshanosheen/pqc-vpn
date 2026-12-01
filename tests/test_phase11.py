"""
Week 11 (Member 3), step 3: the world and reward the retrained agent learns
from (client/rl_agent/world_w11.py), checked against
contracts/RESPONSE_SPEC.md before any training.
"""
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from client.rl_agent import world_w11 as W  # noqa: E402
from client.rl_agent.anomaly_detector import PATH_HOLD_TICKS, PathThreat  # noqa: E402
from client.rl_agent.vpn_env import (  # noqa: E402
    ACTION_NAMES, CONN_TYPE, CPU_LOAD, LATENCY, RAM_AVAIL, REKEY_ACTION_IDX,
    THREAT, TIME_SINCE_REKEY, UPLOAD,
)


@pytest.fixture(scope="module")
def library():
    return W.build_library()


# ------------------------------------------------------------- path threat

def test_path_threat_holds_the_peak_for_the_hold_window():
    p = PathThreat()
    assert p.update(0.8) == 0.8
    for _ in range(PATH_HOLD_TICKS - 1):
        assert p.update(0.0) == 0.8
    assert p.update(0.0) == 0.0


def test_a_cpu_gated_tick_neither_adds_nor_ages_path_evidence():
    p = PathThreat(hold_ticks=3)
    p.update(0.9)
    for _ in range(10):
        assert p.update(None) == 0.9
    p.update(0.0), p.update(0.0)
    assert p.update(0.0) == 0.0


# ------------------------------------------------------------------ reward

def _grid(n=4000, seed=0):
    rng = np.random.default_rng(seed)
    s = rng.uniform(0, 1, size=(n, 7))
    s[: n // 10, TIME_SINCE_REKEY] = 1.0
    s[n // 10: n // 5, THREAT] = rng.choice([0.49, 0.4999, 0.5, 0.51], size=n // 10)
    return s


def test_the_reward_reads_only_path_threat_and_key_age():
    """RESPONSE_SPEC R1: CPU, RAM, latency, upload and connection type are
    not reasons to change cryptography."""
    s = _grid()
    t = s.copy()
    rng = np.random.default_rng(1)
    for d in (CPU_LOAD, RAM_AVAIL, LATENCY, UPLOAD, CONN_TYPE):
        t[:, d] = rng.uniform(0, 1, size=len(t))
    assert np.array_equal(W.action_rewards_w11(s), W.action_rewards_w11(t))


def test_the_reward_optimum_is_the_specification():
    s = _grid()
    best = W.action_rewards_w11(s).argmax(axis=1)
    spec = np.array([W.spec_action(x[THREAT], x[TIME_SINCE_REKEY]) for x in s])
    assert np.array_equal(best, spec)
    assert ACTION_NAMES.index("ML-KEM-512") not in set(best)   # D-A


def test_rekey_only_at_the_cap_and_age_never_escalates():
    young = np.zeros((1, 7)); young[0, TIME_SINCE_REKEY] = 0.99; young[0, THREAT] = 0.1
    due = young.copy(); due[0, TIME_SINCE_REKEY] = 1.0
    assert W.action_rewards_w11(young).argmax() == ACTION_NAMES.index("ML-KEM-768")
    assert W.action_rewards_w11(due).argmax() == REKEY_ACTION_IDX


# ----------------------------------------------------------- trace library

def test_training_never_sees_held_out_data():
    """PREREGISTRATION_threat_fp_2.md section 4: held-out sessions judge the
    detector; training the policy on them would spend them."""
    for path in W.TUNING_TRACES:
        assert (ROOT / path).exists(), path
        assert "heldout" not in path and "held-out" not in path, path


def test_no_benign_recording_reaches_path_evidence(library):
    benign, injected = library
    assert max(s.max() for s in benign) < W.PATH_EVIDENCE
    # and the injected relays do, on a real share of ticks
    assert np.mean(np.concatenate(injected) >= W.PATH_EVIDENCE) > 0.2


# --------------------------------------------------------------------- env

def test_a_rekey_does_not_change_the_threat(library):
    """The legacy simulator cut THREAT by 0.5 on every rekey. Rotating a PSK
    doesn't remove an on-path party."""
    seqs = []
    for action in (REKEY_ACTION_IDX, ACTION_NAMES.index("ML-KEM-768")):
        env = W.VPNEnvW11(seed=7, library=library)
        obs, _ = env.reset(seed=7)
        threats = [obs[THREAT]]
        for _ in range(50):
            obs, *_ = env.step(action)
            threats.append(obs[THREAT])
        seqs.append(threats)
    assert seqs[0] == seqs[1]


def test_key_age_runs_on_the_real_clock(library):
    env = W.VPNEnvW11(episode_len=800, seed=3, library=library)
    env.reset(seed=3)
    obs, *_ = env.step(REKEY_ACTION_IDX)
    assert obs[TIME_SINCE_REKEY] == 0.0
    for _ in range(720):
        obs, *_ = env.step(ACTION_NAMES.index("ML-KEM-768"))
    assert obs[TIME_SINCE_REKEY] == pytest.approx(1.0)


# ------------------------------------------------------------------ oracle

def test_the_solved_policy_is_the_specification(library):
    from client.rl_agent.oracle_w11 import solve_w11
    r = solve_w11(library, gamma=0.5)
    assert r["disagree_with_spec"] == 0
    assert r["action_share"]["ML-KEM-512"] == 0.0
    assert r["min_q_margin"] >= 0.15 - 1e-9


# ------------------------------------------- attempt 2: the key-age timer

def test_a_due_key_is_rotated_by_the_gate_at_the_algorithm_in_force():
    """RESPONSE_SPEC R4 as a client rule (retrain attempt 2): whatever the
    policy says, a due key is rekeyed at the level in force."""
    from client.rl_agent.decision_gate import DecisionGate, REASON_KEY_AGE
    gate = DecisionGate(in_force=ACTION_NAMES.index("ML-KEM-768"))
    wants_1024 = [0.0, 0.05, 0.95, 0.0]
    d = gate.update(wants_1024, key_due=True)
    assert d.rekey and not d.change_algorithm and d.reason == REASON_KEY_AGE
    assert d.in_force == ACTION_NAMES.index("ML-KEM-768"), "the timer never escalates"


def test_a_failing_timer_rekey_is_not_retried_every_tick():
    from client.rl_agent.decision_gate import DecisionGate, REKEY_COOLDOWN_TICKS
    gate = DecisionGate(in_force=1)
    probs = [0.0, 1.0, 0.0, 0.0]
    fired = [gate.update(probs, key_due=True).rekey for _ in range(REKEY_COOLDOWN_TICKS + 1)]
    assert fired[0] and not any(fired[1:-1]) and fired[-1]


def test_without_key_due_the_gate_is_unchanged():
    from client.rl_agent.decision_gate import DecisionGate
    a, b = DecisionGate(in_force=0), DecisionGate(in_force=0)
    seq = [[0.1, 0.2, 0.7, 0.0]] * 4 + [[0.0, 0.0, 0.0, 1.0]] + [[0.9, 0.1, 0.0, 0.0]]
    assert [a.update(p) for p in seq] == [b.update(p, key_due=False) for p in seq]


def test_attempt_b_reward_ignores_key_age_and_never_wants_a_rekey():
    s = _grid()
    t = s.copy()
    t[:, TIME_SINCE_REKEY] = np.random.default_rng(2).uniform(0, 1, len(t))
    assert np.array_equal(W.action_rewards_w11b(s), W.action_rewards_w11b(t))
    best = W.action_rewards_w11b(s).argmax(axis=1)
    assert np.array_equal(best, [W.spec_action_b(x[THREAT]) for x in s])
    assert REKEY_ACTION_IDX not in set(best)


def test_attempt_b_world_rotates_the_key_at_the_cap_by_itself(library):
    env = W.VPNEnvW11(episode_len=800, seed=4, library=library, attempt="b")
    env.reset(seed=4)
    env._ticks_since_rekey = 719
    obs, *_ = env.step(ACTION_NAMES.index("ML-KEM-768"))
    assert obs[TIME_SINCE_REKEY] == pytest.approx(1.0)
    obs, *_ = env.step(ACTION_NAMES.index("ML-KEM-768"))
    assert obs[TIME_SINCE_REKEY] == 0.0, "the timer rotated the due key"


def test_boundary_episodes_stay_near_the_line():
    seq = W.boundary_sequence(500, np.random.default_rng(0))
    assert len(seq) == 500 and seq.min() >= 0.35 and seq.max() <= 0.65
