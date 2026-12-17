"""Week 12 (Member 3): the cryptoperiod agent.

The RL agent's job moved from "pick the ML-KEM level" (no trade-off,
STEP0C) to "decide when to rotate the post-quantum key", at ML-KEM-1024
(client/rl_agent/world_cryptoperiod.py,
evaluation/PREREGISTRATION_cryptoperiod.md). On held-out traces it tied the
best tuned rules and missed two pre-registered gates, and was promoted by
Member 3's decision as a logged deviation (evaluation/CRYPTOPERIOD_RESULTS.md).
These tests pin the world's calibration, the export head, and the shipped
policy's behaviour on the inputs it was built for.
"""
import json
import sys
from pathlib import Path

import numpy as np
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from client.rl_agent import world_cryptoperiod as W  # noqa: E402
from client.rl_agent.decision_gate import DecisionGate  # noqa: E402
from client.rl_agent.vpn_env import (  # noqa: E402
    ACTION_NAMES, CONN_TYPE, CPU_LOAD, LATENCY, RAM_AVAIL, REKEY_ACTION_IDX,
    STATE_DIM, THREAT, TIME_SINCE_REKEY, UPLOAD,
)

ONNX_PATH = REPO_ROOT / "client" / "rl_agent" / "models" / "ppo_vpn_agent.onnx"
MLKEM_1024 = ACTION_NAMES.index("ML-KEM-1024")


def state(*, cpu=0.3, ram=0.6, lat=0.2, up=0.002, conn=0.5, age=0.0, threat=0.0):
    s = np.zeros(STATE_DIM, dtype=np.float32)
    s[CPU_LOAD], s[RAM_AVAIL], s[LATENCY], s[UPLOAD] = cpu, ram, lat, up
    s[CONN_TYPE], s[TIME_SINCE_REKEY], s[THREAT] = conn, age, threat
    return s


# ------------------------------------------------------------ the world

def test_safest_conditions_rotate_hourly():
    """LAMBDA's calibration: wired, no threat, an idle 5 KB/s link and an
    idle device give the square-root-law period of exactly 1 hour, today's
    fixed rotation cap."""
    s = state(cpu=0.0, ram=1.0, lat=0.0, up=W.IDLE_UPLOAD / W.UPLOAD_CAP_BPS, conn=0.0)
    assert W.analytic_period_s(s) == pytest.approx(W.AGE_CAP_S, rel=1e-6)   # float32 state


@pytest.mark.parametrize("dim,lo,hi", [(THREAT, 0.0, 1.0), (CONN_TYPE, 0.0, 1.0), (UPLOAD, 0.0, 0.2)])
def test_risk_factors_shorten_the_optimal_period(dim, lo, hi):
    """SP 800-57's cryptoperiod factors the client observes: threat,
    operating environment, volume of information."""
    a, b = state(), state()
    a[dim], b[dim] = lo, hi
    assert W.analytic_period_s(b) < W.analytic_period_s(a)


@pytest.mark.parametrize("dim", [CPU_LOAD, RAM_AVAIL, LATENCY])
def test_device_load_does_not_price_a_handshake(dim):
    """A handshake is ~13 ms of computation and no traffic gap at any CPU,
    RAM or RTT (STEP0B M1/P1). The Week 2 reward invented a CPU cost; this
    world does not, so the agent has no reason to defer on a busy device."""
    a, b = state(), state()
    a[dim], b[dim] = 0.0, 0.95
    assert W.analytic_period_s(a) == W.analytic_period_s(b)


def test_only_a_real_relay_raises_the_hazard():
    """THREAT is the agent's evidence; the cost follows the ground truth. A
    port scan or an upload raises THREAT and a new key buys nothing against
    either, so the holding cost must not move with THREAT alone."""
    def holding(threat, relay):
        seg = W.constant_segment(cpu=0.1, lat_ms=50.0, up_bps=10_000.0, threat=threat, relay=relay, n=200)
        env = W.CryptoperiodEnv([seg], episode_len=100, mid_session_share=0.0, ram=0.5, conn=0.5)
        env.reset(seed=0)
        for _ in range(100):
            env.begin_tick(); env.advance()
        return env.stats["holding"]
    assert holding(1.0, 0.0) == pytest.approx(holding(0.0, 0.0))
    assert holding(0.0, 1.0) == pytest.approx(W.RELAY_HAZARD * holding(0.0, 0.0))


def test_relays_are_injected_only_into_augmented_variants():
    lib = W.build_segments(W.TRAIN_TRACES[:1], 6, seed=3)
    assert lib[0].relay.sum() == 0                    # the trace as recorded
    assert any(seg.relay.sum() > 0 for seg in lib[1:])


def test_the_level_has_no_cost_only_security():
    """Every level costs the same handshake (STEP0B M1); only the hazard
    differs, strictly in favour of 1024. So 1024 dominates."""
    assert W.LEVEL_HAZARD[MLKEM_1024] == min(W.LEVEL_HAZARD.values())
    assert sorted(W.LEVEL_HAZARD, key=W.LEVEL_HAZARD.get)[0] == MLKEM_1024


def test_contract_logits_rank_1024_first_and_pass_rotate_through():
    z = np.array([[0.3, -1.2], [5.0, 9.0]])
    c = W.contract_logits(z)
    assert c.shape == (2, 4)
    assert np.all(c[:, MLKEM_1024] == z[:, W.TRAIN_KEEP])
    assert np.all(c[:, REKEY_ACTION_IDX] == z[:, W.TRAIN_ROTATE])
    assert np.all(np.argmax(c[:, :3], axis=1) == MLKEM_1024)


def test_a_new_key_takes_effect_only_at_wireguards_handshake():
    """STEP0B P2: a rotated PSK protects traffic from WireGuard's next
    handshake, so exposure keeps accruing on the old key until then."""
    seg = W.constant_segment(cpu=0.1, lat_ms=50.0, up_bps=10_000.0, threat=0.0, n=200)
    env = W.CryptoperiodEnv([seg], episode_len=150, start_levels=(0, 0, 1),
                            mid_session_share=0.0, ram=0.5, conn=0.5)
    env.reset(seed=0)
    env.fail_draw[:] = 1.0
    env.wg_phase = 10
    for _ in range(5):
        env.begin_tick(); env.advance()
    per_tick = W.accrual(10_000.0)
    env.begin_tick()
    assert env.handshake(MLKEM_1024)                       # rotated at t=5
    env.advance()
    assert env.x_prot == pytest.approx(6 * per_tick)       # still the old key
    while env.t <= 10:
        env.begin_tick(); env.advance()
    assert not env.pending                                 # adopted at t=10
    assert env.x_prot == 0.0                               # t=5..10 went out under the old key


def _fixed_rekey_cost(accounting, rekey_at, down=0.0, n=100):
    seg = W.constant_segment(cpu=0.1, lat_ms=50.0, up_bps=10_000.0, threat=0.0, n=n + 1)
    seg.down_bps[:] = down
    env = W.CryptoperiodEnv([seg], episode_len=n, start_levels=(0, 0, 1),
                            mid_session_share=0.0, ram=0.5, conn=0.5, accounting=accounting)
    env.reset(seed=0)
    env.fail_draw[:] = 1.0
    env.wg_phase = 10
    while env.t < n:
        env.begin_tick()
        if env.t == rekey_at:
            env.handshake(MLKEM_1024)
        env.advance()
    return env


def test_rekeys_inside_one_wireguard_interval_cost_the_same():
    """WireGuard adopts at t=34 whether the rekey ran at t=12 or t=33, so the
    same traffic is under the same keys and the cost must match. The Week 12
    accounting charged the earlier rekey more."""
    cost = lambda a, t: _fixed_rekey_cost(a, t).stats["cost"]  # noqa: E731
    assert cost("corrected", 12) == pytest.approx(cost("corrected", 33))
    assert cost("week12", 12) > cost("week12", 33)


def test_downloads_are_exposed_by_a_recovered_key_too():
    quiet, busy = (_fixed_rekey_cost("corrected", 12, down=d) for d in (0.0, 200_000.0))
    per_tick = W.accrual(10_000.0 + 200_000.0) / W.accrual(10_000.0)
    assert busy.stats["holding"] == pytest.approx(per_tick * quiet.stats["holding"])
    week12 = [_fixed_rekey_cost("week12", 12, down=d).stats["cost"] for d in (0.0, 200_000.0)]
    assert week12[0] == week12[1]


def test_no_policy_beats_the_clairvoyant_reference():
    lib = W.build_segments(W.TRAIN_TRACES[:1], 3, seed=3)
    for a in W.ACCOUNTINGS:
        best = W.evaluate("clairvoyant", lib, 3, 720, 5, accounting=a)["cost_per_h_each"]
        for m in (5, 10, 20):
            got = W.evaluate(W.fixed_interval(60 * m), lib, 3, 720, 5, accounting=a)["cost_per_h_each"]
            assert np.all(np.array(got) >= np.array(best) - 1e-9)


def test_week12_accounting_reproduces_the_published_heldout_result():
    published = json.load(open(REPO_ROOT / "evaluation/results/cryptoperiod_heldout.json"))
    held = W.build_segments(W.HELDOUT_TRACES, 40, seed=2)
    got = W.evaluate(W.fixed_interval(600), held, 5, 2880, 20_000, accounting="week12")
    assert got["cost_per_h_each"] == pytest.approx(
        published["heldout"]["fixed 10 min"]["cost_per_h_each"][:5], rel=1e-9)


def test_replayed_threat_is_the_live_clients():
    """THREAT in the world is the recorded trace replayed through the
    current detector; on traces recorded with that detector it reproduces
    the logged live value."""
    seg = W.build_segments(("evaluation/raw/member2/win-jazz-hotspot-benign-heldout.jsonl",), 1, 0)[0]
    logged = [json.loads(line)["threat"] for line in
              open(REPO_ROOT / "evaluation/raw/member2/win-jazz-hotspot-benign-heldout.jsonl")
              if '"kind":"tick"' in line]
    assert np.max(np.abs(np.array(logged) - seg.threat)) < 1e-6


# ------------------------------------------------------------ export head

def test_the_export_head_is_contract_logits():
    """A keep/rotate head written into the 4-logit contract computes exactly
    what the evaluator scored (`contract_logits`), at the contract's size."""
    torch = pytest.importorskip("torch")
    from client.rl_agent.cryptoperiod_export import contract_head
    torch.manual_seed(0)
    two = torch.nn.Linear(64, 2)
    four = contract_head(two)
    assert sum(p.numel() for p in four.parameters()) == 64 * 4 + 4
    h = torch.randn(50, 64)
    with torch.no_grad():
        want = W.contract_logits(two(h).numpy())
        got = four(h).numpy()
    assert np.abs(got - want).max() < 1e-5
    assert np.all(np.argmax(got[:, :3], axis=1) == MLKEM_1024)


# ------------------------------------------------------------ the shipped policy

@pytest.fixture(scope="module")
def policy():
    ort = pytest.importorskip("onnxruntime")
    sess = ort.InferenceSession(str(ONNX_PATH), providers=["CPUExecutionProvider"])

    def logits(s):
        return sess.run(["action_logits"], {"state": np.asarray(s, np.float32)[None, :]})[0][0]
    return logits


def test_the_shipped_policy_always_ranks_ml_kem_1024_first(policy):
    """Connect (Agent::for_connect) and every escalation use the top-ranked
    KEM, so ML-KEM-1024 must be it on every input (decision D-A)."""
    rng = np.random.default_rng(0)
    for s in rng.uniform(0.0, 1.0, size=(500, STATE_DIM)).astype(np.float32):
        z = policy(s)
        assert int(np.argmax(z[:3])) == MLKEM_1024
        assert z[MLKEM_1024] - max(z[0], z[1]) >= W.KEM_RANK_GAP - 1e-4


def test_a_fresh_key_is_kept_and_an_hour_old_key_is_rotated(policy):
    """At connect the agent keeps the key (at 1024) whatever else is going on;
    a key at the hour cap is rotated whatever else is going on."""
    rng = np.random.default_rng(1)
    for _ in range(200):
        kw = dict(cpu=rng.uniform(), ram=rng.uniform(), lat=rng.uniform(0, 0.9),
                  up=rng.uniform(0, 0.05), conn=rng.choice([0.0, 0.5, 1.0]), threat=rng.uniform())
        assert int(np.argmax(policy(state(age=0.0, **kw)))) == MLKEM_1024, kw
        assert int(np.argmax(policy(state(age=1.0, **kw)))) == REKEY_ACTION_IDX, kw


def _rotate_age(policy, **kw):
    """The key age (fraction of the hour cap) at which the agent first says
    rotate, under fixed conditions."""
    for age in np.linspace(0.0, 1.0, 721):
        if int(np.argmax(policy(state(age=age, **kw)))) == REKEY_ACTION_IDX:
            return age
    return 1.0


def test_threat_and_a_public_network_shorten_the_cryptoperiod(policy):
    assert _rotate_age(policy, threat=1.0) < 0.85 * _rotate_age(policy, threat=0.0)
    assert _rotate_age(policy, conn=1.0) < _rotate_age(policy, conn=0.0)


def test_cpu_and_ram_barely_move_the_rotation(policy):
    """They cost nothing measurable (STEP0B M1), so they must not matter
    much (held-out sweep: CPU log ratio -0.13, RAM +0.02)."""
    for kw in (dict(cpu=0.0), dict(cpu=0.95), dict(ram=0.1), dict(ram=0.9)):
        assert _rotate_age(policy, **kw) == pytest.approx(_rotate_age(policy), rel=0.2), kw


def test_the_gate_turns_the_policy_into_periodic_rotation_at_1024(policy):
    """Through the real decision gate, steady benign Wi-Fi conditions give a
    regular rotation at ML-KEM-1024, never a renegotiation."""
    seg = W.constant_segment(cpu=0.3, lat_ms=60.0, up_bps=10_000.0, threat=0.0, n=2881)
    env = W.CryptoperiodEnv([seg], episode_len=2880, start_levels=(0, 0, 1),
                            mid_session_share=0.0, ram=0.6, conn=0.5)
    env.reset(seed=0)
    env.fail_draw[:] = 1.0
    W.GatedPolicy(policy).run(env)
    assert env.stats["renegotiations"] == 0
    assert env.level_cfg == MLKEM_1024
    assert 4 <= env.stats["attempts"] <= 48            # every 5-60 min over 4 h
    assert env.stats["max_age_s"] <= W.AGE_CAP_S + 5 * 60


def test_decision_gate_defaults_still_drive_the_agent():
    gate = DecisionGate(in_force=MLKEM_1024)
    d = gate.update(np.array([1e-8, 1e-4, 0.4, 0.6]))
    assert d.rekey and d.in_force == MLKEM_1024
