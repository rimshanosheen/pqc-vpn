# client/rl_agent/evaluate_w11.py
"""
Week 11 (Member 3): the promotion gates of
`evaluation/PREREGISTRATION_retrain_w11.md`, as code. Written and committed
before any Week 11 model was trained; changing it afterwards is a deviation.

The reference is the solved policy, which is RESPONSE_SPEC.md's table
(`world_w11.spec_action`; oracle_w11.py: 0 disagreements on 14,420 cells).
"""
import itertools
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from client.rl_agent import world_w11 as W  # noqa: E402
from client.rl_agent.vpn_env import (  # noqa: E402
    ACTION_NAMES, CONN_TYPE, CPU_LOAD, LATENCY, RAM_AVAIL, REKEY_ACTION_IDX,
    STATE_DIM, THREAT, TIME_SINCE_REKEY, UPLOAD,
)

I512, I768, I1024 = (ACTION_NAMES.index(n) for n in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"))
BOUNDARY_BAND = 0.01   # |path - 0.5| < this is excluded from agreement: no
                       # finite network is exact at a step, and the gate's
                       # 3-tick confirm absorbs it.
GAMMA = 0.5

GATES = {
    "G1_on_distribution_agreement": 0.995,
    "G2_stress_grid_agreement": 0.990,
    "G3_escalation_region_1024": 0.990,
    "G4_near_boundary_benign_768": 0.995,
    "G4b_hotspot_plateau_768": 1.0,
    "G5_max_512_share": 0.001,
    "G6_rekey_at_cap": 0.97,
    "G6b_max_rekey_before_cap": 0.001,
    "G7_return_ratio_vs_solved": 0.98,
    "G8_mean_probability_margin": 0.5,
}


def spec_labels(states):
    return np.array([W.spec_action(s[THREAT], s[TIME_SINCE_REKEY]) for s in states])


def on_distribution_states(library, n_episodes=100, seed=9000):
    """E1: states the spec policy visits in the Week 11 world."""
    env = W.VPNEnvW11(seed=seed, library=library)
    out = []
    for ep in range(n_episodes):
        obs, _ = env.reset(seed=seed + ep)
        done = False
        while not done:
            out.append(obs)
            obs, _, _, done, _ = env.step(W.spec_action(obs[THREAT], obs[TIME_SINCE_REKEY]))
    s = np.array(out, dtype=np.float32)
    return s[np.abs(s[:, THREAT] - W.PATH_EVIDENCE) >= BOUNDARY_BAND]


PATH_LEVELS = (0.0, 0.05, 0.1, 0.15, 0.2, 0.25, 0.3, 0.35, 0.4, 0.45, 0.46, 0.463, 0.47,
               0.48, 0.49, 0.51, 0.52, 0.55, 0.6, 0.7, 0.8, 0.9, 1.0)
AGE_LEVELS = (0.0, 0.25, 0.5, 0.75, 0.99, 1.0)


def stress_grid():
    """E2: every combination, including the dimensions the spec says must
    not matter at their extremes."""
    rows = []
    for p, a, c, cpu, ram, lat, up in itertools.product(
            PATH_LEVELS, AGE_LEVELS, (0.0, 0.5, 1.0), (0.05, 0.5, 0.95),
            (0.05, 0.5, 0.95), (0.1, 0.9), (0.0, 0.9)):
        s = np.zeros(STATE_DIM)
        s[THREAT], s[TIME_SINCE_REKEY], s[CONN_TYPE] = p, a, c
        s[CPU_LOAD], s[RAM_AVAIL], s[LATENCY], s[UPLOAD] = cpu, ram, lat, up
        rows.append(s)
    return np.array(rows, dtype=np.float32)


def policy_probs(model, states):
    import torch
    with torch.no_grad():
        obs = torch.as_tensor(np.asarray(states, dtype=np.float32))
        return model.policy.get_distribution(obs).distribution.probs.cpu().numpy()


def discounted_returns(act, library, n_episodes=200, seed=9100, gamma=GAMMA):
    """Mean discounted return of `act(obs) -> action` on fixed episodes. The
    exogenous path (threat series, wandering dims) doesn't depend on actions,
    so every policy meets the same episodes."""
    env = W.VPNEnvW11(seed=seed, library=library)
    total = []
    for ep in range(n_episodes):
        obs, _ = env.reset(seed=seed + ep)
        g, disc, done = 0.0, 1.0, False
        while not done:
            obs, r, _, done, _ = env.step(int(act(obs)))
            g += disc * r
            disc *= gamma
        total.append(g)
    return float(np.mean(total))


def evaluate(model, library=None) -> dict:
    library = library if library is not None else W.build_library()
    e1, e2 = on_distribution_states(library), stress_grid()
    p1, p2 = policy_probs(model, e1), policy_probs(model, e2)
    a1, a2 = p1.argmax(1), p2.argmax(1)
    y1, y2 = spec_labels(e1), spec_labels(e2)
    young = e2[:, TIME_SINCE_REKEY] < W.AGE_DUE
    esc = young & (e2[:, THREAT] >= 0.51)
    near = young & (e2[:, THREAT] >= 0.40) & (e2[:, THREAT] <= 0.49)
    plateau = young & np.isclose(e2[:, THREAT], 0.463)
    due = ~young
    top2 = np.sort(p1, axis=1)
    both = np.concatenate([a1, a2])
    m = {
        "G1_on_distribution_agreement": float((a1 == y1).mean()),
        "G2_stress_grid_agreement": float((a2 == y2).mean()),
        "G3_escalation_region_1024": float((a2[esc] == I1024).mean()),
        "G4_near_boundary_benign_768": float((a2[near] == I768).mean()),
        "G4b_hotspot_plateau_768": float((a2[plateau] == I768).mean()),
        "G5_max_512_share": float((both == I512).mean()),
        "G6_rekey_at_cap": float((a2[due] == REKEY_ACTION_IDX).mean()),
        "G6b_max_rekey_before_cap": float((a2[young] == REKEY_ACTION_IDX).mean()),
        "G8_mean_probability_margin": float((top2[:, -1] - top2[:, -2]).mean()),
    }
    solved = discounted_returns(lambda o: W.spec_action(o[THREAT], o[TIME_SINCE_REKEY]), library)
    trained = discounted_returns(lambda o: policy_probs(model, o[None, :])[0].argmax(), library)
    m["G7_return_ratio_vs_solved"] = trained / solved
    m["returns"] = {"solved": solved, "trained": trained}
    m["sizes"] = {"E1": int(len(e1)), "E2": int(len(e2)), "escalation": int(esc.sum()),
                  "near_boundary": int(near.sum()), "plateau": int(plateau.sum()), "due": int(due.sum())}
    lower_is_better = {"G5_max_512_share", "G6b_max_rekey_before_cap"}
    m["gates"] = {g: (m[g] <= t if g in lower_is_better else m[g] >= t) for g, t in GATES.items()}
    m["gates_pass"] = all(m["gates"].values())
    # Where it disagrees with the spec on the grid, for the write-up.
    wrong = np.flatnonzero(a2 != y2)
    m["stress_grid_errors_by_path_level"] = {
        str(p): int(np.isclose(e2[wrong, THREAT], p).sum()) for p in PATH_LEVELS
        if np.isclose(e2[wrong, THREAT], p).any()}
    return m
