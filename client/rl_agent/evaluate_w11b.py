# client/rl_agent/evaluate_w11b.py
"""
Week 11 (Member 3), retrain attempt 2: the promotion gates of
`evaluation/PREREGISTRATION_retrain_w11b.md`, as code. Written and committed
before any attempt-2 model was trained.

What changed from attempt 1 (`evaluate_w11.py`): the policy no longer owns
the key-age rotation (the decision gate's timer does, RESPONSE_SPEC R4), so
the age gates G6/G6b become "the policy never asks for a rekey" (G6), and
the reference is `world_w11.spec_action_b` (768 / 1024 from path threat
alone). Every KEM gate keeps attempt 1's threshold, including 0.49 and 0.51
on the stress grid.
"""
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from client.rl_agent import world_w11 as W  # noqa: E402
from client.rl_agent.evaluate_w11 import (  # noqa: E402
    BOUNDARY_BAND, GAMMA, I512, I768, I1024, PATH_LEVELS, policy_probs, stress_grid,
)
from client.rl_agent.vpn_env import REKEY_ACTION_IDX, THREAT  # noqa: E402

GATES = {
    "G1_on_distribution_agreement": 0.995,
    "G2_stress_grid_agreement": 0.990,
    "G3_escalation_region_1024": 0.990,
    "G4_near_boundary_benign_768": 0.995,
    "G4b_hotspot_plateau_768": 1.0,
    "G5_max_512_share": 0.001,
    "G6_max_rekey_share": 0.001,
    "G7_return_ratio_vs_solved": 0.98,
    "G8_mean_probability_margin": 0.5,
}
LOWER_IS_BETTER = {"G5_max_512_share", "G6_max_rekey_share"}


def spec_labels(states):
    return np.array([W.spec_action_b(s[THREAT]) for s in states])


def _env(library, seed):
    # Evaluation is the realistic world: no boundary oversampling.
    return W.VPNEnvW11(seed=seed, library=library, attempt="b", boundary_share=0.0)


def on_distribution_states(library, n_episodes=100, seed=9000):
    env = _env(library, seed)
    out = []
    for ep in range(n_episodes):
        obs, _ = env.reset(seed=seed + ep)
        done = False
        while not done:
            out.append(obs)
            obs, _, _, done, _ = env.step(W.spec_action_b(obs[THREAT]))
    s = np.array(out, dtype=np.float32)
    return s[np.abs(s[:, THREAT] - W.PATH_EVIDENCE) >= BOUNDARY_BAND]


def discounted_returns(act, library, n_episodes=200, seed=9100, gamma=GAMMA):
    env = _env(library, seed)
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
    path = e2[:, THREAT]
    esc, near = path >= 0.51, (path >= 0.40) & (path <= 0.49)
    plateau = np.isclose(path, 0.463)
    both = np.concatenate([a1, a2])
    top2 = np.sort(p1, axis=1)
    m = {
        "G1_on_distribution_agreement": float((a1 == y1).mean()),
        "G2_stress_grid_agreement": float((a2 == y2).mean()),
        "G3_escalation_region_1024": float((a2[esc] == I1024).mean()),
        "G4_near_boundary_benign_768": float((a2[near] == I768).mean()),
        "G4b_hotspot_plateau_768": float((a2[plateau] == I768).mean()),
        "G5_max_512_share": float((both == I512).mean()),
        "G6_max_rekey_share": float((both == REKEY_ACTION_IDX).mean()),
        "G8_mean_probability_margin": float((top2[:, -1] - top2[:, -2]).mean()),
    }
    solved = discounted_returns(lambda o: W.spec_action_b(o[THREAT]), library)
    trained = discounted_returns(lambda o: policy_probs(model, o[None, :])[0].argmax(), library)
    m["G7_return_ratio_vs_solved"] = trained / solved
    m["returns"] = {"solved": solved, "trained": trained}
    m["sizes"] = {"E1": int(len(e1)), "E2": int(len(e2)), "escalation": int(esc.sum()),
                  "near_boundary": int(near.sum()), "plateau": int(plateau.sum())}
    m["gates"] = {g: (m[g] <= t if g in LOWER_IS_BETTER else m[g] >= t) for g, t in GATES.items()}
    m["gates_pass"] = all(m["gates"].values())
    wrong = np.flatnonzero(a2 != y2)
    m["stress_grid_errors_by_path_level"] = {
        str(p): int(np.isclose(e2[wrong, THREAT], p).sum()) for p in PATH_LEVELS
        if np.isclose(e2[wrong, THREAT], p).any()}
    return m
