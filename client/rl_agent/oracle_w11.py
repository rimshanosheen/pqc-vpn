# client/rl_agent/oracle_w11.py
"""
Week 11 (Member 3), step 3c: solve the decision problem exactly, before any
training, and check the solution against `contracts/RESPONSE_SPEC.md`.

Two worlds:

* **Week 11** (`world_w11`): the reward reads only THREAT (path threat) and
  TIME_SINCE_REKEY; the other five dimensions don't enter the reward or the
  dynamics. THREAT is exogenous (no action changes it). So the MDP over
  (key age, path threat) is the full problem, not a projection of it. Solved by
  value iteration over 721 age states x 20 threat bins, with the threat
  transition matrix estimated from the trace library.
* **Legacy** (`vpn_env.VPNEnv`, the world the shipped policy was trained in):
  solved on a grid over CPU, RAM, CONN_TYPE, TIME_SINCE_REKEY, THREAT (LATENCY
  and UPLOAD enter neither reward nor dynamics). Transitions by Monte Carlo
  with stochastic rounding to the grid, so +0.02 age steps aren't lost to
  snapping. CPU drift only: training used cpu_relax 0.5 toward the episode's
  starting load, which cancels the cost ratchet but isn't a function of the
  state.

    python -m client.rl_agent.oracle_w11      # writes models/oracle_w11.json
"""
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from client.rl_agent import world_w11 as W  # noqa: E402
from client.rl_agent.vpn_env import (  # noqa: E402
    ACTION_NAMES, CONN_TYPE, CPU_LOAD, LATENCY, N_ACTIONS, RAM_AVAIL, REKEY_ACTION_IDX,
    STATE_DIM, THREAT, TIME_SINCE_REKEY, UPLOAD, action_rewards_batch,
)

OUT = ROOT / "client" / "rl_agent" / "models" / "oracle_w11.json"
N_BINS = 20                       # path-threat bins of 0.05; 0.5 is an edge
AGE_STATES = 721                  # 0..719 ticks, 720 = at/after the cap


def value_iteration(R, P_next, gamma, tol=1e-10, max_iter=100_000):
    """R: (S, A) rewards. P_next(V) -> (S, A) expected next-state value."""
    V = np.zeros(R.shape[0])
    for it in range(max_iter):
        Q = R + gamma * P_next(V)
        V_new = Q.max(axis=1)
        if np.max(np.abs(V_new - V)) < tol:
            return Q, it
        V = V_new
    raise RuntimeError("value iteration did not converge")


# ---------------------------------------------------------------- Week 11

def threat_bin(x):
    return np.minimum((np.asarray(x) / (1.0 / N_BINS)).astype(int), N_BINS - 1)


def threat_transitions(library, attack_share=0.5):
    """Bin-to-bin transition matrix, weighted as the env samples series."""
    benign, injected = library
    P = np.zeros((N_BINS, N_BINS))
    for pool, w in ((benign, 1 - attack_share), (injected, attack_share)):
        C = np.zeros((N_BINS, N_BINS))
        for s in pool:
            b = threat_bin(s)
            np.add.at(C, (b[:-1], b[1:]), 1.0)
        P += w * C / C.sum()
    rows = P.sum(axis=1, keepdims=True)
    empty = rows[:, 0] == 0
    P[~empty] /= rows[~empty]
    P[empty] = np.eye(N_BINS)[empty]       # unvisited bins: stay (never reached)
    return P


def solve_w11(library, gamma):
    mids = (np.arange(N_BINS) + 0.5) / N_BINS
    ages = np.minimum(np.arange(AGE_STATES) * W.AGE_STEP, 1.0)
    A, B = np.meshgrid(np.arange(AGE_STATES), np.arange(N_BINS), indexing="ij")
    states = np.full((A.size, STATE_DIM), 0.5)
    states[:, TIME_SINCE_REKEY] = ages[A.ravel()]
    states[:, THREAT] = mids[B.ravel()]
    R = W.action_rewards_w11(states)
    PT = threat_transitions(library)
    age_next = np.minimum(np.arange(AGE_STATES) + 1, AGE_STATES - 1)

    def P_next(V):
        Vg = V.reshape(AGE_STATES, N_BINS)
        EV = Vg @ PT.T                                   # E over next threat bin
        out = np.empty((AGE_STATES, N_BINS, N_ACTIONS))
        for a in range(N_ACTIONS):
            nxt = np.zeros(AGE_STATES, int) if a == REKEY_ACTION_IDX else age_next
            out[:, :, a] = EV[nxt]
        return out.reshape(-1, N_ACTIONS)

    Q, iters = value_iteration(R, P_next, gamma)
    pi = Q.argmax(axis=1)
    spec = np.array([W.spec_action(m, ages[a]) for a, m in zip(A.ravel(), mids[B.ravel()])])
    sorted_q = np.sort(Q, axis=1)
    return {
        "gamma": gamma, "iterations": iters, "cells": int(pi.size),
        "disagree_with_spec": int((pi != spec).sum()),
        "disagree_with_one_step_argmax": int((pi != R.argmax(axis=1)).sum()),
        "min_q_margin": float((sorted_q[:, -1] - sorted_q[:, -2]).min()),
        "action_share": {ACTION_NAMES[a]: float((pi == a).mean()) for a in range(N_ACTIONS)},
        "_pi": pi, "_spec": spec, "_states": states,
    }


# ----------------------------------------------------------------- legacy

LEG_LEVELS = {CPU_LOAD: 9, RAM_AVAIL: 9, CONN_TYPE: 9, TIME_SINCE_REKEY: 17, THREAT: 17}
LEG_DIMS = (CPU_LOAD, RAM_AVAIL, CONN_TYPE, TIME_SINCE_REKEY, THREAT)


def legacy_grid():
    axes = [np.linspace(0.0, 1.0, LEG_LEVELS[d]) for d in LEG_DIMS]
    mesh = np.meshgrid(*axes, indexing="ij")
    states = np.full((mesh[0].size, STATE_DIM), 0.5)
    for d, m in zip(LEG_DIMS, mesh):
        states[:, d] = m.ravel()
    states[:, LATENCY], states[:, UPLOAD] = 0.2, 0.05
    return states


def _grid_index(states, rng):
    """Stochastic rounding of each reward-relevant dim to its grid."""
    idx = np.zeros(len(states), dtype=np.int64)
    for d in LEG_DIMS:
        n = LEG_LEVELS[d]
        x = np.clip(states[:, d], 0.0, 1.0) * (n - 1)
        lo = np.floor(x).astype(np.int64)
        up = rng.random(len(x)) < (x - lo)
        idx = idx * n + np.minimum(lo + up, n - 1)
    return idx


def legacy_transitions(states, rekey_cuts_threat=True, samples=16, seed=0):
    """(S, A, samples) next-state grid indices under VPNEnv._evolve_state."""
    rng = np.random.default_rng(seed)
    S = len(states)
    nxt = np.empty((S, N_ACTIONS, samples), dtype=np.int64)
    for a in range(N_ACTIONS):
        for k in range(samples):
            s = states + rng.normal(0.0, 0.03, size=states.shape)
            spike = rng.random(S) < 0.05
            s[spike, THREAT] += rng.uniform(0.4, 1.0, size=spike.sum())
            s = np.clip(s, 0.0, 1.0)
            if a == REKEY_ACTION_IDX:
                s[:, TIME_SINCE_REKEY] = 0.0
                if rekey_cuts_threat:
                    s[:, THREAT] = np.maximum(0.0, s[:, THREAT] - 0.5)
            else:
                s[:, TIME_SINCE_REKEY] = np.clip(s[:, TIME_SINCE_REKEY] + 0.02, 0.0, 1.0)
            nxt[:, a, k] = _grid_index(s, rng)
    return nxt


def solve_legacy(states, gamma, rekey_cuts_threat=True):
    R = action_rewards_batch(states)
    nxt = legacy_transitions(states, rekey_cuts_threat)
    Q, iters = value_iteration(R, lambda V: V[nxt].mean(axis=2), gamma, tol=1e-8)
    return Q.argmax(axis=1), R.argmax(axis=1), iters


def onnx_policy(states):
    import onnxruntime as ort
    sess = ort.InferenceSession(str(ROOT / "client/rl_agent/models/ppo_vpn_agent.onnx"))
    name = sess.get_inputs()[0].name
    return sess.run(None, {name: states.astype(np.float32)})[0].argmax(axis=1)


def legacy_report(states):
    shipped = onnx_policy(states)
    hi = states[:, THREAT] >= 0.6
    spec = np.array([W.spec_action(t, a) for t, a in zip(states[:, THREAT], states[:, TIME_SINCE_REKEY])])
    rows = {}
    for gamma in (0.5, 0.99):
        for cut in (True, False):
            pi, one_step, iters = solve_legacy(states, gamma, cut)
            rows[f"gamma={gamma}, rekey_cuts_threat={cut}"] = {
                "iterations": iters,
                "agree_one_step_argmax": float((pi == one_step).mean()),
                "agree_shipped_policy": float((pi == shipped).mean()),
                "rekey_share_threat_ge_0.6": float((pi[hi] == REKEY_ACTION_IDX).mean()),
                "agree_spec_if_threat_were_path_threat": float((pi == spec).mean()),
                "action_share": {ACTION_NAMES[a]: float((pi == a).mean()) for a in range(N_ACTIONS)},
            }
    one_step = action_rewards_batch(states).argmax(axis=1)
    rows["one-step argmax"] = {
        "rekey_share_threat_ge_0.6": float((one_step[hi] == REKEY_ACTION_IDX).mean()),
        "agree_shipped_policy": float((one_step == shipped).mean()),
        "agree_spec_if_threat_were_path_threat": float((one_step == spec).mean()),
        "action_share": {ACTION_NAMES[a]: float((one_step == a).mean()) for a in range(N_ACTIONS)},
    }
    rows["shipped policy"] = {
        "rekey_share_threat_ge_0.6": float((shipped[hi] == REKEY_ACTION_IDX).mean()),
        "agree_spec_if_threat_were_path_threat": float((shipped == spec).mean()),
        "action_share": {ACTION_NAMES[a]: float((shipped == a).mean()) for a in range(N_ACTIONS)},
    }
    return rows


# --------------------------------------------------- simulator vs reality

def threat_distributions(library, seed=0, n_steps=20_000):
    """THREAT the legacy simulator trains on (F_ep4_full: 4-tick episodes,
    curriculum 1.0, cpu_relax 0.5, shipped policy acting) vs what real
    sessions produce: the combined THREAT and the path threat, replayed
    through the Week 11 detector on the tuning traces."""
    from scipy.stats import ks_2samp
    from client.rl_agent.vpn_env import VPNEnv
    sys.path.insert(0, str(ROOT / "evaluation" / "analysis"))
    import attribute_threat as at

    env = VPNEnv(episode_len=4, seed=seed, curriculum=1.0, cpu_relax=0.5)
    sim, obs = [], env.reset(seed=seed)[0]
    for _ in range(n_steps):
        sim.append(float(obs[THREAT]))
        obs, _, _, trunc, _ = env.step(int(onnx_policy(obs[None, :])[0]))
        if trunc:
            obs = env.reset()[0]
    combined = []
    for path in W.TUNING_TRACES:
        header, ticks = at.load(ROOT / path)
        combined += [r["threat"] for r in at.replay(ticks, "after", "lo", header)]
    path_benign = np.concatenate(library[0])
    q = [0.1, 0.25, 0.5, 0.75, 0.9, 0.99]
    out = {}
    for name, x in (("legacy simulator THREAT", sim), ("real combined THREAT (W11 detector)", combined),
                    ("real path threat, benign (W11, held)", path_benign)):
        x = np.asarray(x)
        out[name] = {"n": int(x.size), "quantiles": dict(zip(map(str, q), np.quantile(x, q).round(3).tolist())),
                     "share_ge_0.5": float((x >= 0.5).mean())}
    out["KS legacy sim vs real combined"] = float(ks_2samp(sim, combined).statistic)
    out["KS legacy sim vs real path (benign)"] = float(ks_2samp(sim, path_benign).statistic)
    return out


def main():
    library = W.build_library()
    report = {"week11": {}, "legacy": None, "threat_distributions": None}
    for gamma in (0.5, 0.99):
        r = solve_w11(library, gamma)
        report["week11"][f"gamma={gamma}"] = {k: v for k, v in r.items() if not k.startswith("_")}
    report["legacy"] = legacy_report(legacy_grid())
    report["threat_distributions"] = threat_distributions(library)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
