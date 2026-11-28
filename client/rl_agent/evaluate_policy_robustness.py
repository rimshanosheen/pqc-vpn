"""
Week 9 (Member 3 track): is "threat=1.0, policy stuck at ML-KEM-512" a bug,
an out-of-distribution gap, or correct behaviour by the reward function's own
design? Flagged by the team after running the real desktop app on real
Wi-Fi (see PROGRESS.md Week 8, Member 1): threat saturated at 1.0 and the
policy never moved off ML-KEM-512 while the session's keys were fresh.

This does not retrain or touch vpn_env.py / decision_gate.py. It replays
realistic sustained sessions through the REAL shipped PPO policy
(models/ppo_vpn_agent.zip) and the REAL DecisionGate, and separately
computes the analytic oracle action_reward() itself predicts for the same
states -- two independent answers that should agree if the policy learned
the reward structure it was trained on, rather than two opinions.

The reward function (vpn_env.py action_reward):
    security_need = 0.4*THREAT + 0.3*CONN_TYPE + 0.3*TIME_SINCE_REKEY
    shortfall(algo) = max(0, security_need - algo["security"])
ML-KEM-512's own security is 0.70 (algo_registry.py). THREAT alone maxes
out its *own* contribution at 0.4*1.0 = 0.4 -- below 512's 0.70 -- by
construction. Only CONN_TYPE and TIME_SINCE_REKEY can push security_need
past 512's floor. TIME_SINCE_REKEY is real elapsed time since the last
rekey, normalised by REKEY_INTERVAL_CAP_SEC = 3600s (state_observer.py),
so it genuinely requires minutes of session time to move, exactly matching
the live observation: "the policy didn't overreact here because the keys
were fresh."

Run with: python -m client.rl_agent.evaluate_policy_robustness
"""
import json
import sys
from pathlib import Path

import numpy as np
import torch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from stable_baselines3 import PPO  # noqa: E402

from client.rl_agent.decision_gate import DecisionGate  # noqa: E402
from client.rl_agent.state_observer import REKEY_INTERVAL_CAP_SEC  # noqa: E402
from client.rl_agent.vpn_env import (  # noqa: E402
    ACTION_NAMES, ACTION_SECURITY, CPU_LOAD, RAM_AVAIL, LATENCY, UPLOAD,
    CONN_TYPE, TIME_SINCE_REKEY, THREAT, action_reward,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
MODEL_PATH = REPO_ROOT / "client" / "rl_agent" / "models" / "ppo_vpn_agent.zip"
REPORT_PATH = REPO_ROOT / "client" / "rl_agent" / "models" / "policy_robustness_report.json"

TICK_SECONDS = 5.0
# 1500 ticks = 125 minutes, comfortably more than twice REKEY_INTERVAL_CAP_SEC
# (60 min), so a session that only escalates once the rekey clock matures has
# two full chances to show it, and "never escalates" means something.
MAX_TICKS = 1500

# A quiet desktop under light background load -- not the scenario under
# test, so held fixed across the whole grid (same values analyze_boundary.py
# uses for its own baseline).
CPU_FIXED, RAM_FIXED, LATENCY_FIXED, UPLOAD_FIXED = 0.3, 0.7, 0.2, 0.2

# CONNECTION_TYPE_SCORE from state_observer.py: wired~0.0, wifi=0.5, cellular=1.0.
CONN_TYPE_GRID = {"wired": 0.0, "wifi": 0.5, "cellular": 1.0}
THREAT_GRID = [0.5, 0.9, 1.0]


def action_probs(model: PPO, state: np.ndarray) -> np.ndarray:
    obs_tensor, _ = model.policy.obs_to_tensor(state[None, :])
    with torch.no_grad():
        dist = model.policy.get_distribution(obs_tensor)
    return dist.distribution.probs[0].numpy()


def analytic_ceiling(threat: float, conn_type: float) -> dict:
    """What action_reward() itself says is optimal once TIME_SINCE_REKEY
    saturates at 1.0 (its maximum) -- the best case for escalation, holding
    threat and conn_type at the grid cell's values. If even this ceiling
    does not beat ML-KEM-512, no amount of session time will, for this
    (threat, conn_type) pair, independent of anything the trained policy does."""
    state = np.array([CPU_FIXED, RAM_FIXED, LATENCY_FIXED, UPLOAD_FIXED,
                       conn_type, 1.0, threat], dtype=np.float64)
    rewards = {ACTION_NAMES[a]: action_reward(state, a) for a in range(len(ACTION_NAMES))}
    best = max(rewards, key=rewards.get)
    security_need = 0.4 * threat + 0.3 * conn_type + 0.3 * 1.0
    return {"security_need_ceiling": round(security_need, 4),
            "oracle_best_action_at_ceiling": best,
            "rewards_at_ceiling": {k: round(v, 4) for k, v in rewards.items()}}


def simulate_session(model: PPO, threat: float, conn_type: float) -> dict:
    gate = DecisionGate()  # starts in force on ML-KEM-512, index 0
    time_since_rekey = 0.0
    tick_increment = TICK_SECONDS / REKEY_INTERVAL_CAP_SEC

    first_escalation_tick = None
    first_escalation_to = None
    first_rekey_tick = None
    final_in_force = ACTION_NAMES[0]

    for tick in range(1, MAX_TICKS + 1):
        state = np.array([CPU_FIXED, RAM_FIXED, LATENCY_FIXED, UPLOAD_FIXED,
                           conn_type, time_since_rekey, threat], dtype=np.float32)
        probs = action_probs(model, state)
        decision = gate.update(probs)

        if decision.rekey:
            if first_rekey_tick is None:
                first_rekey_tick = tick
            time_since_rekey = 0.0
        else:
            time_since_rekey = min(time_since_rekey + tick_increment, 1.0)

        if decision.change_algorithm and first_escalation_tick is None:
            first_escalation_tick = tick
            first_escalation_to = decision.in_force_name

        final_in_force = decision.in_force_name

    return {
        "threat": threat,
        "conn_type": conn_type,
        "first_escalation_tick": first_escalation_tick,
        "first_escalation_to": first_escalation_to,
        "first_escalation_minutes": (
            round(first_escalation_tick * TICK_SECONDS / 60, 1)
            if first_escalation_tick else None
        ),
        "first_rekey_tick": first_rekey_tick,
        "stuck_at_512_for_full_budget": final_in_force == ACTION_NAMES[0] and first_rekey_tick is None,
        "final_in_force_after_budget": final_in_force,
    }


def main() -> int:
    model = PPO.load(str(MODEL_PATH), device="cpu")
    results = []
    for conn_name, conn_type in CONN_TYPE_GRID.items():
        for threat in THREAT_GRID:
            sim = simulate_session(model, threat, conn_type)
            sim["conn_type_name"] = conn_name
            sim["analytic"] = analytic_ceiling(threat, conn_type)
            results.append(sim)

            tag = "STUCK" if sim["stuck_at_512_for_full_budget"] else "escalates"
            print(f"threat={threat:.2f} conn={conn_name:<8} -> {tag:10} "
                  f"escalation@tick={sim['first_escalation_tick']} "
                  f"({sim['first_escalation_minutes']} min) to "
                  f"{sim['first_escalation_to']}  "
                  f"rekey@tick={sim['first_rekey_tick']}  "
                  f"oracle ceiling says: {sim['analytic']['oracle_best_action_at_ceiling']}")

    REPORT_PATH.write_text(json.dumps({
        "tick_seconds": TICK_SECONDS,
        "max_ticks": MAX_TICKS,
        "rekey_interval_cap_sec": REKEY_INTERVAL_CAP_SEC,
        "fixed_state": {"cpu": CPU_FIXED, "ram_avail": RAM_FIXED,
                         "latency": LATENCY_FIXED, "upload": UPLOAD_FIXED},
        "results": results,
    }, indent=2))
    print(f"\nwrote {REPORT_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
