# client/rl_agent/train_w11b.py
"""
Week 11 (Member 3), retrain attempt 2: as `train_w11.py` (attempt 1, failed;
evaluation/RETRAIN_W11_RESULTS.md) except that the key-age rotation is the
decision gate's timer, not the policy's (world attempt "b"), and 30% of
training episodes use piecewise-constant path threat near the 0.5 line.
Fixed by `evaluation/PREREGISTRATION_retrain_w11b.md`, scored by
`evaluate_w11b.py`.

    python -m client.rl_agent.train_w11b                     # train + score all seeds
    python -m client.rl_agent.train_w11b --timesteps 1500000 # fallback F1 only
    python -m client.rl_agent.train_w11b --promote           # apply the selection rule

Same network as the shipped policy ([64, 64] MLP, 7 in, 4 out), so the ONNX
interface Member 1's Rust wrapper loads does not change.
"""
import argparse
import json
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from stable_baselines3 import PPO  # noqa: E402
from stable_baselines3.common.monitor import Monitor  # noqa: E402
from stable_baselines3.common.vec_env import DummyVecEnv  # noqa: E402

from client.rl_agent import evaluate_w11b as evaluate_w11, world_w11 as W  # noqa: E402

MODELS = ROOT / "client" / "rl_agent" / "models"
RUNS = MODELS / "runs"
RESULTS = MODELS / "retrain_w11b_results.json"
SHIPPED = MODELS / "ppo_vpn_agent.zip"
LEGACY_ARCHIVE = MODELS / "ppo_vpn_agent_legacy.zip"

# Frozen by the pre-registration.
SEEDS = (0, 1, 2)
TIMESTEPS = 500_000
GAMMA = evaluate_w11.GAMMA        # 0.5: the solved policy is identical at 0.5 and 0.99
EPISODE_LEN = 200
N_ENVS = 8
N_STEPS = 1024
ENT_COEF = 0.0
LIBRARY_SEED = 0
ATTEMPT = "b"
BOUNDARY_SHARE = 0.3


def train_seed(seed: int, timesteps: int, library) -> dict:
    name = f"w11b_s{seed}" + ("" if timesteps == TIMESTEPS else f"_{timesteps // 1000}k")
    run_dir = RUNS / name
    run_dir.mkdir(parents=True, exist_ok=True)
    env = DummyVecEnv([
        (lambda r=r: Monitor(W.VPNEnvW11(episode_len=EPISODE_LEN, seed=seed + 1000 * r, library=library,
                                       attempt=ATTEMPT, boundary_share=BOUNDARY_SHARE)))
        for r in range(N_ENVS)
    ])
    model = PPO("MlpPolicy", env, policy_kwargs=dict(net_arch=[64, 64]), n_steps=N_STEPS,
                ent_coef=ENT_COEF, gamma=GAMMA, seed=seed, verbose=0, device="cpu")
    t0 = time.perf_counter()
    model.learn(total_timesteps=timesteps, progress_bar=False)
    elapsed = time.perf_counter() - t0
    path = run_dir / "final.zip"
    model.save(path.with_suffix(""))
    env.close()
    m = evaluate_w11.evaluate(PPO.load(path, device="cpu"), library)
    return {"run": name, "seed": seed, "timesteps": timesteps, "train_seconds": round(elapsed, 1),
            "model_path": str(path.relative_to(ROOT)), **m}


def select(rows: list[dict]) -> dict | None:
    """Pre-registered: among seeds passing every gate, highest G2; ties by
    G7, then the lowest seed."""
    passing = [r for r in rows if r["gates_pass"]]
    if not passing:
        return None
    return sorted(passing, key=lambda r: (-r["G2_stress_grid_agreement"],
                                          -r["G7_return_ratio_vs_solved"], r["seed"]))[0]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--timesteps", type=int, default=TIMESTEPS)
    ap.add_argument("--promote", action="store_true")
    args = ap.parse_args()

    results = json.loads(RESULTS.read_text()) if RESULTS.exists() else {"runs": []}
    if args.promote:
        batch = [r for r in results["runs"] if r["timesteps"] == results.get("promotion_batch", TIMESTEPS)]
        chosen = select(batch)
        if chosen is None:
            print("no seed passes every gate: nothing promoted")
            return 1
        if not LEGACY_ARCHIVE.exists():
            shutil.copy2(SHIPPED, LEGACY_ARCHIVE)
        shutil.copy2(ROOT / chosen["model_path"], SHIPPED)
        results["promoted"] = chosen["run"]
        RESULTS.write_text(json.dumps(results, indent=2) + "\n")
        print(f"promoted {chosen['run']} -> {SHIPPED.relative_to(ROOT)} "
              f"(legacy kept at {LEGACY_ARCHIVE.relative_to(ROOT)})")
        return 0

    library = W.build_library(seed=LIBRARY_SEED)
    for seed in SEEDS:
        r = train_seed(seed, args.timesteps, library)
        results["runs"] = [x for x in results["runs"] if x["run"] != r["run"]] + [r]
        results["promotion_batch"] = args.timesteps
        RESULTS.write_text(json.dumps(results, indent=2) + "\n")
        failed = [g for g, ok in r["gates"].items() if not ok]
        print(f"{r['run']}: {'PASS' if r['gates_pass'] else 'FAIL ' + str(failed)}  "
              f"G1 {r['G1_on_distribution_agreement']:.4f}  G2 {r['G2_stress_grid_agreement']:.4f}  "
              f"G7 {r['G7_return_ratio_vs_solved']:.4f}  [{r['train_seconds']:.0f}s]", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
