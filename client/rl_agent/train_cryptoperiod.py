# client/rl_agent/train_cryptoperiod.py
"""
Trains the adaptive-cryptoperiod agent (world_cryptoperiod.py) with PPO.

Same actor as every shipped policy ([64, 64] tanh on the 7-dim state). It
is trained on two actions, keep and rotate (world_cryptoperiod, "Why the
agent learns keep-or-rotate"), and exported with `contract_logits` as the
unchanged 4-logit head (4,932 parameters), so it runs behind the unchanged
decision gate and Rust client.

Model selection uses the *training* library only: every checkpoint is run
through the real DecisionGate on fixed training-library episodes, and the
cheapest is kept. The held-out traces are never touched here.

Run:
    python -m client.rl_agent.train_cryptoperiod --seed 0 --steps 3000000
"""
import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import torch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from stable_baselines3 import PPO  # noqa: E402
from stable_baselines3.common.callbacks import BaseCallback  # noqa: E402
from stable_baselines3.common.monitor import Monitor  # noqa: E402
from stable_baselines3.common.vec_env import DummyVecEnv, VecNormalize  # noqa: E402

from client.rl_agent import world_cryptoperiod as W  # noqa: E402
from client.rl_agent.cryptoperiod_policy import AsymmetricPolicy  # noqa: E402

RUNS = Path(__file__).resolve().parent / "models" / "runs"

TRAIN_LIB_SEED, TRAIN_LIB_VARIANTS = 1, 40
SELECT_EPISODES, SELECT_LEN, SELECT_SEED = 30, 2880, 10_000
EPISODE_LEN = 1440
N_ENVS = 8
GAMMA = 0.999


def numpy_actor(model):
    """The actor as plain numpy (tanh MLP) with the contract head, i.e. the
    exported ONNX graph: state -> [512, 768, 1024, rekey-now] logits."""
    p = model.policy
    layers = [m for m in p.mlp_extractor.policy_net if hasattr(m, "weight")]
    Ws = [(l.weight.detach().numpy().astype(np.float64), l.bias.detach().numpy().astype(np.float64))
          for l in layers]
    Wo = (p.action_net.weight.detach().numpy().astype(np.float64),
          p.action_net.bias.detach().numpy().astype(np.float64))

    def logits(obs):
        h = np.asarray(obs, dtype=np.float64)
        for w, b in Ws:
            h = np.tanh(w @ h + b)
        return W.contract_logits(Wo[0] @ h + Wo[1])
    return logits


class SelectCallback(BaseCallback):
    def __init__(self, lib, every, out_dir):
        super().__init__()
        self.lib, self.every, self.out_dir = lib, every, out_dir
        self.best = np.inf
        self.history = []
        self._next = every

    def _on_step(self):
        if self.num_timesteps < self._next:
            return True
        self._next += self.every
        pol = W.GatedPolicy(numpy_actor(self.model))
        r = W.evaluate(pol, self.lib, SELECT_EPISODES, SELECT_LEN, SELECT_SEED)
        row = dict(steps=self.num_timesteps, cost_per_h=r["cost_per_h"],
                   rekeys_per_h=r["rekeys_per_h"], share_1024=r["share_1024"],
                   median_period_min=r["median_period_s"] / 60)
        self.history.append(row)
        print(json.dumps(row), flush=True)
        if r["cost_per_h"] < self.best:
            self.best = r["cost_per_h"]
            self.model.save(self.out_dir / "best_model")
        return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--steps", type=int, default=3_000_000)
    ap.add_argument("--ent", type=float, default=0.003)
    ap.add_argument("--tag", default="cryptoperiod")
    ap.add_argument("--gamma", type=float, default=GAMMA)
    ap.add_argument("--n-steps", type=int, default=2048, help="rollout length per env")
    ap.add_argument("--batch", type=int, default=1024)
    ap.add_argument("--lr-decay", action="store_true",
                    help="decay the learning rate linearly to 0 (damps late oscillation)")
    args = ap.parse_args()
    torch.set_num_threads(1)          # several seeds run side by side

    out = RUNS / f"{args.tag}_s{args.seed}"
    out.mkdir(parents=True, exist_ok=True)
    lib = W.build_segments(W.TRAIN_TRACES, TRAIN_LIB_VARIANTS, TRAIN_LIB_SEED)

    def factory(rank):
        def _init():
            return Monitor(W.CryptoperiodEnv(lib, episode_len=EPISODE_LEN, seed=args.seed * 1000 + rank,
                                             privileged=True, start_levels=(0, 0, 1)))
        return _init

    venv = VecNormalize(DummyVecEnv([factory(i) for i in range(N_ENVS)]),
                        norm_obs=False, norm_reward=True, gamma=args.gamma, clip_reward=20.0)
    model = PPO(AsymmetricPolicy, venv,
                n_steps=args.n_steps, batch_size=args.batch, n_epochs=10, gamma=args.gamma, gae_lambda=0.95,
                learning_rate=(lambda f: 3e-4 * f) if args.lr_decay else 3e-4, ent_coef=args.ent, seed=args.seed, verbose=0, device="cpu")
    cb = SelectCallback(lib, every=max(100_000, args.steps // 15), out_dir=out)
    t0 = time.time()
    model.learn(total_timesteps=args.steps, callback=cb)
    model.save(out / "final")
    summary = dict(seed=args.seed, steps=args.steps, ent_coef=args.ent, gamma=args.gamma,
                   lr_decay=args.lr_decay, n_steps=args.n_steps, batch=args.batch,
                   minutes=(time.time() - t0) / 60, best_select_cost_per_h=cb.best,
                   history=cb.history)
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps({k: v for k, v in summary.items() if k != "history"}))


if __name__ == "__main__":
    main()
