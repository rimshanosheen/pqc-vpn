# client/rl_agent/cryptoperiod_policy.py
"""
The asymmetric actor-critic policy the cryptoperiod agent trains with.

In its own module so a saved model unpickles from any script (a class
defined in the training script's __main__ would not).
"""
import sys
from pathlib import Path

import torch.nn as nn
from stable_baselines3.common.policies import ActorCriticPolicy

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from client.rl_agent.vpn_env import STATE_DIM  # noqa: E402


class AsymmetricMlpExtractor(nn.Module):
    """Actor: the frozen 7-dim state only, [64, 64] tanh (the shipped shape,
    4,932 parameters with the action head). Critic: the state plus the
    privileged facts the client cannot observe (world_cryptoperiod
    PRIVILEGED_DIM), so advantages for "keep this level" and "rotate now"
    are computed against the true hidden state (asymmetric actor-critic,
    Pinto et al. 2017). The critic never ships."""

    def __init__(self, feature_dim: int):
        super().__init__()
        self.latent_dim_pi = 64
        self.latent_dim_vf = 64
        self.policy_net = nn.Sequential(nn.Linear(STATE_DIM, 64), nn.Tanh(), nn.Linear(64, 64), nn.Tanh())
        self.value_net = nn.Sequential(nn.Linear(feature_dim, 64), nn.Tanh(), nn.Linear(64, 64), nn.Tanh())

    def forward(self, features):
        return self.forward_actor(features), self.forward_critic(features)

    def forward_actor(self, features):
        # A 7-wide input (the ONNX export, the client) takes no slice, so the
        # exported graph is the plain MLP with no extra constants.
        if features.shape[-1] != STATE_DIM:
            features = features[..., :STATE_DIM]
        return self.policy_net(features)

    def forward_critic(self, features):
        return self.value_net(features)


class AsymmetricPolicy(ActorCriticPolicy):
    def _build_mlp_extractor(self) -> None:
        self.mlp_extractor = AsymmetricMlpExtractor(self.features_dim)

RUNS = Path(__file__).resolve().parent / "models" / "runs"

TRAIN_LIB_SEED, TRAIN_LIB_VARIANTS = 1, 40
SELECT_EPISODES, SELECT_LEN, SELECT_SEED = 30, 2880, 10_000
EPISODE_LEN = 1440
N_ENVS = 8
GAMMA = 0.999
