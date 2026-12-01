# client/rl_agent/cryptoperiod_export.py
"""
How a keep/rotate cryptoperiod model becomes the frozen 4-logit ONNX
contract. Week 12: final_s1 failed two gates and was shipped anyway as a
logged deviation (evaluation/PREREGISTRATION_cryptoperiod.md section 8;
evaluation/CRYPTOPERIOD_RESULTS.md).

`contract_head` rewrites the trained 2-output head into the contract's
[512, 768, 1024, rekey-now] head, exactly as `world_cryptoperiod.
contract_logits` does in numpy, so the exported graph is the policy that was
evaluated. Same size (64x4 + 4), so the 4,932-parameter contract holds.
Verified 2026-12-01 on dev model d4H: parity 3.8e-6, ONNX vs the evaluated
numpy actor 3.2e-6.

To export such a model, `export_onnx.PolicyLogits` builds its head with
`contract_head(policy.action_net)` instead of using `policy.action_net`
directly (a 4-output head passes through unchanged).
"""
import sys
from pathlib import Path

import torch
import torch.nn as nn

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from client.rl_agent.vpn_env import ACTION_NAMES  # noqa: E402
from client.rl_agent.world_cryptoperiod import KEM_RANK_GAP, TRAIN_KEEP, TRAIN_ROTATE  # noqa: E402


def contract_head(action_net: nn.Linear) -> nn.Linear:
    """The contract's 4-logit head for a 2-output (keep, rotate) head."""
    if action_net.out_features == len(ACTION_NAMES):
        return action_net
    assert action_net.out_features == 2, action_net
    head = nn.Linear(action_net.in_features, len(ACTION_NAMES))
    w, b = action_net.weight.detach(), action_net.bias.detach()
    keep, rot = TRAIN_KEEP, TRAIN_ROTATE
    with torch.no_grad():
        head.weight.copy_(torch.stack([w[keep], w[keep], w[keep], w[rot]]))
        head.bias.copy_(torch.stack([b[keep] - 2 * KEM_RANK_GAP, b[keep] - KEM_RANK_GAP,
                                     b[keep], b[rot]]))
    return head
