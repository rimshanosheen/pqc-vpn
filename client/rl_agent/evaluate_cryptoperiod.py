# client/rl_agent/evaluate_cryptoperiod.py
"""
Judges a trained cryptoperiod agent (evaluation/PREREGISTRATION_cryptoperiod.md).

1. Baselines are tuned on the *training* library only: the best fixed
   rotation interval, the best fixed interval per network type (a rule that
   reads CONN_TYPE), and the square-root rule with its best multiplier.
2. Every policy runs on the same held-out episodes (traces never used in
   training or tuning), the RL agent behind the real DecisionGate.
3. Responsiveness: under fixed conditions, sweep one parameter at a time and
   measure the rotation period the agent actually produces. THREAT and
   CONN_TYPE must shorten it; CPU_LOAD and RAM_AVAIL must not move it (a
   handshake costs the same on a busy device, STEP0B M1). Reported only:
   UPLOAD (the state carries the 5 s rate, and on bursty traffic a rule
   that shortens the period on it does worse than one that ignores it:
   PREREGISTRATION_cryptoperiod.md section 5), LATENCY (relay evidence and,
   when unanswered, a sign the handshake may fail), and whether an upload
   explains away THREAT (exfiltration fires THREAT, a new key buys nothing).

Run:
    python -m client.rl_agent.evaluate_cryptoperiod MODEL.zip [--json OUT]
"""
import argparse
import json
import math
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from client.rl_agent import world_cryptoperiod as W  # noqa: E402
from client.rl_agent.vpn_env import (  # noqa: E402
    CONN_TYPE, CPU_LOAD, LATENCY, RAM_AVAIL, THREAT, UPLOAD,
)

ROOT = Path(__file__).resolve().parents[2]
LEGACY_ONNX = ROOT / "client/rl_agent/models/legacy/ppo_vpn_agent_week3.onnx"

TRAIN_LIB = dict(traces=W.TRAIN_TRACES, n_variants=40, seed=1)
HELDOUT_LIB = dict(traces=W.HELDOUT_TRACES, n_variants=40, seed=2)
TUNE_EPISODES, TUNE_SEED = 60, 10_000
TEST_EPISODES, TEST_SEED = 100, 20_000
EPISODE_LEN = 2880                      # 4 hours

FIXED_GRID_MIN = (5, 7.5, 10, 12.5, 15, 20, 25, 30, 40, 50, 60)
SQRT_MULTIPLIERS = (0.5, 0.75, 1.0, 1.5, 2.0, 3.0)

# One-at-a-time sweeps around an ordinary laptop on Wi-Fi.
BASE = dict(cpu=0.3, ram=0.6, lat_ms=60.0, up_bps=10_000.0, conn=0.5, threat=0.0)
SWEEPS = {
    "THREAT": ("threat", (0.0, 0.25, 0.5, 0.75, 1.0)),
    "CONN_TYPE": ("conn", (0.0, 0.5, 1.0)),
    "UPLOAD": ("up_bps", (1_000.0, 10_000.0, 50_000.0, 200_000.0, 1_000_000.0)),
    "CPU_LOAD": ("cpu", (0.0, 0.25, 0.5, 0.75, 1.0)),
    "RAM_AVAIL": ("ram", (0.1, 0.3, 0.5, 0.7, 0.9)),
    "LATENCY": ("lat_ms", (20.0, 60.0, 120.0, 200.0, 290.0)),
}
SWEEP_TICKS = 2880
MUST_SHORTEN = ("THREAT", "CONN_TYPE")
MUST_IGNORE = ("CPU_LOAD", "RAM_AVAIL")
MIN_EFFECT = 0.2        # |log period ratio| across the sweep: an 18% change


def load_agent(path):
    from stable_baselines3 import PPO
    from client.rl_agent.train_cryptoperiod import numpy_actor
    return W.GatedPolicy(numpy_actor(PPO.load(path, device="cpu")), "RL agent")


def legacy_policy():
    import onnxruntime as ort
    sess = ort.InferenceSession(str(LEGACY_ONNX), providers=["CPUExecutionProvider"])
    return W.GatedPolicy(
        lambda o: sess.run(["action_logits"], {"state": np.asarray(o, np.float32)[None, :]})[0][0],
        "shipped Week 3 policy")


def scaled_sqrt_rule(c):
    return W.RulePolicy(f"square-root rule x{c}",
                        lambda obs, env: env.age_ticks * W.TICK_S >= c * W.analytic_period_s(obs))


def per_network_interval(minutes: dict) -> W.RulePolicy:
    """A fixed interval chosen by CONN_TYPE (wired / Wi-Fi-or-unknown /
    cellular): the strongest rule that reads one parameter."""
    def due(obs, env):
        conn = min(W.CONN_CHOICES, key=lambda c: abs(c - float(obs[CONN_TYPE])))
        return env.age_ticks * W.TICK_S >= 60.0 * minutes[conn]
    label = "/".join(f"{minutes[c]:g}" for c in W.CONN_CHOICES)
    return W.RulePolicy(f"per-network fixed {label} min", due)


def tune(train, accounting="corrected"):
    def cost(policy):
        return W.evaluate(policy, train, TUNE_EPISODES, EPISODE_LEN, TUNE_SEED, accounting=accounting)["cost_per_h"]

    fixed = {m: cost(W.fixed_interval(60 * m)) for m in FIXED_GRID_MIN}
    best_fixed = min(fixed, key=fixed.get)
    # per network type: coordinate descent from the best single interval
    per_net = {c: best_fixed for c in W.CONN_CHOICES}
    best_pn = fixed[best_fixed]
    for _ in range(2):
        for c in W.CONN_CHOICES:
            for m in FIXED_GRID_MIN:
                trial = {**per_net, c: m}
                v = cost(per_network_interval(trial))
                if v < best_pn:
                    best_pn, per_net = v, trial
    sq = {c: cost(scaled_sqrt_rule(c)) for c in SQRT_MULTIPLIERS}
    return dict(fixed=fixed, best_fixed_min=best_fixed,
                per_network_min={str(k): v for k, v in per_net.items()}, per_network_cost=best_pn,
                sqrt=sq, best_sqrt_mult=min(sq, key=sq.get))


def paired_ci(a, b, n_boot=10_000, seed=0):
    """Mean of a - b over paired episodes, with a 95% bootstrap CI."""
    d = np.asarray(a) - np.asarray(b)
    rng = np.random.default_rng(seed)
    boots = rng.choice(d, size=(n_boot, len(d)), replace=True).mean(axis=1)
    return dict(mean=float(d.mean()), lo=float(np.percentile(boots, 2.5)),
                hi=float(np.percentile(boots, 97.5)))


def sweep_period(policy, cond) -> float:
    """Rotation period (s) the policy settles into under fixed conditions:
    the mean gap between handshakes after the first rotation."""
    seg = W.constant_segment(cpu=cond["cpu"], lat_ms=cond["lat_ms"], up_bps=cond["up_bps"],
                             threat=cond["threat"], n=SWEEP_TICKS + 1)
    env = W.CryptoperiodEnv([seg], episode_len=SWEEP_TICKS, start_levels=(0, 0, 1),
                            mid_session_share=0.0, ram=cond["ram"], conn=cond["conn"])
    env.reset(seed=1)
    env.fail_draw[:] = 1.0                       # no failures: measure the decision only
    ticks = []
    orig = env.handshake

    def spy(level):
        ticks.append(env.t)
        return orig(level)
    env.handshake = spy
    policy.run(env)
    if len(ticks) < 2:
        return float("inf")
    gaps = np.diff(ticks)
    return float(np.mean(gaps) * W.TICK_S)


def analytic_for(cond) -> float:
    obs = np.zeros(7)
    obs[CPU_LOAD], obs[RAM_AVAIL] = cond["cpu"], cond["ram"]
    obs[LATENCY] = min(cond["lat_ms"] / W.LATENCY_CAP_MS, 1.0)
    obs[UPLOAD] = min(cond["up_bps"] / W.UPLOAD_CAP_BPS, 1.0)
    obs[CONN_TYPE], obs[THREAT] = cond["conn"], cond["threat"]
    return min(W.analytic_period_s(obs), W.AGE_CAP_S)


def responsiveness(policy) -> dict:
    out = {}
    for name, (key, grid) in SWEEPS.items():
        rows = []
        for v in grid:
            cond = dict(BASE, **{key: v})
            rows.append(dict(value=v, agent_s=sweep_period(policy, cond), analytic_s=analytic_for(cond)))
        a_lo, a_hi = rows[0]["agent_s"], rows[-1]["agent_s"]
        t_lo, t_hi = rows[0]["analytic_s"], rows[-1]["analytic_s"]
        agent_lr = math.log(a_hi / a_lo) if all(map(math.isfinite, (a_lo, a_hi))) else float("nan")
        model_lr = math.log(t_hi / t_lo)
        if name in MUST_SHORTEN:
            ok, expect = math.isfinite(agent_lr) and agent_lr <= -MIN_EFFECT, "shorter"
        elif name in MUST_IGNORE:
            ok, expect = math.isfinite(agent_lr) and abs(agent_lr) <= MIN_EFFECT, "unchanged"
        else:
            ok, expect = None, "report only"
        out[name] = dict(rows=rows, agent_log_ratio=agent_lr, model_log_ratio=model_lr,
                         expect=expect, passes=ok)
    # THREAT that an upload explains: the same THREAT, with and without a
    # 1 MB/s upload behind it (on the training library, THREAT >= 0.5 comes
    # with a relay 31% of the time overall, 6% above 1 MB/s).
    rows = [dict(value=up, agent_s=sweep_period(policy, dict(BASE, threat=0.8, up_bps=up)))
            for up in (10_000.0, 1_000_000.0)]
    lr = math.log(rows[1]["agent_s"] / rows[0]["agent_s"])
    out["THREAT_EXPLAINED_BY_UPLOAD"] = dict(rows=rows, agent_log_ratio=lr, model_log_ratio=float("nan"),
                                             expect="report only", passes=None)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("model")
    ap.add_argument("--json")
    ap.add_argument("--skip-baselines", action="store_true")
    ap.add_argument("--accounting", choices=W.ACCOUNTINGS, default="corrected",
                    help="week12 reproduces evaluation/CRYPTOPERIOD_RESULTS.md")
    args = ap.parse_args()

    agent = load_agent(args.model)
    train = W.build_segments(**TRAIN_LIB)
    held = W.build_segments(**HELDOUT_LIB)

    report = {}
    if not args.skip_baselines:
        tuned = tune(train, args.accounting)
        report["tuning_on_training_library"] = tuned
        print(f"tuned on training traces: best fixed = {tuned['best_fixed_min']} min, "
              f"best square-root multiplier = {tuned['best_sqrt_mult']}")
        per_net = {float(k): v for k, v in tuned["per_network_min"].items()}
        print(f"  per network type (wired/Wi-Fi/cellular): {tuned['per_network_min']}")
        policies = [
            W.fixed_interval(3600),
            W.fixed_interval(60 * tuned["best_fixed_min"]),
            per_network_interval(per_net),
            scaled_sqrt_rule(tuned["best_sqrt_mult"]),
            legacy_policy(),
            agent,
        ]
    else:
        policies = [agent]
    test = {}
    for p in policies:
        test[p.name if p is not agent else "RL agent"] = W.evaluate(p, held, TEST_EPISODES, EPISODE_LEN, TEST_SEED,
                                                                       accounting=args.accounting)
        print(f"  evaluated {p.name}", flush=True)
    if not args.skip_baselines:
        test["clairvoyant"] = W.evaluate("clairvoyant", held, TEST_EPISODES, EPISODE_LEN, TEST_SEED,
                                             accounting=args.accounting)
    report["heldout"] = test

    print(f"\nheld-out: {TEST_EPISODES} episodes x {EPISODE_LEN * W.TICK_S / 3600:.0f} h")
    print(f"{'policy':28s} {'cost/h':>8s} {'rekeys/h':>9s} {'period':>9s} {'max age':>8s} {'1024':>6s}")
    for name, r in test.items():
        print(f"{name:28s} {r['cost_per_h']:8.3f} {r.get('rekeys_per_h', float('nan')):9.2f} "
              f"{r.get('median_period_s', float('nan')) / 60:7.1f}m {r.get('max_age_s_worst', float('nan')) / 60:6.1f}m "
              f"{r.get('share_1024', float('nan')):6.3f}")

    if not args.skip_baselines:
        rl = test["RL agent"]["cost_per_h_each"]
        best_fixed = test[W.fixed_interval(60 * tuned["best_fixed_min"]).name]["cost_per_h_each"]
        hourly = test["fixed 60 min"]["cost_per_h_each"]
        pn = test[per_network_interval(per_net).name]["cost_per_h_each"]
        sq = test[f"square-root rule x{tuned['best_sqrt_mult']}"]["cost_per_h_each"]
        clair = np.mean(test["clairvoyant"]["cost_per_h_each"])
        cmp_ = dict(rl_minus_hourly=paired_ci(rl, hourly), rl_minus_best_fixed=paired_ci(rl, best_fixed),
                    rl_minus_per_network=paired_ci(rl, pn), rl_minus_sqrt=paired_ci(rl, sq),
                    headroom_captured=float((np.mean(best_fixed) - np.mean(rl)) / (np.mean(best_fixed) - clair)))
        report["comparisons"] = cmp_
        print("\npaired differences (RL - baseline, cost/h, 95% bootstrap CI):")
        for k in ("rl_minus_hourly", "rl_minus_best_fixed", "rl_minus_per_network", "rl_minus_sqrt"):
            c = cmp_[k]
            print(f"  {k:22s} {c['mean']:+.3f}  [{c['lo']:+.3f}, {c['hi']:+.3f}]")
        print(f"  share of the best-fixed -> clairvoyant gap captured: {cmp_['headroom_captured']:.1%}")

    resp = responsiveness(agent)
    report["responsiveness"] = resp
    print("\nresponsiveness (rotation period the agent produces vs the cost model's optimum):")
    for name, r in resp.items():
        cells = "  ".join(f"{row['value']:g}:{row['agent_s'] / 60:.1f}m({row.get('analytic_s', math.nan) / 60:.1f})"
                          for row in r["rows"])
        verdict = {True: "PASS", False: "FAIL", None: "----"}[r["passes"]]
        print(f"  {name:10s} {verdict} ({r['expect']:9s} lr={r['agent_log_ratio']:+.2f})  {cells}")

    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2))
        print(f"\nwrote {args.json}")


if __name__ == "__main__":
    main()
