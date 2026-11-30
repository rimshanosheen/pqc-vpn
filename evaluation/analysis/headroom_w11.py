# evaluation/analysis/headroom_w11.py
"""
Week 11 step 0c (Member 3): is there headroom for a learned KEM policy?
Fixed by evaluation/PREREGISTRATION_headroom_w11.md.

Exact clairvoyant optimum (dynamic programme over tick x level x key age)
against static 768 / static 1024 / tuned threshold / tuned CUSUM, on the
step 3 trace library with its true relay windows recorded.

    venv/bin/python evaluation/analysis/headroom_w11.py
"""
import itertools
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from client.rl_agent import world_w11 as W  # noqa: E402
from client.rl_agent.anomaly_detector import LAYER2_CPU_GATE, MitMLatencySignature, PathThreat  # noqa: E402

TICK_S = 5.0
TIMER_TICKS = 720
DELTA = 0.15
WEIGHTS = np.logspace(-2, 4, 16)
LAGS_S = (0, 60, 120)
REL_MARGIN, ABS_MARGIN = 0.10, 60.0
TAUS = np.round(np.arange(0.30, 0.901, 0.05), 2)
KS = (1, 2, 3, 4, 6)
DRIFTS, HS, MS = (0.05, 0.1, 0.2, 0.3), (0.5, 1, 2, 4, 8), (12, 60, 120)
OUT = ROOT / "evaluation" / "results" / "headroom_w11.json"


# ------------------------------------------------------------- episodes

def _episode(lat, cpu, windows):
    mitm, hold = MitMLatencySignature(), PathThreat()
    raw, held = [], []
    for la, c in zip(lat, cpu):
        s = mitm.update(la)["threat_score"] if c < LAYER2_CPU_GATE else None
        raw.append(s)
        held.append(hold.update(s))
    a = np.zeros(len(lat), dtype=bool)
    for start, end, _ in windows:
        a[start:end] = True
    return {"raw": raw, "held": np.array(held), "attack": a, "windows": windows}


def library_with_windows(seed=0, per_trace=12):
    """world_w11.build_library, same RNG call order, with windows kept."""
    rng = np.random.default_rng(seed)
    eps = []
    for path in W.TUNING_TRACES:
        lat, cpu = W.load_trace(path)
        eps.append(_episode(lat, cpu, []))
        for _ in range(per_trace):
            l2, wins = lat, []
            for _ in range(rng.integers(1, 3)):
                dur = int(np.exp(rng.uniform(np.log(6), np.log(240))))
                start = int(rng.integers(0, max(1, len(lat) - dur)))
                amp = rng.uniform(200.0, 1500.0)
                l2 = W.inject_relay(l2, start, dur, amp, rng)
                wins.append((start, min(len(lat), start + dur), float(amp)))
            eps.append(_episode(l2, cpu, wins))
    return eps


# -------------------------------------------------------------- costing

def exposure_s(d, a, lag):
    idx = np.maximum(0, np.arange(len(d)) - lag)
    return TICK_S * float(np.sum(a & (d[idx] == 0)))


def units(d):
    """Handshake units: connect, each switch, and the R4 timer (720 ticks
    since the last handshake), each 1 + DELTA at 1024."""
    u = 1.0 + DELTA * d[0]
    age = 0
    for t in range(1, len(d)):
        if d[t] != d[t - 1]:
            u += 1.0 + DELTA * d[t]
            age = 0
        else:
            age += 1
            if age >= TIMER_TICKS:
                u += 1.0 + DELTA * d[t]
                age = 0
    return u


def clairvoyant(a, lag, weights):
    """Exact minimum of exposure + w * units over all level sequences, for
    every w at once. State: level in force, ticks since last handshake."""
    n, G = len(a), TIMER_TICKS + 1
    w = weights[:, None]
    ages = np.arange(G)

    def exp_cost(s, x):
        if x == 1:
            return 0.0
        if s == 0:
            return TICK_S * float(a[: lag + 1].sum())
        t = s + lag
        return TICK_S * float(a[t]) if t < n else 0.0

    V = np.zeros((2, len(weights), G))
    g1 = np.minimum(ages + 1, G - 1)
    timer = (ages + 1) >= TIMER_TICKS
    nxt = np.where(timer, 0, g1)
    for s in range(n - 1, 0, -1):
        new = np.empty_like(V)
        for lvl in (0, 1):
            stay = exp_cost(s, lvl) + np.where(timer, w * (1 + DELTA * lvl), 0.0) + V[lvl][:, nxt]
            x = 1 - lvl
            move = exp_cost(s, x) + w * (1 + DELTA * x) + V[x][:, :1]
            new[lvl] = np.minimum(stay, move)
        V = new
    return np.minimum(exp_cost(0, 0) + weights * 1.0 + V[0][:, 0],
                      exp_cost(0, 1) + weights * (1 + DELTA) + V[1][:, 0])


# ------------------------------------------------------------- policies

def threshold_rule(held, tau, k):
    d = np.zeros(len(held), dtype=int)
    lvl, c = 0, 0
    for t, h in enumerate(held):
        c = c + 1 if ((h >= tau) if lvl == 0 else (h < tau)) else 0
        if c >= k:
            lvl, c = 1 - lvl, 0
        d[t] = lvl
    return d


def cusum_rule(raw, mu0, drift, h, m):
    d = np.zeros(len(raw), dtype=int)
    lvl, S, quiet = 0, 0.0, 0
    for t, x in enumerate(raw):
        if x is not None:
            if lvl == 0:
                S = max(0.0, S + x - mu0 - drift)
                if S >= h:
                    lvl, quiet = 1, 0
            else:
                quiet = quiet + 1 if x < mu0 + drift else 0
                if quiet >= m:
                    lvl, S = 0, 0.0
        d[t] = lvl
    return d


def main():
    eps = library_with_windows()
    lib_benign, lib_inj = W.build_library()
    ref = lib_benign[:1] + lib_inj[:12] + lib_benign[1:2] + lib_inj[12:24] + lib_benign[2:3] + lib_inj[24:36] + lib_benign[3:] + lib_inj[36:]
    assert all(np.allclose(e["held"], r) for e, r in zip(eps, ref)), "library mismatch with world_w11"

    hours = sum(len(e["attack"]) for e in eps) * TICK_S / 3600.0
    benign_scores = [x for e in eps if not e["windows"] for x in e["raw"] if x is not None]
    mu0 = float(np.mean(benign_scores))

    configs = {"static_768": [lambda e: np.zeros(len(e["attack"]), dtype=int)],
               "static_1024": [lambda e: np.ones(len(e["attack"]), dtype=int)],
               "threshold": [(lambda tau, k: (lambda e: threshold_rule(e["held"], tau, k)))(tau, k)
                             for tau, k in itertools.product(TAUS, KS)],
               "cusum": [(lambda dr, h, m: (lambda e: cusum_rule(e["raw"], mu0, dr, h, m)))(dr, h, m)
                         for dr, h, m in itertools.product(DRIFTS, HS, MS)]}
    labels = {"threshold": [f"tau={t},k={k}" for t, k in itertools.product(TAUS, KS)],
              "cusum": [f"drift={d},h={h},m={m}" for d, h, m in itertools.product(DRIFTS, HS, MS)]}

    decisions = {name: [[f(e) for e in eps] for f in fs] for name, fs in configs.items()}
    unit_tot = {name: [sum(units(d) for d in ds) for ds in per] for name, per in decisions.items()}

    out = {"hours": hours, "episodes": len(eps), "attack_episodes": sum(bool(e["windows"]) for e in eps),
           "attack_share_of_time": float(np.mean(np.concatenate([e["attack"] for e in eps]))),
           "mu0": mu0, "delta": DELTA, "weights": WEIGHTS.tolist(), "by_lag": {}}
    for lag_s in LAGS_S:
        lag = int(lag_s / TICK_S)
        exp_tot = {name: [sum(exposure_s(d, e["attack"], lag) for d, e in zip(ds, eps)) for ds in per]
                   for name, per in decisions.items()}
        clair = sum(clairvoyant(e["attack"], lag, WEIGHTS) for e in eps) / hours
        rows = []
        for i, w in enumerate(WEIGHTS):
            best = {}
            for name in decisions:
                J = [(x + w * u) / hours for x, u in zip(exp_tot[name], unit_tot[name])]
                j = int(np.argmin(J))
                best[name] = {"J": J[j], "config": labels.get(name, [name])[j] if name in labels else name,
                              "exposure_s_per_h": exp_tot[name][j] / hours, "units_per_h": unit_tot[name][j] / hours}
            j_rule = min(b["J"] for b in best.values())
            gap = j_rule - clair[i]
            rows.append({"w": float(w), "J_clairvoyant": float(clair[i]), "J_best_rule": j_rule,
                         "best_rule": min(best, key=lambda n: best[n]["J"]),
                         "gap_abs": float(gap), "gap_rel": float(gap / j_rule) if j_rule > 0 else 0.0,
                         "headroom": bool(j_rule > 0 and gap / j_rule >= REL_MARGIN and gap >= ABS_MARGIN),
                         "policies": best})
        hw = [r["w"] for r in rows if r["headroom"]]
        decade = bool(hw) and np.log10(max(hw)) - np.log10(min(hw)) >= 1.0 - 1e-9
        out["by_lag"][f"{lag_s}s"] = {"rows": rows, "headroom_weights": hw, "headroom_over_a_decade": bool(decade)}
    out["verdict_learned_policy_justified"] = out["by_lag"]["0s"]["headroom_over_a_decade"]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, indent=1))

    print(f"{out['episodes']} episodes, {hours:.1f} h, attack share of time {out['attack_share_of_time']:.3f}")
    for lag_s, blk in out["by_lag"].items():
        print(f"\nL = {lag_s}: headroom at w = {[round(x, 3) for x in blk['headroom_weights']]}")
        print("  w        J_clair   J_rule   gap%   best rule  [static768 / static1024 / threshold / cusum J]")
        for r in blk["rows"]:
            p = r["policies"]
            print(f"  {r['w']:<8.3g} {r['J_clairvoyant']:8.2f} {r['J_best_rule']:8.2f} {100 * r['gap_rel']:5.1f}%  "
                  f"{r['best_rule']:<11s} [{p['static_768']['J']:.1f} / {p['static_1024']['J']:.2f} / "
                  f"{p['threshold']['J']:.1f} / {p['cusum']['J']:.1f}]")
    print("\nverdict: learned KEM policy justified:", out["verdict_learned_policy_justified"])
    return out


if __name__ == "__main__":
    main()
