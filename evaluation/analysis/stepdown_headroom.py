# evaluation/analysis/stepdown_headroom.py
"""
Week 11 (Member 3): is there learnable headroom for an agent that decides
when to step down from ML-KEM-1024? Part 2 of
evaluation/PREREGISTRATION_stepdown_k2.md, frozen with it.

Inputs: Part 1's testbed handshakes (evaluation/raw/stepdown_k2/full/k2_events.jsonl),
and the step 3 trace library (relay windows and held PathThreat) via
headroom_w11.library_with_windows().

    venv/bin/python evaluation/analysis/stepdown_headroom.py [k2_events.jsonl]

Writes evaluation/results/stepdown_headroom.json.
"""
import itertools
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import headroom_w11 as H  # noqa: E402

TICK_S, EPOCH_S, TIMEOUT_S = 5.0, 10.0, 10.0
EPS = 0.001
WEIGHTS = np.logspace(-2, 3, 21)
REL_MARGIN, ABS_MARGIN = 0.10, 60.0
P_BH = (0.05, 0.2, 0.5)
P_ADV = (0.004, 0.033)
DETS, CLAMPS = (0, 1), (False, True)
N_SESS = 2000
KS = (1, 2, 3, 5)
TAUS = (0.05, 0.1, 0.2, 0.3, 0.5)
C1_KS = (0, 1, 2, 3, 5, None)
C1_WAITS = (0, 30, 60, 120, 300, 600, None)
INF = float("inf")
OUT = ROOT / "evaluation" / "results" / "stepdown_headroom.json"
DEFAULT_EVENTS = ROOT / "evaluation" / "raw" / "stepdown_k2" / "full" / "k2_events.jsonl"


# ---------------------------------------------------------------- inputs

def load_cells(path):
    """(path, det, clamp, level) -> list of (ok, seconds) from block B1."""
    cells = {}
    for line in open(path):
        e = json.loads(line)
        if e.get("ev") != "hs" or e.get("block") != "B1":
            continue
        k = (e["path"], int(e["det"]), bool(e["clamp"]), str(e["kem"]))
        cells.setdefault(k, []).append((bool(e["ok"]), float(e["dt"])))
    return cells


class World:
    """One setting: outcome model per class, from the measured cells."""

    def __init__(self, cells, det, clamp):
        self.cells, self.det, self.clamp = cells, det, clamp

    def attempt(self, rng, cls, adv, level):
        """-> (ok, seconds) for one handshake attempt."""
        if adv and level == "1024":           # the dropper blocks 1024 whatever the clamp
            return False, TIMEOUT_S
        path = {"ok": "none", "bh1024": "up"}[cls]
        obs = self.cells[(path, self.det, self.clamp, level)]
        ok, dt = obs[rng.integers(len(obs))]
        return ok, (dt if ok else max(dt, TIMEOUT_S))


def sessions(library, p_bh, p_adv, n, rng):
    relay = [e for e in library if e["windows"]]
    benign = [e for e in library if not e["windows"]]
    out = []
    for _ in range(n):
        if rng.random() < p_adv:
            adv = "evidence" if rng.random() < 0.5 else "silent"
            cls = "ok"   # the dropper blocks 1024; the network itself is fine
            ep = relay[rng.integers(len(relay))] if adv == "evidence" else benign[rng.integers(len(benign))]
        else:
            adv = None
            cls = "bh1024" if rng.random() < p_bh else "ok"
            ep = benign[rng.integers(len(benign))]
        flag_t = TICK_S * min(w[0] for w in ep["windows"]) if adv == "evidence" else INF
        out.append(dict(cls=cls, adv=adv, held=ep["held"], T=TICK_S * len(ep["held"]),
                        flag_t=flag_t, seed=int(rng.integers(1 << 31))))
    return out


# ------------------------------------------------------------ simulation

def run_schedule(world, s, decide):
    """Generic attempt/wait loop. decide(t, n1024_fail, n768_fail) ->
    '1024' | '768' | 'wait'. Returns (outage_s, exposure_s, benign768_s)."""
    rng = np.random.default_rng(s["seed"])
    t, f1024, f768, T = 0.0, 0, 0, s["T"]
    while t < T:
        a = decide(t, f1024, f768)
        if a == "wait":
            t += EPOCH_S
            continue
        ok, dt = world.attempt(rng, s["cls"], s["adv"], a)
        if ok:
            t_conn = min(T, t + dt)
            at768 = T - t_conn if a == "768" else 0.0
            return t_conn, (at768 if s["adv"] else 0.0), (0.0 if s["adv"] else at768)
        t += max(dt, EPOCH_S)
        f1024 += a == "1024"
        f768 += a == "768"
    return T, 0.0, 0.0


def held_at(s, t):
    return float(s["held"][min(len(s["held"]) - 1, int(t / TICK_S))])


def rule_never(s):
    return lambda t, f1, f7: "1024"


def rule_fallback(k):
    return lambda s: (lambda t, f1, f7: "1024" if f1 < k else "768")


def rule_guard(k, tau):
    def mk(s):
        def d(t, f1, f7):
            if f1 < k:
                return "1024"
            return "1024" if held_at(s, t) >= tau else "768"
        return d
    return mk


def c1_policy(k, wait, step_down_when_flagged):
    """Oracle flag at s['flag_t']; otherwise k 1024 attempts, wait up to
    `wait` s after the k-th failure, then 768."""
    def mk(s):
        state = {"t_k": None}

        def d(t, f1, f7):
            if t >= s["flag_t"]:
                return "768" if step_down_when_flagged else "wait"
            if k is None or f1 < k:
                return "1024"
            if state["t_k"] is None:
                state["t_k"] = t
            if wait is None or t - state["t_k"] < wait:
                return "wait"
            return "768"
        return d
    return mk


def c0_plans(world, s):
    """Clairvoyant's options given the true class and adversary: always
    1024, always 768, or fail closed. (outage, exposure, benign768) each."""
    plans = [run_schedule(world, s, lambda t, f1, f7, lvl=lvl: lvl) for lvl in ("1024", "768")]
    return plans + [(s["T"], 0.0, 0.0)]


def c0_cost(plans, w):
    return min(w * o + e + EPS * b for o, e, b in plans)


def evaluate(world, sess, mk):
    """Mean (outage, exposure, benign768) per session-hour."""
    o = e = b = 0.0
    hours = sum(s["T"] for s in sess) / 3600.0
    for s in sess:
        oo, ee, bb = run_schedule(world, s, mk(s))
        o, e, b = o + oo, e + ee, b + bb
    return np.array([o, e, b]) / hours


def cost(v, w):
    return w * v[0] + v[1] + EPS * v[2]


# ------------------------------------------------------------------ main

def main(events_path):
    cells = load_cells(events_path)
    library = H.library_with_windows()
    rng = np.random.default_rng(20261130)
    rules = {"never": lambda s: rule_never(s)}
    rules.update({f"fallback(k={k})": rule_fallback(k) for k in KS})
    rules.update({f"guard(k={k},tau={tau})": rule_guard(k, tau) for k in KS for tau in TAUS})
    results = []
    for p_bh, p_adv, det, clamp in itertools.product(P_BH, P_ADV, DETS, CLAMPS):
        world = World(cells, det, clamp)
        sess = sessions(library, p_bh, p_adv, N_SESS, rng)
        hours = sum(s["T"] for s in sess) / 3600.0
        rv = {name: evaluate(world, sess, mk) for name, mk in rules.items()}
        c0p = [c0_plans(world, s) for s in sess]
        c1v = {}
        for k, wait in itertools.product(C1_KS, C1_WAITS):
            if k is None and wait is not None:
                continue
            for flagged in (True, False):
                c1v[(k, wait, flagged)] = evaluate(world, sess, c1_policy(k, wait, flagged))
        row = dict(p_bh=p_bh, p_adv=p_adv, det=det, clamp=clamp,
                   n_adv=sum(s["adv"] is not None for s in sess),
                   n_bh=sum(s["cls"] == "bh1024" for s in sess), per_w=[])
        for w in WEIGHTS:
            best_rule = min(rv, key=lambda n: cost(rv[n], w))
            j_rule = cost(rv[best_rule], w)
            best_c1 = min(c1v, key=lambda k: cost(c1v[k], w))
            j_c1 = cost(c1v[best_c1], w)
            j_c0 = sum(c0_cost(p, w) for p in c0p) / hours
            gap = j_rule - j_c1
            row["per_w"].append(dict(
                w=float(w), best_rule=best_rule, J_rule=j_rule, J_C1=j_c1, J_C0=j_c0,
                C1_params=dict(k=best_c1[0], wait=best_c1[1], step_down_when_flagged=best_c1[2]),
                J_never=cost(rv["never"], w), gap_abs=gap, gap_rel=gap / j_c1 if j_c1 > 0 else (INF if gap > 0 else 0.0),
                headroom=bool(gap >= ABS_MARGIN and (j_c1 <= 0 or gap / j_c1 >= REL_MARGIN))))
        flags = [p["headroom"] for p in row["per_w"]]
        per_decade = int(round(len(WEIGHTS) / np.log10(WEIGHTS[-1] / WEIGHTS[0])))
        row["headroom_over_a_decade"] = any(all(flags[i:i + per_decade + 1])
                                            for i in range(len(flags) - per_decade))
        results.append(row)
        print(f"p_bh={p_bh} p_adv={p_adv} det={det} clamp={clamp}: "
              f"max gap {max(p['gap_abs'] for p in row['per_w']):.1f}, "
              f"decade headroom {row['headroom_over_a_decade']}", flush=True)
    verdict = any(r["headroom_over_a_decade"] for r in results)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(dict(events=str(events_path), learnable_headroom=verdict,
                                   settings=results), indent=1, default=str))
    print("LEARNABLE HEADROOM:", verdict)


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_EVENTS)
