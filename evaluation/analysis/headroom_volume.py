"""RL headroom for two candidate inputs: bytes since the last key change (B) and
time since WireGuard's last handshake (W). Protocol, decision rule and limits:
evaluation/PREREGISTRATION_headroom_volume.md. Ships nothing, trains nothing
that ships.

    python evaluation/analysis/headroom_volume.py [--quick] [--world N] [--out FILE.json]
"""
import argparse, copy, itertools, json, math, sys, time
from pathlib import Path

import numpy as np
from sklearn.ensemble import HistGradientBoostingRegressor

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from client.rl_agent import world_cryptoperiod as W  # noqa: E402

K, TICK, COOL, WG = W.HANDSHAKE_COST, W.TICK_S, W.REKEY_COOLDOWN_TICKS, W.WG_REKEY_TICKS
T = 2880                                    # 4 h
FIXED_MIN = (5, 7.5, 10, 12.5, 15, 20, 25, 30, 40, 50, 60)


# ---------------------------------------------------------------- episodes
def add_download(segs):
    """Copies of `segs` whose up_bps is upload + download. The recorded download
    is scaled by the variant's own upload scale (approximate)."""
    out = []
    for s in segs:
        stem = s.name.split("#")[0]
        path = next(p for p in W.TRAIN_TRACES if Path(p).stem == stem)
        _, tk = W._load(path)
        up = np.array([float(t["upload_bytes_per_sec"]) for t in tk])
        dn = np.array([float(t["download_bytes_per_sec"]) for t in tk])
        scale = float(np.clip(np.median(s.up_bps[up > 0] / up[up > 0]), 0.25, 20.0))
        c = copy.copy(s)
        c.up_bps = s.up_bps + dn * scale
        out.append(c)
    return out


class Episodes:
    """n episodes drawn exactly as W.evaluate draws them, as (n, T) arrays."""

    def __init__(self, segs, n, seed, v_ref=W.V_REF, download=False, both=False):
        cols = {k: [] for k in ("cpu", "ram", "lat", "up", "conn", "threat", "relay", "bad", "fail")}
        phase, vol = [], []
        vsegs = add_download(segs) if download else segs
        for e in range(n):
            env = W.CryptoperiodEnv(segs, episode_len=T, start_levels=(0, 0, 1), mid_session_share=0.0)
            env.reset(seed=seed + e)
            for k, a in dict(cpu=env.cpu, ram=env.ram, lat=env.lat, up=env.up, conn=env.conn,
                             threat=env.threat, relay=env.relay, bad=env.unreachable, fail=env.fail_draw).items():
                cols[k].append(a[:T])
            phase.append(env.wg_phase)
            if both:
                vol.append(env.up[:T] + env.down[:T])
            if download:
                e2 = W.CryptoperiodEnv(vsegs, episode_len=T, start_levels=(0, 0, 1), mid_session_share=0.0)
                e2.reset(seed=seed + e)
                vol.append(e2.up[:T])
        for k, v in cols.items():
            setattr(self, k, np.array(v))
        self.vol = np.array(vol) if vol else self.up
        self.n, self.phase = n, np.array(phase)
        self.lam = 2 * K / ((1 + W.IDLE_UPLOAD / v_ref) * W.AGE_CAP_S ** 2)
        self.a = (1 + self.vol / v_ref) * TICK                       # exposure per tick
        self.h = (1 + 2 * self.conn) * (1 + (W.RELAY_HAZARD - 1) * self.relay)
        self.c = self.lam * self.h * TICK                            # holding cost per unit exposure
        self.ok = self.fail >= np.where(self.bad, W.P_FAIL_UNREACHABLE, W.P_FAIL)
        self.upn = np.minimum(self.up / W.UPLOAD_CAP_BPS, 1.0)
        self.v_ref = v_ref
        cs = np.concatenate([np.zeros((n, 1)), np.cumsum(self.vol, 1)], 1)
        self.cumA = np.concatenate([np.zeros((n, 1)), np.cumsum(self.a, 1)], 1)
        t = np.arange(T)
        self.avg = [(cs[:, t + 1] - cs[:, np.maximum(t + 1 - w, 0)]) / np.minimum(w, t + 1) for w in (12, 60, 180)]


# ---------------------------------------------------------------- features
SETS = {"today": "", "+B": "B", "+W": "W", "+B+W": "BW", "generous": "BWH"}


def features(E, e, t, age, x, kind):
    f = [E.cpu[e, t], E.ram[e, t], E.lat[e, t], E.upn[e, t], E.conn[e, t],
         np.minimum(age * TICK / W.AGE_CAP_S, 1), E.threat[e, t]]
    if "B" in kind:
        f.append(np.log1p(np.maximum(x - age * TICK, 0) * E.v_ref))  # bytes since the last change
    if "W" in kind:
        f.append(((t - E.phase[e]) % WG) / WG)
    if "H" in kind:
        f += [np.log1p(a[e, t]) for a in E.avg]
    return np.stack(f, 1).astype(np.float32)


# ---------------------------------------------------------------- simulator
def simulate(E, policy, fixed):
    """Cost per hour per episode. policy(E, e, t, age, x_since) -> bool array.
    fixed=True: traffic before adoption stays charged to the old key only."""
    n = E.n
    e = np.arange(n)
    age, xs, xp = np.zeros(n), np.zeros(n), np.zeros(n)
    pend, last = np.zeros(n, bool), np.full(n, -COOL)
    cost, att, worst = np.full(n, float(K)), np.zeros(n), 0.0
    for t in range(T):
        tt = np.full(n, t)
        rot = (t - last >= COOL) & policy(E, e, tt, age, xs)
        last = np.where(rot, t, last)
        cost += K * rot
        att += rot
        good = rot & E.ok[:, t]
        age, xs, pend = np.where(good, 0, age), np.where(good, 0, xs), pend | good
        worst = max(worst, age.max() * TICK)
        xp, xs = xp + E.a[:, t], xs + E.a[:, t]
        cost += E.c[:, t] * xp
        ad = pend & ((t - E.phase) % WG == 0)
        xp = np.where(ad, 0.0 if fixed else xs, xp)
        pend &= ~ad
        age = age + 1
    h = T * TICK / 3600
    return dict(cost=cost / h, rot=float(att.mean() / h), worst_min=worst / 60)


def clairvoyant(E, fixed):
    """Exact DP over adoption points with the whole episode known."""
    out = []
    for i in range(E.n):
        c, A = E.c[i], E.cumA[i]
        P0 = np.concatenate([[0], np.cumsum(c)])
        P1 = np.concatenate([[0], np.cumsum(c * A[1:])])
        nodes = [(-1, 0.0)]
        for w in range(E.phase[i], T, WG):
            for r in range(w, max(-1, w - COOL), -1):
                if E.ok[i, r]:
                    nodes.append((w, A[w + 1] if fixed else A[r]))
                    break
        w_ = np.array([x[0] for x in nodes])
        b_ = np.array([x[1] for x in nodes])
        best = np.full(len(nodes), np.inf)
        best[0] = K
        hold = lambda s, en, b: (P1[en + 1] - P1[s]) - b * (P0[en + 1] - P0[s])  # noqa: E731
        for j in range(1, len(nodes)):
            p = np.arange(j)
            best[j] = (best[p] + hold(w_[p] + 1, w_[j], b_[p])).min() + K
        out.append((best + hold(w_ + 1, T - 1, b_)).min())
    return np.array(out) / (T * TICK / 3600)


# ---------------------------------------------------------------- rules
def r_fixed(m):
    return lambda E, e, t, age, x: age * TICK >= 60 * m


def r_net(ms):
    return lambda E, e, t, age, x: age * TICK >= 60 * np.array(ms)[(2 * E.conn[e, t]).round().astype(int)]


def r_sqrt(c):
    def f(E, e, t, age, x):
        h = (1 + 2 * E.conn[e, t]) * (1 + (W.RELAY_HAZARD - 1) * E.threat[e, t])
        return age * TICK >= c * np.sqrt(2 * K / (E.lam * h * (1 + E.upn[e, t] * W.UPLOAD_CAP_BPS / E.v_ref)))
    return f


def r_vol(th, al, ka, late=WG):
    """Exposure since the last change >= th, lowered by network type and THREAT."""
    def f(E, e, t, age, x):
        lim = th * (1 + 2 * E.conn[e, t]) ** -al / (1 + ka * (E.threat[e, t] >= 0.5))
        return (x >= lim) & ((E.phase[e] - t) % WG <= late)
    return f


def tune_rules(E, fixed):
    cost = lambda p: simulate(E, p, fixed)["cost"].mean()  # noqa: E731
    best = lambda d: min(d.items(), key=lambda kv: kv[1])  # noqa: E731
    fx = {m: cost(r_fixed(m)) for m in FIXED_MIN}
    m0 = best(fx)[0]
    net = [m0] * 3
    for _ in range(2):
        for i in range(3):
            net[i] = best({m: cost(r_net(net[:i] + [m] + net[i + 1:])) for m in FIXED_MIN})[0]
    sq = best({c: cost(r_sqrt(c)) for c in (.5, .75, 1, 1.5, 2, 3)})[0]
    r0 = {f"fixed {m0} min": r_fixed(m0), f"per-network {net}": r_net(net), f"square-root x{sq}": r_sqrt(sq)}
    r0c = {k: cost(p) for k, p in r0.items()}
    base = float(np.median(E.a.mean(1))) / TICK                      # typical exposure per second
    grid = {(th, al, ka): cost(r_vol(th, al, ka)) for th, al, ka in itertools.product(
        [base * 60 * m for m in (2, 4, 6, 8, 11, 15, 20, 28, 40)], (0, .5, 1), (0, .5, 1.5, 3))}
    v = best(grid)[0]
    fine = {(v[0] * s, v[1], v[2]): cost(r_vol(v[0] * s, v[1], v[2])) for s in (.75, .85, .93, 1, 1.08, 1.17, 1.3)}
    v = best(fine)[0]
    late = {(v[0] * s, v[1], v[2], l): cost(r_vol(v[0] * s, v[1], v[2], l))
            for s in (.7, .8, .9, 1) for l in (2, 5, 8, 12)}
    vw = best(late)[0]
    return r0, r0c, v, best(fine)[1], vw, best(late)[1]


# ---------------------------------------------------------------- learner
def rollout(E, s, policy, fixed, rotate_now, horizon=240, wait=6):
    e, t0 = s["e"], s["t"]
    age, xs, xp, pend, last = (s[k].copy() for k in ("age", "xs", "xp", "pend", "last"))
    cost = np.zeros(len(e))
    for j in range(horizon):
        t = t0 + j
        if j == 0 and rotate_now:
            rot = np.ones(len(e), bool)
        elif j < wait and not rotate_now:
            rot = np.zeros(len(e), bool)
        else:
            rot = (t - last >= COOL) & policy(E, e, t, age, xs)
        last = np.where(rot, t, last)
        cost += K * rot
        good = rot & E.ok[e, t]
        age, xs, pend = np.where(good, 0, age), np.where(good, 0, xs), pend | good
        xp, xs = xp + E.a[e, t], xs + E.a[e, t]
        cost += E.c[e, t] * xp
        ad = pend & ((t - E.phase[e]) % WG == 0)
        xp = np.where(ad, 0.0 if fixed else xs, xp)
        pend &= ~ad
        age = age + 1
    # what the leftover exposure will still cost: relative value of the renewal problem
    t = t0 + horizon
    hi = np.minimum(t + 120, T)
    rate = (E.cumA[e, hi] - E.cumA[e, t]) / np.maximum(hi - t, 1)
    u = np.minimum(np.where(pend, xs, xp) / np.sqrt(2 * K * rate / E.c[e, np.minimum(t, T - 1)]), 1)
    return cost + K * (2 * u - u * u)


def sample_states(E, n, rng, fixed, horizon=240):
    e = rng.integers(E.n, size=n)
    t = rng.integers(0, T - horizon - 1, size=n)
    age = np.minimum(np.exp(rng.uniform(math.log(12), math.log(600), n)).astype(int), t)
    r = t - age                                                     # last agreed key
    adopt = r + (E.phase[e] - r) % WG
    pend = (adopt >= t) & (r > 0)
    r2 = np.maximum(r - rng.integers(60, 240, n), 0)                # the key before it
    xs = E.cumA[e, t] - E.cumA[e, r]
    start = np.where(pend, r2, np.where(r > 0, np.minimum(adopt + 1, t) if fixed else r, 0))
    return dict(e=e, t=t, age=age.astype(float), xs=xs, xp=E.cumA[e, t] - E.cumA[e, start], pend=pend, last=r)


def learn(EL, EV, kind, start, fixed, n, iters, seed=0):
    rng = np.random.default_rng(seed)
    policy, hist, models = start, [], []
    for it in range(iters):
        s = sample_states(EL, n, rng, fixed)
        d = rollout(EL, s, policy, fixed, True) - rollout(EL, s, policy, fixed, False)
        m = HistGradientBoostingRegressor(max_iter=150, learning_rate=0.07, max_leaf_nodes=31,
                                          min_samples_leaf=100, l2_regularization=1.0, random_state=it)
        m.fit(features(EL, s["e"], s["t"], s["age"], s["xs"], kind), np.clip(d, -5, 5))
        policy = (lambda m: lambda E, e, t, age, x: m.predict(features(E, e, t, age, x, kind)) < 0)(m)
        hist.append(float(simulate(EV, policy, fixed)["cost"].mean()))
        models.append(policy)
    i = int(np.argmin(hist))
    return models[i], hist


# ---------------------------------------------------------------- report
def ci(a, b, n=10_000):
    """Saving of a against b in % of b, paired over episodes."""
    i = np.random.default_rng(0).integers(len(a), size=(n, len(a)))
    s = 100 * (1 - a[i].mean(1) / b[i].mean(1))
    return [round(float(x), 2) for x in (100 * (1 - a.mean() / b.mean()), *np.percentile(s, [2.5, 97.5]))]


def validate(segs):
    p = W.fixed_interval(600)
    err = 0.0
    for acc, new in (("week12", False), ("corrected", True)):
        ref = W.evaluate(p, segs, 10, T, 777, accounting=acc)["cost_per_h_each"]
        mine = simulate(Episodes(segs, 10, 777, both=new), r_fixed(10), new)["cost"]
        cl = W.evaluate("clairvoyant", segs, 3, T, 777, accounting=acc)["cost_per_h_each"]
        clm = clairvoyant(Episodes(segs, 3, 777, both=new), new)
        err = max(err, np.abs(ref - mine).max(), np.abs(np.array(cl) - clm).max())
    print(f"validity check: max |difference| from world_cryptoperiod = {err:.2e}", flush=True)
    assert err < 1e-6
    return float(err)


def world(train, test, fixed, v_ref, download, a, sets, both=False):
    kw = dict(v_ref=v_ref, download=download, both=both)
    EL, EV, ET = (Episodes(train, a.learn, 100_000, **kw), Episodes(train, a.tune, 200_000, **kw),
                  Episodes(test, a.test, 300_000, **kw))
    r0, r0c, v, _, vw, _ = tune_rules(EV, fixed)
    R = {k: simulate(ET, p, fixed) for k, p in r0.items()}
    b0 = min(r0c, key=r0c.get)                                      # chosen on tuning
    R["volume rule"], R["volume rule, late"] = simulate(ET, r_vol(*v), fixed), simulate(ET, r_vol(*vw), fixed)
    rec = dict(best_R0=b0, volume_rule=[float(x) for x in v], late_rule=[float(x) for x in vw], iterates={})
    for s in sets:
        kind = SETS[s]
        p, hist = learn(EL, EV, kind, r_vol(*v) if "B" in kind else r0[b0], fixed, a.states, a.iters)
        R[f"learner {s}"] = simulate(ET, p, fixed)
        rec["iterates"][s] = hist
    cv = clairvoyant(ET, fixed)
    rec["cost_per_h"] = {k: round(float(r["cost"].mean()), 3) for k, r in R.items()} | {"clairvoyant": round(float(cv.mean()), 3)}
    rec["rotations_per_h"] = {k: round(r["rot"], 2) for k, r in R.items()}
    base = R[b0]["cost"]
    rec["saving_vs_best_R0_pct"] = {k: ci(r["cost"], base) for k, r in R.items() if k != b0} | {"clairvoyant": ci(cv, base)}
    vb = min(("volume rule", "volume rule, late"), key=lambda k: R[k]["cost"].mean())
    rec["each"] = {k: [round(float(x), 4) for x in r["cost"]] for k, r in R.items()}
    rec["best_volume_rule"] = vb
    rec["learner_saving_vs_best_volume_rule_pct"] = {k: ci(r["cost"], R[vb]["cost"]) for k, r in R.items() if k.startswith("learner")}
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--world", type=int, help="run only this world (0-4), e.g. in parallel")
    ap.add_argument("--loro", type=int, help="post-hoc check: test on training recording N (0, 1 or 3), learn and tune on the others")
    ap.add_argument("--v2", type=int, help="PREREGISTRATION_headroom_volume.md section 9: 0 main, 1 V_REF 5, 2 V_REF 125, 3-5 unseen recording")
    a = ap.parse_args()
    a.learn, a.tune, a.test, a.states, a.iters = (30, 20, 20, 4000, 2) if a.quick else (200, 100, 200, 40_000, 5)
    nv = 6 if a.quick else 40
    t0 = time.time()
    train = W.build_segments(W.TRAIN_TRACES, nv, seed=1)
    test = W.build_segments(W.TRAIN_TRACES, nv, seed=3)
    out = dict(validity_error=validate(train), worlds={})
    if a.v2 is not None:
        k = a.v2
        v = {1: 5_000.0, 2: 125_000.0}.get(k, 25_000.0)
        name = f"v2 all recordings, V_REF {v / 1e3:g} KB/s"
        if k >= 3:
            left = W.TRAIN_TRACES[(0, 1, 3)[k - 3]]
            name = f"v2 unseen {Path(left).stem}"
            train = W.build_segments(tuple(p for p in W.TRAIN_TRACES if p != left), nv, seed=1)
            test = W.build_segments((left,), nv, seed=3)
        out["worlds"][name] = r = world(train, test, True, v, False, a, ["today", "+B", "+B+W"], both=True)
        print(f"\n== {name}  [{time.time() - t0:.0f} s]\n" + json.dumps({x: y for x, y in r.items() if x != "each"}, indent=1), flush=True)
        if a.out:
            Path(a.out).write_text(json.dumps(out, indent=1))
        return
    if a.loro is not None:
        # Added after three sensitivity worlds were seen (deviation 2). Every episode
        # above replays the same four recordings, so a learner could recognise one.
        left = W.TRAIN_TRACES[a.loro]
        rest = tuple(p for p in W.TRAIN_TRACES if p != left)
        name = f"corrected, tested on unseen recording {Path(left).stem}"
        out["worlds"][name] = r = world(W.build_segments(rest, nv, seed=1), W.build_segments((left,), nv, seed=3),
                                        True, 25_000., False, a, ["today", "+B", "+B+W"])
        print(f"\n== {name}\n" + json.dumps(r, indent=1), flush=True)
        if a.out:
            Path(a.out).write_text(json.dumps(out, indent=1))
        return
    runs = [("corrected (primary)", True, 25_000., False, list(SETS)),
            ("as written in Week 12", False, 25_000., False, list(SETS)),
            ("corrected, V_REF 5 KB/s", True, 5_000., False, ["+B+W"]),
            ("corrected, V_REF 125 KB/s", True, 125_000., False, ["+B+W"]),
            ("corrected, upload + download", True, 25_000., True, ["today", "+B", "+B+W"])]
    for name, fixed, v, dl, sets in runs if a.world is None else [runs[a.world]]:
        out["worlds"][name] = r = world(train, test, fixed, v, dl, a, sets)
        print(f"\n== {name}  [{time.time() - t0:.0f} s]\n" + json.dumps(r, indent=1), flush=True)
        if a.out:
            Path(a.out).write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
