#!/usr/bin/env python3
"""What the preset rules would see if the app read the TCP table more often.
Subsamples the 0.25 s snapshots. python evaluation/lab/score_poll.py"""
import collections, json
from pathlib import Path
import numpy as np
ROOT = Path(__file__).resolve().parents[2]; RAW = ROOT / "evaluation/raw/scan_poll"
STEPS = {"5 s (today)": 20, "2.5 s": 10, "1 s": 4, "0.5 s": 2, "0.25 s": 1}
def replay(snaps, k, phase, start):
    """First time each rule fires, and the peak counts, rules checked every look."""
    first, last, peak, hit = {}, {}, [0, 0], {}
    prev = set(snaps[0][2])
    for t, _, s in snaps[1 + phase::k]:
        for c, st in s.items():
            if c not in prev and c not in first: first[c] = t
            if c in first: last[c] = st
        win = [c for c, a in first.items() if a > t - 60]
        rem = [c.split(">")[1].split(":") for c in win]
        failed = sum(last[c] == "02" and c not in s for c in win)
        ports, hosts = len({r[1] for r in rem}), len({r[0] for r in rem}); peak = [max(peak[0], ports), max(peak[1], hosts)]
        if ports >= 25: hit.setdefault("P", t - start)
        if hosts >= 30 and failed >= .5 * len(win): hit.setdefault("H", t - start)
    return peak, min(hit.values(), default=None)
res = collections.defaultdict(lambda: collections.defaultdict(list)); cost = []
for p in sorted(RAW.glob("truth*.jsonl")):
    S = [json.loads(x) for x in open(RAW / p.name.replace("truth", "poll"))]; cost += [x[1] for x in S]
    for e in map(json.loads, open(p)):
        if e["rc"] != 0: print("left out", p.stem, e); continue
        part = [x for x in S if e["start"] - 1 <= x[0] <= e["end"] + 5]
        for n, k in STEPS.items():
            # several starting offsets of the slow look, averaged within a run
            rr = [replay(part, k, ph, e["start"]) for ph in sorted({int(q * k) for q in (0, .2, .4, .6, .8)})]
            res[e["event"]][n].append((np.mean([r[1] is not None for r in rr]), np.mean([r[0][0] for r in rr]), np.mean([r[0][1] for r in rr])))
out = {}
for e in sorted(res):
    print("\n" + e); out[e] = {}
    for n, v in res[e].items():
        a = np.array(v); out[e][n] = dict(runs=len(v), caught=round(a[:, 0].mean(), 2), ports=round(a[:, 1].mean(), 1), hosts=round(a[:, 2].mean(), 1))
        print(f"   {n:12s} P or H catches {100 * a[:, 0].mean():3.0f}% of {len(v)}   ports {a[:, 1].mean():5.1f}  hosts {a[:, 2].mean():5.1f}")
print("table read cost ms, median/max:", np.median(cost), max(cost))
json.dump(out, open(ROOT / "evaluation/results/scan_poll.json", "w"), indent=1)
