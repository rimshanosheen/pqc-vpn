#!/usr/bin/env python3
"""Score the scans against the limits in SCAN_LIMITS_PRESET.md.
python evaluation/lab/score_scans.py"""
import collections, json
from pathlib import Path
import numpy as np
ROOT = Path(__file__).resolve().parents[2]; RAW = ROOT / "evaluation/raw/scan_counts"
def roll(x, n=12):
    c = np.concatenate([[0], np.cumsum(x)]); i = np.arange(1, len(x) + 1); return c[i] - c[np.maximum(i - n, 0)]
def cols(t):
    g = lambda k: np.array([float(r.get(k) or 0) for r in t])  # noqa: E731
    return dict(ports=g("distinct_ports_60s"), hosts=g("distinct_hosts_60s"), new=roll(g("new_connections")),
                failed=roll(g("failed_connections")), threat=g("threat"))
RULES = {
    "current detector": lambda c: c["threat"] >= .5,
    "P: 25 ports": lambda c: c["ports"] >= 25,
    "H: 30 hosts, half failed": lambda c: (c["hosts"] >= 30) & (c["failed"] >= .5 * c["new"]),
    "P or H": lambda c: RULES["P: 25 ports"](c) | RULES["H: 30 hosts, half failed"](c),
    "F: 30 failed (old)": lambda c: c["failed"] >= 30,
}
hit = collections.defaultdict(lambda: collections.defaultdict(list)); peak = collections.defaultdict(list)
gap, gap_h = collections.Counter(), 0.0
for p in sorted(RAW.glob("truth*.jsonl")):
    t = [r for r in map(json.loads, open(RAW / p.name.replace("truth", "detector"))) if r.get("kind") == "tick"]
    ts = np.array([int(r["t_unix_ms"]) / 1e3 for r in t]); c = cols(t); busy = np.zeros(len(t), bool)
    for e in map(json.loads, open(p)):
        busy |= (ts > e["start"]) & (ts <= e["end"] + 75)          # 75 s: the window has emptied
        m = (ts > e["start"]) & (ts <= e["end"] + 15)
        if e["rc"] != 0 or not m.any():
            print("left out:", p.stem, e["event"], e["rc"]); continue
        peak[e["event"]].append([int(c[k][m].max()) for k in ("ports", "hosts", "new", "failed")])
        for n, f in RULES.items():
            on = f(c) & m; hit[e["event"]][n].append(float(ts[on][0] - e["start"]) if on.any() else None)
    gap_h += (~busy).sum() / 720
    for n, f in RULES.items():
        gap[n] += int((f(c) & ~busy).sum())
out = dict(events={}, quiet_hours=round(gap_h, 2), quiet_ticks_flagged=dict(gap))
for e in sorted(hit):
    a = np.array(peak[e]); print(f"\n{e}\n   peak in 60 s, min-max: " + ", ".join(f"{k} {a[:, i].min()}-{a[:, i].max()}" for i, k in enumerate(("ports", "hosts", "new", "failed"))))
    out["events"][e] = dict(peaks=peak[e], rules={})
    for n, d in hit[e].items():
        ok = [x for x in d if x is not None]; med = round(float(np.median(ok)), 1) if ok else None
        out["events"][e]["rules"][n] = dict(caught=len(ok), of=len(d), median_delay_s=med)
        print(f"   {n:28s}{len(ok)}/{len(d)}  {med or ''}")
print("\nquiet", out["quiet_hours"], "h, ticks flagged", dict(gap))
json.dump(out, open(ROOT / "evaluation/results/scan_counts.json", "w"), indent=1)
