#!/usr/bin/env python3
"""Score the detector itself (its own THREAT, rule built in) on the ten labs in
raw/scan_rule. python evaluation/lab/score_rule.py [raw dir]"""
import collections, json, sys
from pathlib import Path
import numpy as np
ROOT = Path(__file__).resolve().parents[2]
RAW = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "evaluation/raw/scan_rule"
res, gap, gap_h, src = collections.defaultdict(list), 0, 0.0, collections.Counter()
for p in sorted(RAW.glob("truth*.jsonl")):
    t = [r for r in map(json.loads, open(RAW / p.name.replace("truth", "detector"))) if r.get("kind") == "tick"]
    ts = np.array([int(r["t_unix_ms"]) / 1e3 for r in t]); th = np.array([r["threat"] for r in t]); busy = np.zeros(len(t), bool)
    for e in map(json.loads, open(p)):
        busy |= (ts > e["start"]) & (ts <= e["end"] + 75)
        m = (ts > e["start"]) & (ts <= e["end"] + 15)
        if e["rc"] != 0 or not m.any():
            print("left out:", p.stem, e); continue
        on = np.flatnonzero(m & (th >= .5)); src.update(t[i]["threat_source"] for i in on)
        clear = np.flatnonzero((ts > e["end"]) & (th < .5))
        res[e["event"]].append(dict(
            delay=round(float(ts[on[0]] - e["start"]), 1) if len(on) else None,
            by_scan_rule=bool(len(on)) and any(t[i]["threat_source"] == "port_scan" for i in on),
            clears_after=round(float(ts[clear[0]] - e["end"]), 1) if len(on) and len(clear) else None,
            **{k: max(int(t[i][k]) for i in np.flatnonzero(m)) for k in ("distinct_ports_60s", "distinct_hosts_60s", "new_60s", "failed_60s")}))
    gap_h += (~busy).sum() / 720; gap += int((th[~busy] >= .5).sum())
for e in sorted(res):
    v = res[e]; d = [x["delay"] for x in v if x["delay"] is not None]; c = [x["clears_after"] for x in v if x["clears_after"] is not None]
    pk = " ".join(f"{k.split('_60s')[0]} {min(x[k] for x in v)}-{max(x[k] for x in v)}" for k in ("distinct_ports_60s", "distinct_hosts_60s", "new_60s", "failed_60s"))
    print(f"{e:46s}{len(d)}/{len(v)}  by scan rule {sum(x['by_scan_rule'] for x in v)}" + (f"  after {np.median(d):.0f} s, clears {np.median(c):.0f} s later" if d else "") + f"\n      {pk}")
print(f"quiet {gap_h:.2f} h, ticks flagged {gap}; credited to {dict(src)}")
json.dump(dict(events=res, quiet_hours=round(gap_h, 2), quiet_ticks_flagged=gap), open(ROOT / "evaluation/results/scan_rule.json", "w"), indent=1)
