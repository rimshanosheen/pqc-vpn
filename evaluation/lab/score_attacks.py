#!/usr/bin/env python3
"""Score the lab attacks: current detector, longer-window candidates, and the
Isolation Forest on real packets.   python evaluation/lab/score_attacks.py

Candidates are prototypes computed from the recordings; the detector itself is
not changed. Benign false alarms come from all earlier real-use recordings
(development data, ~2.8 h, no tunnel) and from the quiet gaps in the lab."""
import collections, glob, json, struct, sys
from pathlib import Path
import numpy as np
ROOT = Path(__file__).resolve().parents[2]; sys.path[:0] = [str(ROOT), str(ROOT / "evaluation/analysis")]
import attribute_threat as A  # noqa: E402
from client.rl_agent import anomaly_detector as D  # noqa: E402
RAW = ROOT / "evaluation/raw/lab_attacks"
SLACK = 15.0                      # seconds after an event ends that still count

def ticks(path):
    return [r for r in map(json.loads, open(path)) if r.get("kind") == "tick"]
def col(t, k):
    return np.array([float(r.get(k) or 0) for r in t])
def roll(x, n):
    c = np.concatenate([[0], np.cumsum(x)]); i = np.arange(1, len(x) + 1)
    return c[i] - c[np.maximum(i - n, 0)]
def cusum(x, k, h):
    s, out = 0.0, []
    for v in x:
        s = max(0.0, s + v - k); out.append(s >= h)
        s = min(s, 2 * h)
    return np.array(out)

RULES = {   # name -> tick list -> bool per tick
    "current detector (THREAT >= 0.5)": lambda t: col(t, "threat") >= 0.5,
    "scan: 15 failed connections in 60 s": lambda t: roll(col(t, "failed_connections"), 12) >= 15,
    "scan: 30 failed connections in 60 s": lambda t: roll(col(t, "failed_connections"), 12) >= 30,
    "scan: CUSUM on failures (k=1, h=12)": lambda t: cusum(col(t, "failed_connections"), 1, 12),
    "upload notice: 12 MB in 60 s": lambda t: roll(col(t, "upload_bytes_per_sec") * 5e-6, 12) >= 12,
    "upload notice: 20 MB in 120 s or 30 MB in 300 s": lambda t: (roll(col(t, "upload_bytes_per_sec") * 5e-6, 24) >= 20) | (roll(col(t, "upload_bytes_per_sec") * 5e-6, 60) >= 30),
    "upload notice: CUSUM on MB (k=0.5, h=12)": lambda t: cusum(col(t, "upload_bytes_per_sec") * 5e-6, .5, 12),
}

def packets(path):
    """(time, size, outbound) from a raw-IP pcap."""
    b = open(path, "rb").read(); pos = 24; out = []
    while pos + 16 <= len(b):
        s, u, cap, size = struct.unpack("<IIII", b[pos:pos + 16]); p = b[pos + 16:pos + 16 + cap]; pos += 16 + cap
        if len(p) >= 20 and p[0] >> 4 == 4:
            out.append((s + u / 1e6, size, p[12:14] == b"\x0a\x08"))
    return out

def features(path, t):
    """Layer 3 feature rows per tick (nan = too few packets)."""
    by = collections.defaultdict(list)
    ts = np.array([int(r["t_unix_ms"]) / 1e3 for r in t])
    for p in packets(path):
        by[int(np.searchsorted(ts, p[0]))].append(p)
    X = np.full((len(t), len(D.LAYER3_FEATURES)), np.nan)
    for i, ps in by.items():
        f = D.tick_features([p[1] for p in ps], [p[0] for p in ps], [p[2] for p in ps]) if i < len(t) else None
        if f:
            X[i] = [f[n] for n in D.LAYER3_FEATURES]
    return X

def forest_flags(X, model, threshold):
    ok = ~np.isnan(X[:, 0]); out = np.zeros(len(X), bool)
    out[ok] = -model.score_samples(X[ok]) >= threshold
    return out

def edges(f):
    return int((f & ~np.concatenate([[False], f[:-1]])).sum())

# What each run must have moved to count as having happened (MB up, MB down).
NEED = {"U1": (50, 0), "U2": (20, 0), "U3": (90, 40), "B1": (140, 0), "B2": (18, 18), "B3": (0, 140)}

labs = sorted(p.stem[len("truth"):] for p in RAW.glob("truth*.jsonl"))
hits = collections.defaultdict(lambda: collections.defaultdict(list)); src = collections.defaultdict(collections.Counter)
gap_alarm, gap_h, seen, dropped = collections.Counter(), 0.0, collections.defaultdict(list), []
DATA = {}
for k in labs:
    t = ticks(RAW / f"detector{k}.jsonl"); ts = np.array([int(r["t_unix_ms"]) / 1e3 for r in t])
    ev = [json.loads(x) for x in open(RAW / f"truth{k}.jsonl")]
    busy = np.zeros(len(t), bool); attack = busy.copy()
    for e in ev:
        m = (ts > e["start"]) & (ts <= e["end"] + SLACK); busy |= m
        if not e["event"].startswith("B"): attack |= m
    DATA[k] = (t, ts, ev, busy, attack, features(RAW / f"tun{k}.pcap", t))
shipped = D.IsolationForestLayer()
from sklearn.ensemble import IsolationForest  # noqa: E402
for k in labs:
    t, ts, ev, busy, attack, X = DATA[k]
    # best case for the forest: retrained on the other labs' benign ticks, same network
    B = np.vstack([d[5][~d[4] & ~np.isnan(d[5][:, 0])] for j, d in DATA.items() if j != k])
    m = IsolationForest(n_estimators=100, random_state=0).fit(B)
    pkt = {"Isolation Forest as shipped": forest_flags(X, shipped.model, shipped.score_threshold),
           "Isolation Forest retrained in the lab": forest_flags(X, m, np.quantile(-m.score_samples(B), .995))}
    for e in ev:
        a = np.searchsorted(ts, e["start"]); z = np.searchsorted(ts, max(e["end"], e["start"] + 5) + SLACK, side="right")
        part = t[a:z]                                     # rules start fresh at the event: no leftovers
        up, dn = col(part, "upload_bytes_per_sec").sum() * 5e-6, col(part, "download_bytes_per_sec").sum() * 5e-6
        need = NEED.get(e["event"][:2], (0, 0))
        if up < need[0] or dn < need[1]:
            dropped.append(f"lab {k}: {e['event']} (moved {up:.0f} MB up, {dn:.0f} MB down)"); continue
        seen[e["event"]].append((int(col(part, "new_connections").sum()), int(col(part, "failed_connections").sum()), int(col(part, "distinct_ports").max()), round(up), round(dn)))
        fl = {n: f(part) for n, f in RULES.items()} | {n: f[a:z] for n, f in pkt.items()}
        for n, f in fl.items():
            hits[e["event"]][n].append(float(ts[a:z][f][0] - e["start"]) if f.any() else None)
        for r in part:
            if r["threat"] >= .5: src[e["event"]][r["threat_source"]] += 1
    gap_h += (~busy).sum() * 5 / 3600
    # quiet time: alarms that begin there, with event ticks blanked
    quiet = [r if not b else {**r, "failed_connections": 0, "upload_bytes_per_sec": 0, "threat": 0} for r, b in zip(t, busy)]
    for n, f in RULES.items(): gap_alarm[n] += edges(f(quiet) & ~busy)
    for n, f in pkt.items(): gap_alarm[n] += edges(f & ~busy)

benign = [p for p in glob.glob(str(ROOT / "evaluation/raw/member2/win*benign*.jsonl")) + glob.glob(str(ROOT / "evaluation/benign/mac*.jsonl"))]
bh, ba, worst = 0.0, collections.Counter(), []
for p in benign:
    head, raw = A.load(Path(p)); t = raw
    t = [{**a, "threat": b["threat"]} for a, b in zip(raw, A.replay(raw, "after", "hi", head))]
    bh += len(t) * 5 / 3600
    for n, f in RULES.items():
        ba[n] += edges(f(t))
    worst.append((Path(p).stem, int(roll(col(t, "failed_connections"), 12).max()), round(float(roll(col(t, "upload_bytes_per_sec") * 5e-6, 12).max()), 1)))

out = dict(labs=len(labs), events={}, benign_hours=round(bh, 2), benign_alarms=dict(ba), lab_gap_hours=round(gap_h, 2), lab_gap_alarms=dict(gap_alarm), dropped=dropped, benign_worst_60s=worst, seen=dict(seen))
for e in sorted(hits):
    print(f"\n{e}   credited: {dict(src[e])}   \n   seen by the app (new conns, failed, most ports in a tick, MB up, MB down): {seen[e]}")
    out["events"][e] = {}
    for n, d in hits[e].items():
        ok = [x for x in d if x is not None]
        out["events"][e][n] = dict(caught=len(ok), of=len(d), median_delay_s=round(float(np.median(ok)), 1) if ok else None)
        print(f"   {n:52s} {len(ok)}/{len(d)}" + (f"  after {np.median(ok):.0f} s" if ok else ""))
print(f"\nruns left out because the transfer did not happen: {dropped}\nworst benign minute (recording, failed conns, MB up): {worst}")
print(f"\nalarms on earlier real-use recordings ({bh:.2f} h): {dict(ba)}\nalarms in quiet lab gaps ({gap_h:.2f} h): {dict(gap_alarm)}")
json.dump(out, open(ROOT / "evaluation/results/lab_attacks.json", "w"), indent=1)
