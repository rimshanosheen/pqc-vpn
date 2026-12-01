# evaluation/analysis/switch_cost.py
"""
Week 11 step 0b (Member 3): what a KEM switch costs. Decision rules of
evaluation/PREREGISTRATION_switch_cost.md, as code, written before the run.

    venv/bin/python evaluation/analysis/switch_cost.py evaluation/raw/switch_cost/full

Inputs: events.jsonl (harness), ping.txt (100 Hz echo through the tunnel,
`ping -D`), server.pcap (server eth0; WireGuard parsed by tshark's `wg`
dissector). Writes switch_cost_results.json next to them.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

import numpy as np
from scipy import stats

TSHARK = "tshark"
BOOT = 10_000
RNG = np.random.default_rng(0)

P1_MEDIAN_CI_MAX_S = 0.020
P1_P95_MAX_S = 0.100
P2_RANGE_S = (0.0, 130.0)
P2_KS_P_MIN = 0.05
P2_UNIFORM_MAX_S = 120.0
P3_GAP_MAX_S = 0.100
P3_GAP_MIN_SHARE = 0.9
P3_DELAY_S, P3_DELAY_TOL_S = 5.0, 1.0
P3_MIN_HITS = 15
D_WINDOW_LEAD_S = 0.05        # server installs just before ServerFinish reaches the client
CONFIRM_WITHIN_S = 10.0       # a response is "successful" if data uses its index within this


def load_events(d):
    return [json.loads(l) for l in open(d / "events.jsonl")]


def load_ping(d):
    ts = []
    for line in open(d / "ping.txt"):
        m = re.match(r"\[(\d+\.\d+)\] \d+ bytes from", line)
        if m:
            ts.append(float(m.group(1)))
    return np.array(sorted(ts))


def load_wg(d, client_ip):
    out = subprocess.run(
        [TSHARK, "-r", str(d / "server.pcap"), "-d", "udp.port==51820,wg", "-Y", "wg",
         "-T", "fields", "-e", "frame.time_epoch", "-e", "ip.src", "-e", "wg.type",
         "-e", "wg.sender", "-e", "wg.receiver"],
        capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        t, src, typ, snd, rcv = (line.split("\t") + [""] * 5)[:5]
        if typ in ("1", "2"):   # data (4) is only needed to confirm, below
            rows.append(dict(t=float(t), from_client=src == client_ip, type=int(typ),
                             sender=snd, receiver=rcv))
    data = subprocess.run(
        [TSHARK, "-r", str(d / "server.pcap"), "-d", "udp.port==51820,wg",
         "-Y", f"wg.type == 4 && ip.src == {client_ip}",
         "-T", "fields", "-e", "frame.time_epoch", "-e", "wg.receiver"],
        capture_output=True, text=True, check=True).stdout
    first_use = {}
    for line in data.splitlines():
        t, rcv = line.split("\t")
        first_use.setdefault(rcv, float(t))
    return rows, first_use


def max_gap(ts, a, b):
    w = ts[(ts >= a) & (ts <= b)]
    pts = np.concatenate([[a], w, [b]])
    return float(np.diff(pts).max())


def baseline(ts, quiet, length, n=200):
    lo, hi = quiet["t0"] + 2.0, quiet["t1"] - length
    starts = RNG.uniform(lo, hi, n)
    return float(np.median([max_gap(ts, s, s + length) for s in starts]))


def boot_ci(x, f=np.median):
    x = np.asarray(x)
    b = [f(RNG.choice(x, len(x))) for _ in range(BOOT)]
    return [float(np.percentile(b, 2.5)), float(np.percentile(b, 97.5))]


def confirmed_responses(wg, first_use):
    """Server responses (type 2) whose new index the client then used."""
    out = []
    for r in wg:
        if r["type"] == 2 and not r["from_client"]:
            used = first_use.get(r["sender"])
            out.append(dict(t=r["t"], ok=used is not None and 0 <= used - r["t"] <= CONFIRM_WITHIN_S))
    return out


def gaps_for(sw, ts, quiets):
    q = next(q for q in quiets if q["phase"] == sw["phase"] and q["rtt_ms"] == sw["rtt_ms"])
    end = (sw["t3"] or sw["t2"]) + 5.0
    a = sw["t0"] - 1.0
    return max_gap(ts, a, end) - baseline(ts, q, end - a)


def main(d):
    d = Path(d)
    ev = load_events(d)
    setup = next(e for e in ev if e["ev"] == "setup")
    client_ip = None
    sw = [e for e in ev if e["ev"] == "switch"]
    quiets = [e for e in ev if e["ev"] == "quiet"]
    ts = load_ping(d)
    # the client's address on the Docker bridge, from the handshake TCP stream
    client_ip = subprocess.run(
        [TSHARK, "-r", str(d / "server.pcap"), "-Y", "tcp.dstport == 51821 && tcp.flags.syn == 1",
         "-T", "fields", "-e", "ip.src", "-c", "1"], capture_output=True, text=True, check=True).stdout.strip()
    wg, first_use = load_wg(d, client_ip)
    resp = confirmed_responses(wg, first_use)
    res = {"switches": len(sw), "failed": sum(not s["ok"] for s in sw), "client_bridge_ip": client_ip,
           "tunnel_addr": setup["addr"]}

    # M1: handshake wall time per cell (phase A).
    m1 = {}
    for s in (x for x in sw if x["phase"] == "A" and x["ok"]):
        k = f'{s["kem"]}|{s["action"]}|rtt{s["rtt_ms"]}|loss{s["loss_pct"]}'
        m1.setdefault(k, []).append(s["t1"] - s["t0"])
    res["M1_wall_s"] = {k: {"n": len(v), "median": float(np.median(v)), "ci95": boot_ci(v),
                            "p90": float(np.percentile(v, 90))} for k, v in sorted(m1.items())}
    res["M1_failures"] = {}
    for s in (x for x in sw if x["phase"] == "A" and not x["ok"]):
        k = f'{s["kem"]}|{s["action"]}|rtt{s["rtt_ms"]}|loss{s["loss_pct"]}'
        res["M1_failures"][k] = res["M1_failures"].get(k, 0) + 1

    # P1: excess gap, phases B (50 ms) and C (0, 150 ms).
    p1 = {}
    for s in (x for x in sw if x["phase"] in ("B", "C") and x["ok"]):
        p1.setdefault(s["rtt_ms"], []).append(gaps_for(s, ts, quiets))
    res["P1"] = {}
    for rtt, g in sorted(p1.items()):
        ci = boot_ci(g)
        res["P1"][f"rtt{rtt}"] = {"n": len(g), "median_excess_s": float(np.median(g)), "median_ci95": ci,
                                  "p95_excess_s": float(np.percentile(g, 95)), "max_excess_s": float(np.max(g)),
                                  "holds": bool(ci[1] < P1_MEDIAN_CI_MAX_S and np.percentile(g, 95) < P1_P95_MAX_S)}
    res["P1_holds"] = bool(p1) and all(v["holds"] for v in res["P1"].values())

    # P2: protection latency, phase B.
    lat = []
    for s in (x for x in sw if x["phase"] == "B" and x["ok"]):
        nxt = [r for r in resp if r["ok"] and r["t"] >= s["t2"]]
        lat.append(nxt[0]["t"] - s["t2"] if nxt else float("inf"))
    lat = np.array(lat)
    finite = lat[np.isfinite(lat)]
    ks = stats.kstest(finite, "uniform", args=(0.0, P2_UNIFORM_MAX_S)) if len(finite) else None
    res["P2"] = {"n": len(lat), "latencies_s": [round(float(x), 3) for x in lat],
                 "mean_s": float(finite.mean()) if len(finite) else None,
                 "max_s": float(lat.max()) if len(lat) else None,
                 "ks_vs_U0_120_p": float(ks.pvalue) if ks else None}
    res["P2_holds"] = bool(len(lat) and np.all((lat >= P2_RANGE_S[0]) & (lat <= P2_RANGE_S[1]))
                           and ks is not None and ks.pvalue > P2_KS_P_MIN)

    # Natural mismatch window (server install -> client wg set), phases B and C.
    win = [s["t2"] - (s["t1"] - D_WINDOW_LEAD_S) for s in sw if s["phase"] in ("B", "C") and s["ok"]]
    res["mismatch_window_s"] = {"median": float(np.median(win)), "p95": float(np.percentile(win, 95)),
                                "chance_per_switch": float(np.median(win) / 120.0)} if win else None

    # P3: fault injection, phase D.
    hits = []
    for s in (x for x in sw if x["phase"] == "D" and x["ok"]):
        a, b = s["t1"] - D_WINDOW_LEAD_S, s["t2"]
        init = [r for r in wg if r["type"] == 1 and r["from_client"] and a <= r["t"] <= b]
        if not init:
            continue
        failed = [r for r in resp if not r["ok"] and a <= r["t"] <= b + 1.0]
        good = [r for r in resp if r["ok"] and r["t"] > init[0]["t"]]
        hits.append({"trial": s["trial"], "mismatched_response_seen": bool(failed),
                     "delay_s": (good[0]["t"] - init[0]["t"]) if good else None,
                     "gap_excess_s": gaps_for(s, ts, quiets)})
    n_d = sum(1 for x in sw if x["phase"] == "D" and x["ok"])
    ok_delay = [h for h in hits if h["delay_s"] is not None and abs(h["delay_s"] - P3_DELAY_S) <= P3_DELAY_TOL_S]
    ok_gap = [h for h in hits if h["gap_excess_s"] < P3_GAP_MAX_S]
    res["P3"] = {"trials": n_d, "hits": len(hits), "detail": hits,
                 "delay_within_5pm1_s": len(ok_delay), "gap_under_100ms": len(ok_gap)}
    if len(hits) < P3_MIN_HITS:
        res["P3_holds"] = "inconclusive"
    else:
        res["P3_holds"] = bool(len(ok_gap) >= P3_GAP_MIN_SHARE * len(hits)
                               and len(ok_delay) >= P3_GAP_MIN_SHARE * len(hits))

    # Phase E (reported only): forced WireGuard handshake.
    e = {}
    for s in (x for x in sw if x["phase"] == "E" and x["ok"]):
        nxt = [r for r in resp if r["ok"] and r["t"] >= s["t3"]]
        e.setdefault(s["rtt_ms"], []).append((gaps_for(s, ts, quiets), nxt[0]["t"] - s["t3"] if nxt else None))
    res["E"] = {f"rtt{k}": {"n": len(v), "median_gap_excess_s": float(np.median([g for g, _ in v])),
                            "max_gap_excess_s": float(np.max([g for g, _ in v])),
                            "median_latency_s": float(np.median([l for _, l in v if l is not None]))}
                for k, v in sorted(e.items())}

    (d / "switch_cost_results.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({k: v for k, v in res.items() if k not in ("M1_wall_s", "P2", "P3")}, indent=1))
    print("P2:", {k: res["P2"][k] for k in ("n", "mean_s", "max_s", "ks_vs_U0_120_p")})
    print("P3:", {k: res["P3"][k] for k in ("trials", "hits", "delay_within_5pm1_s", "gap_under_100ms")})
    return res


if __name__ == "__main__":
    main(sys.argv[1])
