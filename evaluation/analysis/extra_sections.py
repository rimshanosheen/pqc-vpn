"""Report sections built on top of the per-instrument tables: per-policy cost,
the hypothesis verdicts (PREREGISTRATION.md section 7) and the figures."""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np

import replay as RP
import stats as ST

RAW = Path(__file__).resolve().parents[1] / "raw"
LEVELS = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
# Cells reported but outside the confirmatory tests (PREREGISTRATION.md s.11):
# vm-wan-campus-* ran on a network with a path-MTU black hole.
SECONDARY = ("vm-wan-campus",)
# H3 is about handshakes with no induced loss.
LOSSY = ("lossy", "loss1", "loss5")


def secondary(name: str) -> bool:
    return name.startswith(SECONDARY)


def onnx_tick_us() -> float | None:
    p = RAW / "criterion" / "policy_onnx_logits" / "sample.json"
    if not p.exists():
        return None
    s = json.loads(p.read_text())
    per = np.array(s["times"]) / np.array(s["iters"])
    return float(np.median(per)) / 1e3


def crypto_host_for_traces(metrics: dict) -> str | None:
    hosts = list(metrics.get("crypto", {}))
    for pref in ("vm", "m2"):
        if pref in hosts:
            return pref
    return hosts[0] if hosts else None


def policy_costs(metrics: dict, md: list) -> None:
    host = crypto_host_for_traces(metrics)
    tick_us = onnx_tick_us()
    crypto = metrics["crypto"].get(host, {}) if host else {}
    hs_us = {lv: crypto.get(f"handshake/{lv}", {}).get("p50") for lv in LEVELS}
    md.append("\n## 5. Control-plane cost per policy, per session-hour\n")
    md.append(f"Per-handshake crypto CPU = `{host}` per-call median (both sides); per-tick agent inference = "
              f"{'n/a' if tick_us is None else f'{tick_us:.1f}'} µs (criterion `policy/onnx_logits`).\n")
    md.append("| scenario | session | policy | handshakes/h | crypto CPU ms/h | inference CPU ms/h | total CPU ms/h |")
    md.append("|---|---|---|---|---|---|---|")
    rows = []
    for m in metrics["traces"]["primary"]:
        hours = m["duration_s"] / 3600
        crypto_ms = sum(n * (hs_us[lv] or 0) for lv, n in m["handshakes_by_level"].items()) / 1e3
        ticks = m["duration_s"] / 5
        infer_ms = ticks * (tick_us or 0) / 1e3 if m["policy"] == "agent" else 0.0
        r = {"scenario": m["scenario"], "session": m["session"], "policy": m["policy"],
             "handshakes_per_h": m["n_handshakes"] / hours, "crypto_ms_per_h": crypto_ms / hours,
             "inference_ms_per_h": infer_ms / hours, "total_ms_per_h": (crypto_ms + infer_ms) / hours}
        rows.append(r)
        md.append(f"| {r['scenario']} | {r['session']} | {r['policy']} | {r['handshakes_per_h']:.1f} | "
                  f"{r['crypto_ms_per_h']:.2f} | {r['inference_ms_per_h']:.2f} | {r['total_ms_per_h']:.2f} |")
    metrics["policy_costs"] = {"crypto_host": host, "onnx_tick_us": tick_us, "rows": rows}


def _by(rows, **kw):
    return [r for r in rows if all(r.get(k) == v for k, v in kw.items())]


def hypotheses(metrics: dict, md: list) -> None:
    H = {}
    cr = metrics.get("crypto", {})
    if cr:
        ratios = {h: v["H1_ratio_1024_512"]["ratio"] for h, v in cr.items()}
        H["H1"] = {"confirmed": all(r < 1.5 for r in ratios.values()), "ratios": ratios}
    hs = {c: v for c, v in metrics.get("handshakes", {}).items() if not secondary(c)}
    wifi = [c for c in hs if c.startswith("wifi")]
    if wifi:
        t = [hs[c].get(f"tost_{hi}_minus_512") for c in wifi for hi in ("ML-KEM-768", "ML-KEM-1024")]
        t = [x for x in t if x]
        H["H2"] = {"confirmed": bool(t) and all(x["equivalent"] for x in t), "cells": wifi}
    pc = metrics.get("pcaps", {})
    if pc:
        nofl = [v for cap, d in pc.items() if not secondary(cap) and not any(x in cap for x in LOSSY)
                for v in d.values()]
        H["H3"] = {"confirmed": bool(nofl) and all(v["handshakes_with_extra_flight"] == 0 and v["sh_fits_initcwnd10_all"]
                                                   for v in nofl)}
        fips = [v["fips_match_all"] for d in pc.values() for v in d.values()]
        H["E2"] = {"pass": bool(fips) and all(fips)}
    l0 = [c for c in hs if c == "vm-wan-loss0"]
    l5 = [c for c in hs if c == "vm-wan-loss5"]
    if l0 and l5:
        c0, c5 = hs[l0[0]], hs[l5[0]]
        higher = all(c5[lv]["p95"] > c0[lv]["p95"] for lv in LEVELS if c0.get(lv, {}).get("n") and c5.get(lv, {}).get("n"))
        p = c5.get("paired_ML-KEM-1024_minus_512")
        H["H4"] = {"confirmed": bool(higher and p and p["ci_lo"] is not None and p["ci_lo"] > 0),
                   "p95_higher_at_5pct": higher, "paired_1024_512_at_5pct": p}
    tr = metrics.get("traces", {}).get("primary", [])
    thr = _by(tr, scenario="threat")
    if thr:
        sess = sorted({r["session"] for r in thr})
        per = []
        for s in sess:
            a = _by(thr, session=s, policy="agent")[0]
            rb = _by(thr, session=s, policy="rule_based")[0]
            st = _by(thr, session=s, policy="static_768")[0]
            if a["frac_elevated_time_cat_ge3"] is None:
                continue
            per.append({"session": s, "agent": a["frac_elevated_time_cat_ge3"],
                        "rule_based": rb["frac_elevated_time_cat_ge3"], "static_768": st["frac_elevated_time_cat_ge3"],
                        "agent_escalation_censored": a["escalation_censored"]})
        lower = all(p["agent"] < p["rule_based"] and p["agent"] < p["static_768"] for p in per)
        cens = sum(1 for p in per if p["agent_escalation_censored"]) > len(per) / 2
        H["H5"] = {"confirmed": bool(per) and lower and cens, "per_session": per}
        H["H7"] = {"confirmed": all(
            (_by(thr, session=s, policy=p)[0]["max_bytes_per_key"] or 0)
            < (_by(thr, session=s, policy="static_768")[0]["max_bytes_per_key"] or 0)
            for s in sess for p in ("agent", "rule_based"))}
    costs = metrics.get("policy_costs", {}).get("rows", [])
    if costs:
        H["H6"] = {"confirmed": all(r["total_ms_per_h"] < 50 for r in costs if r["policy"] != "classical"),
                   "max_total_ms_per_h": max(r["total_ms_per_h"] for r in costs)}
    idle = _by(tr, scenario="idle")
    if idle:
        ok = all(abs(r["tw_nist_category"] - 1.0) < 1e-9 for r in idle if r["policy"] in ("agent", "rule_based"))
        H["H8"] = {"confirmed": ok}
    loop = [d for cap, d in pc.items() if "loopback" in cap]
    if loop:
        vals = [v for d in loop for v in d.values()]
        proc = [((v.get("client_gap") or 0) + (v.get("server_hello_proc") or 0) + (v.get("server_finish_proc") or 0))
                for v in vals]
        H["H9"] = {"confirmed": all(p < 1.5 for p in proc), "client_plus_server_proc_ms": proc,
                   "total_ms": [v["total"] for v in vals]}
    e3 = {c: v["E3"] for c, v in metrics.get("server", {}).items() if "E3" in v and not secondary(c)}
    H["E3"] = {"pass": all(v["pass"] for v in e3.values()) if e3 else None, "cells": e3}
    e1 = {h: v.get("E1_pass") for h, v in cr.items()}
    H["E1"] = {"pass": all(e1.values()) if e1 else None, "per_host": e1,
               "max_ratio": {h: v.get("E1_max_ratio") for h, v in cr.items()}}
    metrics["hypotheses"] = H
    md.append("\n## 6. Pre-registered hypotheses and external checks\n")
    md.append("| id | verdict |")
    md.append("|---|---|")
    for k in sorted(H):
        v = H[k]
        verdict = v.get("confirmed", v.get("pass"))
        word = {True: "confirmed" if "confirmed" in v else "pass",
                False: "refuted" if "confirmed" in v else "fail", None: "not run"}[verdict]
        md.append(f"| {k} | {word} |")


def figures(metrics: dict, out: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    # Figure 1: per-call whole-handshake crypto, ECDF per level.
    import csv
    from collections import defaultdict
    for f in sorted((RAW / "crypto").glob("core_*.csv")):
        d = defaultdict(list)
        with open(f) as fh:
            for r in csv.DictReader(fh):
                if r["warmup"] == "false" and r["op"] in ("handshake", "sign"):
                    d[(r["op"], r["level"])].append(int(r["ns"]) / 1e3)
        fig, axes = plt.subplots(1, 2, figsize=(10, 3.6), sharey=True)
        for ax, op in zip(axes, ("handshake", "sign")):
            for lv in LEVELS:
                x = np.sort(d[(op, lv)])
                ax.plot(x, np.arange(1, x.size + 1) / x.size, label=lv)
            ax.set_xscale("log")
            ax.set_xlabel("µs per call (log)")
            ax.set_title(f"{f.stem.removeprefix('core_')}: {'whole handshake crypto' if op == 'handshake' else 'ML-DSA-65 sign'}")
            ax.grid(alpha=.3)
        axes[0].set_ylabel("fraction of calls ≤ x")
        axes[0].legend()
        fig.tight_layout()
        fig.savefig(out / f"fig_crypto_ecdf_{f.stem.removeprefix('core_')}.png", dpi=130)
        plt.close(fig)

    # Figure 2: one threat session, threat and NIST category per policy.
    traces = sorted((RAW / "traces").glob("threat-*.jsonl"))
    if traces:
        t = RP.load_trace(traces[0])
        fig, (a1, a2) = plt.subplots(2, 1, figsize=(10, 5), sharex=True)
        for pol in RP.POLICIES:
            r = RP.replay(t, pol)
            a2.step(r.t_s / 60, r.category, where="pre", label=pol)
        r = RP.replay(t, "agent")
        a1.plot(r.t_s / 60, r.threat, color="0.3")
        a1.axhline(RP.ELEVATED_THREAT, ls="--", color="0.6")
        a1.set_ylabel("THREAT")
        a2.set_ylabel("NIST category")
        a2.set_xlabel("minutes since connect")
        a2.set_yticks([0, 1, 3, 5])
        a2.legend(ncol=4, fontsize=8)
        a1.set_title(f"{traces[0].name}: recorded threat, and each policy's category in force")
        fig.tight_layout()
        fig.savefig(out / "fig_threat_session.png", dpi=130)
        plt.close(fig)


def run(metrics: dict, md: list, out: Path) -> None:
    policy_costs(metrics, md)
    hypotheses(metrics, md)
    figures(metrics, out)
