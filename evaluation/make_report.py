"""Regenerate every Week 10 table and figure from the committed raw data.

    python evaluation/make_report.py            # writes evaluation/results/
    python evaluation/make_report.py --check    # also exits 1 if any output changed

Inputs are only files under evaluation/raw/ (their SHA-256s are verified
against raw/MANIFEST.json first; a mismatch stops the run). Outputs:

    results/metrics.json   every number the write-up quotes, machine-readable
                           (tests/test_phase10.py pins these)
    results/REPORT.md      the tables
    results/*.png          the figures

Pcap-derived tables need tshark; if it is missing, the decomposition is
read from raw/pcap_decomposed/*.jsonl, which is itself produced by this
script whenever tshark is available, so a clone without Wireshark still
reproduces every number.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "analysis"))

import replay as RP  # noqa: E402
import stats as ST  # noqa: E402

RAW = HERE / "raw"
OUT = HERE / "results"
LEVELS = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
TOST_MARGIN_MS = 15.0


# ------------------------------------------------------------------ manifest

def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_manifest() -> dict:
    man = json.loads((RAW / "MANIFEST.json").read_text())
    bad = []
    for rel, entry in man["files"].items():
        p = RAW / rel
        if not p.exists():
            if entry.get("committed", True):
                bad.append(f"missing {rel}")
            continue
        if sha256(p) != entry["sha256"]:
            bad.append(f"hash mismatch {rel}")
    if bad:
        raise SystemExit("raw data does not match MANIFEST.json:\n  " + "\n  ".join(bad))
    return man


# -------------------------------------------------------------------- crypto

def load_crypto_csv(p: Path) -> dict:
    d = defaultdict(list)
    with open(p) as f:
        for r in csv.DictReader(f):
            if r["warmup"] == "false":
                d[(r["op"], r["level"])].append(int(r["ns"]) / 1e3)  # µs
    return {k: np.array(v) for k, v in d.items()}


def crypto_section(metrics: dict, md: list) -> None:
    files = sorted((RAW / "crypto").glob("core_*.csv"))
    md.append("## 1. Crypto cost per operation (µs, per call)\n")
    out = {}
    for f in files:
        host = f.stem.removeprefix("core_")
        core = load_crypto_csv(f)
        ref_p = RAW / "crypto" / f"liboqs_{host}.csv"
        ref = load_crypto_csv(ref_p) if ref_p.exists() else {}
        md.append(f"### Host `{host}`\n")
        md.append("| op | level | n | p50 | p95 | p99 | mean | 95% CI of median | liboqs p50 | core/liboqs |")
        md.append("|---|---|---|---|---|---|---|---|---|---|")
        hout = {}
        for (op, lvl) in sorted(core):
            x = core[(op, lvl)]
            pc = ST.percentiles(x)
            lo, hi = ST.bootstrap_ci(x)
            r = ref.get((op, lvl))
            rp50 = float(np.median(r)) if r is not None else None
            ratio = pc["p50"] / rp50 if rp50 else None
            hout[f"{op}/{lvl}"] = {**pc, "ci_median": [lo, hi], "liboqs_p50": rp50, "ratio_to_liboqs": ratio}
            md.append(
                f"| {op} | {lvl} | {pc['n']} | {pc['p50']:.1f} | {pc['p95']:.1f} | {pc['p99']:.1f} | "
                f"{pc['mean']:.1f} | [{lo:.1f}, {hi:.1f}] | "
                f"{'' if rp50 is None else f'{rp50:.1f}'} | {'' if ratio is None else f'{ratio:.2f}×'} |"
            )
        # H1: 1024:512 per-handshake crypto ratio, with a bootstrap CI.
        a, b = core[("handshake", "ML-KEM-512")], core[("handshake", "ML-KEM-1024")]
        ratio = float(np.median(b) / np.median(a))
        rng = np.random.default_rng(ST.SEED)
        boots = [np.median(rng.choice(b, b.size)) / np.median(rng.choice(a, a.size)) for _ in range(ST.N_BOOT)]
        hout["H1_ratio_1024_512"] = {"ratio": ratio, "ci95": [float(np.quantile(boots, .025)), float(np.quantile(boots, .975))],
                                     "registry_ratio": 2.0 / 0.5}
        md.append(f"\nWhole-handshake crypto ratio ML-KEM-1024 : 512 = **{ratio:.2f}×** "
                  f"(95% CI {hout['H1_ratio_1024_512']['ci95'][0]:.2f}–{hout['H1_ratio_1024_512']['ci95'][1]:.2f}); "
                  f"`algo_registry` `cpu_cost` ratio = 4.00×.\n")
        # E1
        e1 = {k: v["ratio_to_liboqs"] for k, v in hout.items()
              if isinstance(v, dict) and v.get("ratio_to_liboqs") is not None}
        hout["E1_pass"] = all(r <= 3.0 for r in e1.values()) if e1 else None
        hout["E1_max_ratio"] = max(e1.values()) if e1 else None
        out[host] = hout
    metrics["crypto"] = out


# ---------------------------------------------------------------- handshakes

def load_hs(p: Path) -> list[dict]:
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def handshake_section(metrics: dict, md: list) -> None:
    md.append("\n## 2. Connect latency (ms, client wall time)\n")
    md.append("| cell | level | n ok | n failed | n warm-up | p50 | p95 | p99 | mean |")
    md.append("|---|---|---|---|---|---|---|---|---|")
    out = {}
    for f in sorted((RAW / "hs").glob("*.jsonl")):
        recs = load_hs(f)
        by_cell = defaultdict(list)
        for r in recs:
            by_cell[r["label"]].append(r)
        for cell, rs in sorted(by_cell.items()):
            cout = {}
            rounds = defaultdict(dict)
            for lvl in LEVELS:
                ok = [r for r in rs if r["level"] == lvl and not r["warmup"] and r["ok"]]
                failed = sum(1 for r in rs if r["level"] == lvl and not r["warmup"] and not r["ok"])
                warm = sum(1 for r in rs if r["level"] == lvl and r["warmup"])
                for r in ok:
                    rounds[r["round"]][lvl] = r["wall_ns"] / 1e6
                x = np.array([r["wall_ns"] / 1e6 for r in ok])
                cpu = np.array([(r["cpu_user_ns"] + r["cpu_sys_ns"]) / 1e3 for r in ok])
                pc = ST.percentiles(x)
                cout[lvl] = {**pc, "failed": failed, "warmup": warm, "client_cpu_us": ST.percentiles(cpu)}
                if pc["n"]:
                    md.append(f"| {cell} | {lvl} | {pc['n']} | {failed} | {warm} | {pc['p50']:.2f} | "
                              f"{pc['p95']:.2f} | {pc['p99']:.2f} | {pc['mean']:.2f} |")
            for hi in ("ML-KEM-768", "ML-KEM-1024"):
                pairs = [(v["ML-KEM-512"], v[hi]) for v in rounds.values() if "ML-KEM-512" in v and hi in v]
                if len(pairs) >= 2:
                    a, b = zip(*pairs)
                    cout[f"paired_{hi}_minus_512"] = ST.paired_hl(a, b)
                    cout[f"tost_{hi}_minus_512"] = ST.tost_equivalent(a, b, TOST_MARGIN_MS)
            out[cell] = cout
    metrics["handshakes"] = out
    md.append("\nPaired shifts (Hodges–Lehmann, per round; TOST margin ±15 ms):\n")
    md.append("| cell | contrast | n pairs | HL (ms) | 95% CI | 90% CI | equivalent? |")
    md.append("|---|---|---|---|---|---|---|")
    for cell, c in out.items():
        for hi in ("ML-KEM-768", "ML-KEM-1024"):
            p, t = c.get(f"paired_{hi}_minus_512"), c.get(f"tost_{hi}_minus_512")
            if p:
                md.append(f"| {cell} | {hi} − 512 | {p['n_pairs']} | {p['hl']:.2f} | "
                          f"[{p['ci_lo']:.2f}, {p['ci_hi']:.2f}] | [{t['ci_lo']:.2f}, {t['ci_hi']:.2f}] | "
                          f"{'yes' if t['equivalent'] else 'no'} |")


# --------------------------------------------------------------------- pcaps

def pcap_section(metrics: dict, md: list) -> None:
    dec_dir = RAW / "pcap_decomposed"
    dec_dir.mkdir(exist_ok=True)
    pcaps = sorted((RAW / "pcap").glob("*.pcap")) if (RAW / "pcap").exists() else []
    try:
        import pcap_decompose as PD
        have_tshark = bool(PD.tshark())
    except Exception:
        have_tshark = False
    if have_tshark:
        for p in pcaps:
            port = 51899 if "loopback" in p.stem else 51821
            sides = ["server" if "server" in p.stem else "client"]
            if "loopback" in p.stem:
                # Both ends are on one host and in one capture, so the same
                # packets give the server's processing intervals too.
                sides = ["client", "server"]
            for side in sides:
                rows = PD.decompose(p, port, side)
                name = p.stem if side in p.stem else f"{p.stem.removesuffix('-client')}-{side}"
                (dec_dir / f"{name}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    md.append("\n## 3. Handshake decomposition from packets (ms)\n")
    md.append("| capture | level | n | syn_rtt p50 | total p50 | wire−RTT p50 | hello_exch p50 | client_gap p50 | "
              "finish_exch p50 | srv hello proc p50 | ClientHello B/segs | ServerHello B/segs | FIPS sizes | extra flights |")
    md.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    out = {}
    for f in sorted(dec_dir.glob("*.jsonl")):
        rows = [json.loads(l) for l in f.read_text().splitlines() if l.strip()]
        rows = [r for r in rows if r.get("complete")]
        cap = {}
        for lvl in LEVELS:
            rs = [r for r in rows if r.get("level") == lvl]
            if not rs:
                continue
            med = lambda k: (float(np.median([r[k] for r in rs if r.get(k) is not None]))  # noqa: E731
                             if any(r.get(k) is not None for r in rs) else None)
            extra = sum(1 for r in rs if r["s2c_retrans_segments"] or r["c2s_retrans_segments"]
                        or (r["sh_spread"] is not None and r["syn_rtt"] and r["sh_spread"] > 0.25 * r["syn_rtt"]))
            ch, sh = rs[0]["msgs"]["ClientHello"], rs[0]["msgs"]["ServerHello"]
            fips_ok = all(r["fips_match"] for r in rs)
            cap[lvl] = {k: med(k) for k in ("syn_rtt", "total", "wire_minus_syn_rtt", "hello_exchange",
                                             "client_gap", "finish_exchange", "server_hello_proc",
                                             "server_finish_proc", "ch_to_sf_first")}
            cap[lvl].update({"n": len(rs), "client_hello": ch, "server_hello": sh, "fips_match_all": fips_ok,
                             "handshakes_with_extra_flight": extra,
                             "sh_fits_initcwnd10_all": all(r["sh_fits_initcwnd10"] for r in rs)})
            fmt = lambda v: "" if v is None else f"{v:.2f}"  # noqa: E731
            c = cap[lvl]
            md.append(f"| {f.stem} | {lvl} | {len(rs)} | {fmt(c['syn_rtt'])} | {fmt(c['total'])} | "
                      f"{fmt(c['wire_minus_syn_rtt'])} | {fmt(c['hello_exchange'])} | {fmt(c['client_gap'])} | "
                      f"{fmt(c['finish_exchange'])} | {fmt(c['server_hello_proc'])} | {ch['bytes']}/{ch['segments']} | "
                      f"{sh['bytes']}/{sh['segments']} | {'match' if fips_ok else 'MISMATCH'} | {extra} |")
        out[f.stem] = cap
    metrics["pcaps"] = out


# -------------------------------------------------------------------- traces

def trace_section(metrics: dict, md: list) -> None:
    traces = [RP.load_trace(p) for p in sorted((RAW / "traces").glob("*.jsonl"))]
    md.append("\n## 4. Replayed real sessions\n")
    md.append("### Replay fidelity (agent replay vs the live client)\n")
    md.append("| trace | ticks | connect live/replay | raw_choice agree | in_force agree | TSR max err | live failed hs |")
    md.append("|---|---|---|---|---|---|---|")
    fid = []
    for t in traces:
        f = RP.fidelity(t)
        f["trace"] = Path(f["trace"]).name
        fid.append(f)
        md.append(f"| {f['trace']} | {f['ticks']} | {f['connect_level_live']}/{f['connect_level_replay']} | "
                  f"{f['raw_choice_agreement']:.3f} | {f['in_force_agreement']:.3f} | {f['tsr_max_abs_err']:.4f} | "
                  f"{f['live_failed_handshakes']} |")
    out = {"fidelity": fid, "primary": {}, "secondary_conn_type": {}}
    for variant, override in (("primary", None), ("wifi_0.5", 0.5), ("cellular_1.0", 1.0)):
        rows = []
        for t in traces:
            sc = t["header"]["scenario"]
            for pol in RP.POLICIES:
                m = RP.metrics(RP.replay(t, pol, conn_type_override=override))
                m.update({"scenario": sc, "session": t["header"]["session"], "trace": Path(t["path"]).name})
                rows.append(m)
        if variant == "primary":
            out["primary"] = rows
        else:
            out["secondary_conn_type"][variant] = rows
        title = "Primary (as recorded)" if override is None else f"Secondary: CONN_TYPE overridden to {variant}"
        md.append(f"\n### {title}\n")
        md.append("| scenario | session | policy | min | tw NIST cat | elevated min | frac elev ≥ cat3 | "
                  "onset→escalation s | onset→rotation s | handshakes | max MB/key | PQ bytes |")
        md.append("|---|---|---|---|---|---|---|---|---|---|---|---|")
        for m in rows:
            cens = lambda v, c: "" if v is None else (f">{v:.0f} (censored)" if c else f"{v:.0f}")  # noqa: E731
            fe = m["frac_elevated_time_cat_ge3"]
            mb = m["max_bytes_per_key"]
            md.append(f"| {m['scenario']} | {m['session']} | {m['policy']} | {m['duration_s']/60:.1f} | "
                      f"{m['tw_nist_category']:.2f} | {m['elevated_time_s']/60:.1f} | "
                      f"{'' if fe is None else f'{fe:.2f}'} | {cens(m['onset_to_escalation_s'], m['escalation_censored'])} | "
                      f"{cens(m['onset_to_first_rotation_s'], m['rotation_censored'])} | {m['n_handshakes']} | "
                      f"{'' if mb is None else f'{mb/1e6:.1f}'} | {m['pq_protected_bytes_frac']:.2f} |")
    metrics["traces"] = out


# ---------------------------------------------------------------------- main

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    man = verify_manifest()
    OUT.mkdir(exist_ok=True)
    before = (OUT / "metrics.json").read_text() if (OUT / "metrics.json").exists() else None

    metrics: dict = {"manifest_generated": man.get("generated")}
    md = ["# Week 10 evaluation — generated tables", "",
          "Generated by `python evaluation/make_report.py` from `evaluation/raw/`. Do not edit by hand.", ""]
    crypto_section(metrics, md)
    handshake_section(metrics, md)
    pcap_section(metrics, md)
    trace_section(metrics, md)

    import extra_sections as XS  # noqa: E402  (costs per policy, hypotheses, figures)
    XS.run(metrics, md, OUT)

    text = json.dumps(metrics, indent=1, sort_keys=True, default=float)
    (OUT / "metrics.json").write_text(text + "\n")
    (OUT / "REPORT.md").write_text("\n".join(md) + "\n")
    print(f"wrote {OUT / 'REPORT.md'} and {OUT / 'metrics.json'}")
    if a.check and before is not None and before != text + "\n":
        print("metrics.json changed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
