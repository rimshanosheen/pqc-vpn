"""Which anomaly layer produced each high THREAT tick in a recorded trace,
and what would the Week 10 detector have scored instead?

Week 10 (Member 3), the false-positive investigation
(`evaluation/PREREGISTRATION_threat_fp.md`). Teammates reported THREAT =
1.000 on ordinary Wi-Fi, "from system-wide TCP retransmits". This script
tests that claim against raw tick records instead of taking it on trust.

Method: rebuild each tick's anomaly-combiner input from the fields the
recorders log, feed it through a Python `AnomalyCombiner` (the reference the
Rust port is parity-pinned to), and read the per-layer breakdown.

  before  the detector at git commit BEFORE_COMMIT (the one every existing
          trace was recorded with), unreachable probe fed as 1000 ms
  after   the working-tree detector (2-of-3 score persistence for
          retransmission and MitM, adaptive retransmit threshold), with an
          unreachable probe fed as the last reachable reading (threat.rs)

The "before" replay of a trace must reproduce that trace's logged `threat`
(to 1e-3), or the replay is not the real client; `fit` reports this.

Gaps in tick records written before Week 10, and how each is handled:
  - latency in ms: only `state[2]` = min(latency_ms / 300, 1). Below the
    cap it inverts exactly. At the cap the probe was either >= 300 ms or
    unanswered, so the replay runs at both ends ("lo" = 300 ms, "hi" =
    unanswered) and reports the range.
  - mean packet size (Layer 1): (up + down bytes/s) / packet rate, which is
    how `traffic.rs` computes it.
  - packets (Layer 3): the live client captures none (`traffic.rs`), so
    Layer 3 is never ready live. Replayed as never ready, which is exact.
  - the warm-up sample taken at connect, before tick 1 (`session/mod.rs`):
    not logged. Approximated by tick 1's inputs with zero connection and
    retransmit deltas.
Records from `record_detector.rs` (and record_trace.rs after Week 10) carry
`latency_ms` (null = unanswered), `mean_packet_size` and `cpu_load`, so they
need no bracket.

Week 11: the retransmission signature needs the tick's TCP segments sent
(`tcp_segments_sent`), which recorders log from Week 11 on. For older
Windows/Linux records (OS segment counters) it is inferred as the
denominator of the logged rate written as a reduced fraction (1/3 -> 3).
That is the *smallest* count consistent with the rate, so it gates the
most; `segments` in the output says which ticks were inferred. Old macOS
`nettop` records are byte ratios with no count behind them: replayed
ungated (None), the worst case. `--before` picks the detector commit the
"before" replay uses (default: the Week 10 detector).

Usage:
  python evaluation/analysis/attribute_threat.py TRACE.jsonl [...]
      [--min 0.99] [--rows] [--json OUT]
"""
from __future__ import annotations

import argparse
import importlib.util
from fractions import Fraction
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from client.rl_agent import anomaly_detector as after_detector  # noqa: E402

BEFORE_COMMIT = "397d973"     # Week 10 detector (Member 2's Windows traces ran it)
# The Week 10 study's "before" was 41d55e2; pass --before 41d55e2 to redo it.
LATENCY_CAP_MS = 300.0        # StatePipeline default (core/src/state/mod.rs)
UNREACHABLE_MS = 1000.0       # threat.rs UNREACHABLE_LATENCY_MS (before)
LAYER1_WINDOW = 50            # threat.rs LAYER1_WINDOW
TICK_S = 5.0
ELEVATED = 0.5                # PREREGISTRATION.md 4.3
ONSET_RUN = 3                 # PREREGISTRATION.md 4.3
LAYER_ORDER = ("layer1", "port_scan", "retransmission", "mitm_latency",
               "exfiltration", "dns_change", "layer3")


def _before_detector(commit: str = BEFORE_COMMIT):
    src = subprocess.run(
        ["git", "-C", str(ROOT), "show", f"{commit}:client/rl_agent/anomaly_detector.py"],
        check=True, capture_output=True, text=True).stdout
    spec = importlib.util.spec_from_loader("anomaly_detector_before", loader=None)
    mod = importlib.util.module_from_spec(spec)
    # Module-level paths (the .joblib) resolve relative to the real file.
    mod.__file__ = str(ROOT / "client" / "rl_agent" / "anomaly_detector.py")
    exec(compile(src, f"{commit}:anomaly_detector.py", "exec"), mod.__dict__)
    return mod


DETECTORS = {"after": after_detector}
# Whether the "before" client fed a lost probe to the layers as 1000 ms. Only
# the pre-Week-10 wiring did (41d55e2); Week 10's threat.rs feeds the last
# reachable reading. Set in main() from --before.
BEFORE_FEEDS_UNREACHABLE = False


def segments_sent(tick: dict, header: dict) -> tuple[int | None, str]:
    """(TCP segments sent this tick, how it was obtained)."""
    if tick.get("tcp_segments_sent") is not None:
        return int(tick["tcp_segments_sent"]), "logged"
    if "nettop" in str(header.get("retransmit_source", "")):
        return None, "unknown"
    rate = float(tick.get("retransmit_rate", 0.0))
    return Fraction(rate).limit_denominator(100_000).denominator, "inferred"


def load(path: Path) -> tuple[dict, list[dict]]:
    header, ticks = {}, []
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        if r.get("kind") == "header":
            header = r
        elif r.get("kind") == "tick":
            ticks.append(r)
    return header, ticks


def probe_ms(tick: dict, bracket: str) -> float | None:
    """The probe's latency in ms, None if unanswered. For old records a
    capped `state[2]` is 300 ms ("lo") or unanswered ("hi")."""
    if "latency_ms" in tick:
        return None if tick["latency_ms"] is None else float(tick["latency_ms"])
    s = float(tick["state"][2])
    if s >= 0.999:
        return LATENCY_CAP_MS if bracket == "lo" else None
    return s * LATENCY_CAP_MS


def combiner_input(tick: dict, lat: float, last_dns: str, warmup: bool = False,
                   segments: int | None = None) -> dict:
    up = float(tick["upload_bytes_per_sec"])
    down = float(tick["download_bytes_per_sec"])
    rate = float(tick["packet_rate"])
    size = tick.get("mean_packet_size")
    if size is None:
        size = (up + down) / rate if rate > 0 else 0.0
    return dict(
        cpu_load=float(tick.get("cpu_load", tick["state"][0])),
        latency=lat,
        packet_rate=rate,
        packet_size=float(size),
        distinct_ports=0 if warmup else int(tick["distinct_ports"]),
        connection_attempts=0 if warmup else int(tick["new_connections"]),
        failed_attempts=0 if warmup else int(tick["failed_connections"]),
        retransmit_rate=0.0 if warmup else float(tick["retransmit_rate"]),
        latency_ms=lat,
        upload_bytes_per_sec=up,
        download_bytes_per_sec=down,
        dns_server=last_dns,
        **({} if segments is None else {"tcp_segments_sent": 0 if warmup else segments}),
    )


class _NoLayer3:
    """Live Layer 3 never has packets (traffic.rs), so it is never ready."""

    def update(self, features):
        return {"anomalous": False, "threat_score": 0.0, "ready": False, "detail": {}}


def source_of(layers: dict) -> str | None:
    best, best_score = None, 0.0
    for name in LAYER_ORDER:
        v = layers.get(name)
        if v is not None and v > best_score:
            best, best_score = name, v
    return best


def replay(ticks: list[dict], detector: str, bracket: str, header: dict | None = None) -> list[dict]:
    det = DETECTORS[detector]
    # The "before" detectors predate segment counts and don't take them.
    seg = (lambda t: segments_sent(t, header or {})[0]) if detector == "after" else (lambda t: None)
    comb = det.AnomalyCombiner(window=LAYER1_WINDOW, layer3=_NoLayer3())
    last_dns, last_ok = "unknown", None

    def lat_for(t):
        nonlocal last_ok
        ms = probe_ms(t, bracket)
        if ms is not None:
            last_ok = ms
            return ms
        if detector == "before" and BEFORE_FEEDS_UNREACHABLE:
            return UNREACHABLE_MS
        return last_ok if last_ok is not None else 0.0

    first = ticks[0]
    if first.get("dns_server"):
        last_dns = first["dns_server"]
    comb.update(**combiner_input(first, lat_for(first), last_dns, warmup=True, segments=seg(first)))
    out = []
    for t in ticks:
        if t.get("dns_server"):
            last_dns = t["dns_server"]
        r = comb.update(**combiner_input(t, lat_for(t), last_dns, segments=seg(t)))
        layers = {}
        for name in LAYER_ORDER:
            lr = r["detail"]["layers"].get(name)
            layers[name] = float(lr["threat_score"]) if lr is not None and lr["ready"] else None
        out.append({"threat": float(r["threat_score"]), "anomalous": bool(r["anomalous"]),
                    "layers": layers, "source": source_of(layers)})
    return out


def benign_metrics(threats: list[float]) -> dict:
    n = len(threats)
    elevated = [x >= ELEVATED for x in threats]
    onsets, run = 0, 0
    for e in elevated:
        run = run + 1 if e else 0
        if run == ONSET_RUN:
            onsets += 1
    hours = n * TICK_S / 3600.0
    return {
        "B1_elevated": sum(elevated) / n if n else 0.0,
        "B2_ge_099": sum(x >= 0.99 for x in threats) / n if n else 0.0,
        "B3_onsets_per_hour": onsets / hours if hours else 0.0,
        "onsets": onsets,
    }


def analyse(path: Path, min_threat: float) -> dict:
    header, ticks = load(path)
    runs = {(d, b): replay(ticks, d, b, header) for d in DETECTORS for b in ("lo", "hi")}
    has_ms = all("latency_ms" in t for t in ticks)

    rows = []
    for i, t in enumerate(ticks):
        logged = float(t["threat"])
        blo, bhi = runs[("before", "lo")][i], runs[("before", "hi")][i]
        alo, ahi = runs[("after", "lo")][i], runs[("after", "hi")][i]
        matches = [v for v in (blo, bhi) if abs(v["threat"] - logged) <= 1e-3]
        lo_t, hi_t = sorted((blo["threat"], bhi["threat"]))
        capped_l2 = any(probe_ms(x, "hi") is None for x in ticks[max(0, i - 2):i + 1])
        capped_l1 = any(probe_ms(x, "hi") is None for x in ticks[max(0, i - LAYER1_WINDOW):i + 1])
        if matches:
            fit = "exact"
        elif (not has_ms) and (lo_t - 1e-3 <= logged <= hi_t + 1e-3 or capped_l2
                               or (capped_l1 and blo["layers"]["layer1"] is not None)):
            fit = "latency-bracket"
        else:
            fit = "unexplained"
        cands = matches or [v for v in (blo, bhi) if v["threat"] >= logged - 1e-3] or [blo, bhi]
        rows.append({
            "tick": t["tick"], "logged": logged, "fit": fit,
            "before_sources": sorted({c["source"] or "none" for c in cands}),
            "after_lo": alo["threat"], "after_hi": ahi["threat"],
            "after_sources": sorted({alo["source"] or "none", ahi["source"] or "none"}),
            "before_layers": blo["layers"] if blo in cands else bhi["layers"],
            "retransmit_rate": t["retransmit_rate"],
            "probe_ms_lo": probe_ms(t, "lo"),
        })

    logged = [r["logged"] for r in rows]
    after_worst = [max(r["after_lo"], r["after_hi"]) for r in rows]
    high = [r for r in rows if r["logged"] >= min_threat]
    elevated_before = [r for r in rows if r["logged"] >= ELEVATED]
    return {
        "trace": str(path),
        "label": header.get("label") or header.get("scenario"),
        "scenario": header.get("scenario"), "os": header.get("os"),
        "retransmit_source": header.get("retransmit_source", "traffic.rs (OS segment counters)"),
        "ticks": len(rows),
        "fit": dict(Counter(r["fit"] for r in rows)),
        "before": benign_metrics(logged),
        "after_worst_case": benign_metrics(after_worst),
        "high_ticks": len(high),
        "high_by_source": dict(Counter("/".join(r["before_sources"]) for r in high)),
        "elevated_by_source": dict(Counter("/".join(r["before_sources"]) for r in elevated_before)),
        "after_elevated_by_source": dict(Counter(
            "/".join(r["after_sources"]) for r in rows if max(r["after_lo"], r["after_hi"]) >= ELEVATED)),
        "max_retransmit_rate": max((r["retransmit_rate"] for r in rows), default=0.0),
        "segments": dict(Counter(segments_sent(t, header)[1] for t in ticks)),
        "rows": rows,
    }


def _fmt_src(d: dict) -> str:
    return ", ".join(f"{k} x{v}" for k, v in sorted(d.items(), key=lambda kv: -kv[1])) or "-"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("traces", nargs="+", type=Path)
    ap.add_argument("--min", type=float, default=0.99, help="'high' threat cut-off (default 0.99)")
    ap.add_argument("--json", type=Path, help="write the full per-tick attribution here")
    ap.add_argument("--rows", action="store_true", help="print every high tick")
    ap.add_argument("--before", default=BEFORE_COMMIT, help=f"detector commit for 'before' (default {BEFORE_COMMIT})")
    args = ap.parse_args()
    DETECTORS["before"] = _before_detector(args.before)
    global BEFORE_FEEDS_UNREACHABLE
    BEFORE_FEEDS_UNREACHABLE = args.before.startswith("41d55e2")

    results = [analyse(p, args.min) for p in args.traces]
    for r in results:
        b, a = r["before"], r["after_worst_case"]
        print(f"\n{r['trace']}  [{r['label']}, {r['os']}, {r['ticks']} ticks]")
        print(f"  replay fidelity: {r['fit']}   max retransmit_rate {r['max_retransmit_rate']:.3f}"
              f" ({r['retransmit_source']})   segments sent: {r['segments']}")
        print(f"  before (logged): elevated {b['B1_elevated']:6.1%}  >=0.99 {b['B2_ge_099']:6.1%}  "
              f"onsets/h {b['B3_onsets_per_hour']:5.1f}")
        print(f"  after (worst):   elevated {a['B1_elevated']:6.1%}  >=0.99 {a['B2_ge_099']:6.1%}  "
              f"onsets/h {a['B3_onsets_per_hour']:5.1f}")
        print(f"  elevated ticks before, by source: {_fmt_src(r['elevated_by_source'])}")
        print(f"  elevated ticks after,  by source: {_fmt_src(r['after_elevated_by_source'])}")
        if args.rows:
            for row in r["rows"]:
                if row["logged"] >= args.min:
                    lay = {k: round(v, 3) for k, v in row["before_layers"].items() if v}
                    print(f"    tick {row['tick']:4} logged {row['logged']:.3f} [{row['fit']}] "
                          f"before {row['before_sources']} -> after {max(row['after_lo'], row['after_hi']):.3f} "
                          f"retx {row['retransmit_rate']:.3f} probe {row['probe_ms_lo']}  {lay}")
    if args.json:
        args.json.write_text(json.dumps(results, indent=1))
        print(f"\nwrote {args.json}")


if __name__ == "__main__":
    main()
