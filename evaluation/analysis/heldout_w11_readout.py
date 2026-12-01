"""
Week 11 held-out read-out (Member 3): extra columns beside the frozen
attribute_threat.py, which it imports and does not change.

attribute_threat.py's "before (logged)" column is the THREAT the live client
logged. For Member 2's v3 held-out traces, that is the Week 11 Rust detector,
not Week 10. So this script reports, per trace:
  - parity: logged Rust v11 THREAT vs the Python v11 replay, tick by tick;
  - the Week 10 detector (397d973) replayed on the same ticks (true "before");
  - Week 11 metrics, attribution and per-layer maxima;
  - attack-trace floors (PREREGISTRATION_threat_fp_2.md section 6).

    python evaluation/analysis/heldout_w11_readout.py <trace.jsonl>...
"""
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import attribute_threat as A  # noqa: E402

A.DETECTORS["before"] = A._before_detector(A.BEFORE_COMMIT)
A.BEFORE_FEEDS_UNREACHABLE = A.BEFORE_COMMIT.startswith("41d55e2")


def readout(path: Path) -> dict:
    header, ticks = A.load(path)
    after = A.replay(ticks, "after", "lo", header)
    before = A.replay(ticks, "before", "lo", header)
    logged = [float(t["threat"]) for t in ticks]
    diffs = [abs(a["threat"] - l) for a, l in zip(after, logged)]
    after_t = [a["threat"] for a in after]
    layer_max = {n: max((a["layers"][n] or 0.0) for a in after) for n in A.LAYER_ORDER}
    elevated = [(t["tick"], t["t_unix_ms"], a["source"], round(a["threat"], 3))
                for t, a in zip(ticks, after) if a["threat"] >= A.ELEVATED]
    return {
        "trace": path.name, "ticks": len(ticks), "header_v": header.get("v"),
        "segments_logged": sum(t.get("tcp_segments_sent") is not None for t in ticks),
        "parity_exact_1e-3": sum(d <= 1e-3 for d in diffs), "parity_max_abs_diff": max(diffs),
        "week10_replay": A.benign_metrics([b["threat"] for b in before]),
        "week10_elevated_by_source": dict(Counter(b["source"] for b in before if b["threat"] >= A.ELEVATED)),
        "week11_replay": A.benign_metrics(after_t),
        "week11_logged": A.benign_metrics(logged),
        "week11_max_threat": max(after_t),
        "week11_layer_max": layer_max,
        "week11_ticks_ge": {x: sum(v >= x for v in after_t) for x in (0.3, 0.4, 0.45)},
        "week11_elevated_ticks": elevated,
    }


if __name__ == "__main__":
    out = [readout(Path(p)) for p in sys.argv[1:]]
    print(json.dumps(out, indent=1, default=str))
