"""Statistics used by every Week 10 table, defined once.

All of it is pre-registered in evaluation/PREREGISTRATION.md section 6; a
change here is a change to the analysis plan and has to be logged there as a
deviation.
"""
from __future__ import annotations

import numpy as np

N_BOOT = 2000
SEED = 20261130


def percentiles(x) -> dict:
    x = np.asarray(x, dtype=float)
    if x.size == 0:
        return {"n": 0, "p50": None, "p95": None, "p99": None, "mean": None}
    return {
        "n": int(x.size),
        "p50": float(np.percentile(x, 50)),
        "p95": float(np.percentile(x, 95)),
        "p99": float(np.percentile(x, 99)),
        "mean": float(x.mean()),
    }


def bootstrap_ci(x, stat=np.median, level: float = 0.95, n_boot: int = N_BOOT, seed: int = SEED):
    """Percentile bootstrap CI of `stat` over the 1-D sample `x`."""
    x = np.asarray(x, dtype=float)
    if x.size < 2:
        return (None, None)
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, x.size, size=(n_boot, x.size))
    boots = np.apply_along_axis(stat, 1, x[idx])
    a = (1 - level) / 2
    return (float(np.quantile(boots, a)), float(np.quantile(boots, 1 - a)))


def hodges_lehmann(d) -> float:
    """One-sample Hodges-Lehmann estimator: the median of all Walsh averages
    (d_i + d_j)/2, i <= j. For paired differences it estimates the median
    shift, and unlike the mean it is not dragged by the heavy right tail the
    pilot measured (ML-DSA rejection sampling, Wi-Fi retransmits)."""
    d = np.asarray(d, dtype=float)
    if d.size == 0:
        return float("nan")
    i, j = np.triu_indices(d.size)
    return float(np.median((d[i] + d[j]) / 2.0))


def paired_hl(a, b, level: float = 0.95, n_boot: int = N_BOOT, seed: int = SEED) -> dict:
    """HL estimate of the paired shift b - a, with a bootstrap CI over pairs."""
    d = np.asarray(b, dtype=float) - np.asarray(a, dtype=float)
    lo, hi = bootstrap_ci(d, hodges_lehmann, level=level, n_boot=n_boot, seed=seed)
    return {"n_pairs": int(d.size), "hl": hodges_lehmann(d), "ci_lo": lo, "ci_hi": hi, "level": level}


def tost_equivalent(a, b, margin: float, n_boot: int = N_BOOT, seed: int = SEED) -> dict:
    """Two one-sided tests at alpha = 0.05, via the 90% bootstrap CI of the
    paired HL shift: equivalent iff the whole 90% CI lies inside +/- margin."""
    r = paired_hl(a, b, level=0.90, n_boot=n_boot, seed=seed)
    r["margin"] = margin
    r["equivalent"] = (
        r["ci_lo"] is not None and -margin < r["ci_lo"] and r["ci_hi"] < margin
    )
    return r
