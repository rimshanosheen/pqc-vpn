"""
Week 9 (Member 3 track): Layer 2 real-world grounding.

Mirrors Week 8's own test_phase7.py pattern (measured-behaviour floors on
real/real-shaped data, not hand-guessed numbers) but for the five Layer 2
signatures, using the real captures `calibrate_layer2.py` replays them
against: idle/browsing on a real NIC (benign, false-positive floor),
beaconing/bulk_upload/port_scan (attack-shaped, detection floor).

Before this week, RETRANS_RATE_THRESHOLD (0.10) and MITM_JITTER_MS_THRESHOLD
(80.0) had never been measured against anything real. On these real
captures they measured false-positive rates of 0.1-5.3% raw retransmit_rate
(well under the 10% signature threshold already, so the *signature* itself
did not false-fire in this specific measurement -- the real-world "3-39%"
range the team saw came from a different, system-wide OS counter this
single-session capture cannot reproduce, see anomaly_detector.py) and, for
jitter, a real measured 11.7-48.4% false-positive rate against the old
80ms threshold -- a clear, directly-measured, directly-actionable miss.
Both constants were raised; this file pins the post-raise behaviour so a
future change has something real to answer to.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from client.rl_agent.anomaly_detector import (  # noqa: E402
    MITM_JITTER_MS_THRESHOLD, RETRANS_RATE_THRESHOLD,
)
from client.rl_agent.calibrate_layer2 import (  # noqa: E402
    RAW_DIR, _layer2_features_per_tick, _replay,
)

pytestmark = pytest.mark.skipif(
    not RAW_DIR.exists() or not any(RAW_DIR.glob("*.pcap")),
    reason="Week 8/9 real pcap captures not present on this machine "
           "(models/real_capture/raw/*.pcap, gitignored)",
)

_SCENARIOS = {
    "idle": ("nic", True),
    "browsing": ("nic", True),
    "beaconing": ("nic", False),
    "bulk_upload": ("nc_port", False),
    "port_scan": ("tcp_flags", False),
}


@pytest.fixture(scope="module")
def replayed():
    out = {}
    for scenario, (mode, is_benign) in _SCENARIOS.items():
        path = RAW_DIR / f"{scenario}.pcap"
        if not path.exists():
            continue
        rows = _layer2_features_per_tick(path, mode)
        out[scenario] = (is_benign, rows, _replay(rows))
    return out


def test_thresholds_were_actually_raised_from_their_week8_values():
    """Guards against silently reverting the real-grounding this week did --
    both constants should read higher than the pre-Week-9 shipped values."""
    assert RETRANS_RATE_THRESHOLD > 0.10
    assert MITM_JITTER_MS_THRESHOLD > 80.0


@pytest.mark.parametrize("scenario", ["idle", "browsing"])
def test_benign_real_capture_false_positive_floor(replayed, scenario):
    if scenario not in replayed:
        pytest.skip(f"{scenario}.pcap not present")
    _, rows, flags = replayed[scenario]
    for sig_name in ("retransmission", "mitm_jitter", "port_scan", "exfiltration"):
        rate = sum(flags[sig_name]) / len(flags[sig_name]) if flags[sig_name] else 0.0
        assert rate <= 0.10, (
            f"{scenario}: {sig_name} false-positive rate {rate:.1%} on real "
            f"captured traffic exceeds the 10% floor"
        )


def test_port_scan_signature_still_catches_the_real_scan(replayed):
    if "port_scan" not in replayed:
        pytest.skip("port_scan.pcap not present")
    _, rows, flags = replayed["port_scan"]
    rate = sum(flags["port_scan"]) / len(flags["port_scan"])
    assert rate >= 0.95, f"real nmap self-scan detection rate {rate:.1%}"


def test_exfiltration_signature_still_catches_the_real_bulk_upload(replayed):
    if "bulk_upload" not in replayed:
        pytest.skip("bulk_upload.pcap not present")
    _, rows, flags = replayed["bulk_upload"]
    rate = sum(flags["exfiltration"]) / len(flags["exfiltration"])
    assert rate >= 0.80, f"real bulk-upload detection rate {rate:.1%}"


def test_rust_constants_match_the_python_source_of_truth():
    """Manual drift guard: core/src/anomaly/mod.rs hand-copies these two
    constants (no shared build-time source for them, unlike the JSON
    contract vectors) -- parse its source text and assert the literal
    values agree with Python's, so a future edit to one side alone fails
    loudly instead of silently diverging."""
    rust_src = (Path(__file__).resolve().parents[1]
                / "core" / "src" / "anomaly" / "mod.rs").read_text()

    import re
    retrans_match = re.search(
        r"pub const RETRANS_RATE_THRESHOLD: f64 = ([\d.]+);", rust_src)
    mitm_match = re.search(
        r"pub const MITM_JITTER_MS_THRESHOLD: f64 = ([\d.]+);", rust_src)
    assert retrans_match, "RETRANS_RATE_THRESHOLD not found in core/src/anomaly/mod.rs"
    assert mitm_match, "MITM_JITTER_MS_THRESHOLD not found in core/src/anomaly/mod.rs"
    assert float(retrans_match.group(1)) == RETRANS_RATE_THRESHOLD
    assert float(mitm_match.group(1)) == MITM_JITTER_MS_THRESHOLD


# ------------------------------------------------------------------ Week 10
# The floors above count each signature's `anomalous` flag. The policy never
# reads that flag: it reads THREAT, the max of the layers' *scores*, which
# before Week 10 ignored every persistence rule. These pin the score itself
# (evaluation/PREREGISTRATION_threat_fp.md section 3).

from client.rl_agent.anomaly_detector import (  # noqa: E402
    BandwidthExfiltrationSignature, MitMLatencySignature, PortScanSignature,
    RETRANS_RATE_CEILING, RetransmissionSpikeSignature,
)

ELEVATED = 0.5  # PREREGISTRATION.md 4.3


@pytest.fixture(scope="module")
def scored(replayed):
    out = {}
    for scenario, (_, rows, _) in replayed.items():
        sigs = {"port_scan": PortScanSignature(), "retransmission": RetransmissionSpikeSignature(),
                "mitm_jitter": MitMLatencySignature(), "exfiltration": BandwidthExfiltrationSignature()}
        scores = {k: [] for k in sigs}
        last = None
        for r in rows:
            scores["port_scan"].append(sigs["port_scan"].update(
                r["distinct_ports"], r["connection_attempts"], r["failed_attempts"])["threat_score"])
            scores["retransmission"].append(sigs["retransmission"].update(r["retransmit_rate"])["threat_score"])
            scores["exfiltration"].append(sigs["exfiltration"].update(r["upload_bps"], r["download_bps"])["threat_score"])
            latency = r["latency_ms"] if r["latency_ms"] is not None else last
            if latency is not None:
                m = sigs["mitm_jitter"].update(latency)
                if m["ready"]:
                    scores["mitm_jitter"].append(m["threat_score"])
                last = latency
        out[scenario] = scores
    return out


def _elevated_rate(xs):
    return sum(x >= ELEVATED for x in xs) / len(xs) if xs else 0.0


@pytest.mark.parametrize("scenario", ["idle", "browsing"])
def test_benign_real_capture_score_stays_below_elevated(scored, scenario):
    if scenario not in scored:
        pytest.skip(f"{scenario}.pcap not present")
    for sig_name, xs in scored[scenario].items():
        assert _elevated_rate(xs) <= 0.01, (
            f"{scenario}: {sig_name} score >= {ELEVATED} on {_elevated_rate(xs):.1%} of real benign ticks")


def test_real_scan_and_upload_still_raise_the_score(scored):
    if "port_scan" in scored:
        assert _elevated_rate(scored["port_scan"]["port_scan"]) >= 0.95
    if "bulk_upload" in scored:
        assert _elevated_rate(scored["bulk_upload"]["exfiltration"]) >= 0.80


def test_week10_constants_match_the_python_source_of_truth():
    """Same manual drift guard as above, for the Week 10 constants."""
    import re
    import client.rl_agent.anomaly_detector as ad
    rust_src = (Path(__file__).resolve().parents[1] / "core" / "src" / "anomaly" / "mod.rs").read_text()
    for name, kind in [("SCORE_PERSIST_WINDOW", int), ("SCORE_PERSIST_K", int),
                       ("RETRANS_BASELINE_WINDOW", int), ("RETRANS_BASELINE_WARMUP", int),
                       ("RETRANS_BASELINE_MAD_K", float), ("RETRANS_RATE_CEILING", float)]:
        m = re.search(rf"pub const {name}: \w+ = ([\d.]+);", rust_src)
        assert m, f"{name} not found in core/src/anomaly/mod.rs"
        assert kind(m.group(1)) == getattr(ad, name), name
    assert RETRANS_RATE_CEILING > RETRANS_RATE_THRESHOLD
