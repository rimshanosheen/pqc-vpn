"""Week 13: the 60 s scan rule. tests/scan_window_cases.json is shared with the
Rust port (core/src/anomaly/mod.rs), so the two cannot drift apart."""
import json
from pathlib import Path

import pytest

from client.rl_agent.anomaly_detector import (
    ANOMALOUS_THREAT_THRESHOLD, PortScanSignature, scan_window_score,
)

CASES = json.loads((Path(__file__).parent / "scan_window_cases.json").read_text())


@pytest.mark.parametrize("c", CASES, ids=lambda c: c["why"])
def test_scan_window_rule(c):
    args = (c["ports"], c["hosts"], c["new"], c["failed"])
    assert scan_window_score(*args) == pytest.approx(c["score"])
    r = PortScanSignature().update(1, 1, 0, *args)
    assert r["anomalous"] == (c["score"] >= ANOMALOUS_THREAT_THRESHOLD)


def test_without_the_window_the_old_rule_is_unchanged():
    r = PortScanSignature().update(40, 40, 38)
    assert r["anomalous"] and r["threat_score"] > 0.9
    assert not PortScanSignature().update(11, 11, 11)["anomalous"]
