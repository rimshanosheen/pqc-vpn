"""
Week 11 (Member 3): THREAT false alarms on Member 2's Windows laptop.

Member 2 ran `record_detector.rs` for 30 min on a Jazz 4G hotspot and 30
min on eduroam, plus a self-targeted scan and upload
(`evaluation/raw/member2/`). On the Week 10 detector THREAT was elevated
(>= 0.5) on 22-24% of benign ticks. Four causes, each pinned here:

1. retransmission: idle ticks send a handful of segments, so one retransmit
   reads as 25-100% -> no reading below RETRANS_MIN_SEGMENTS;
2. MitM: ordinary 4G congestion episodes (several 400-700 ms pings for
   up to ~25 s) -> trimmed-range jitter over 5 ticks, counted when elevated
   in 6 of the last 9 windows;
3. Layer 1: a per-tick traffic-statistics z-score saturates on ordinary
   bursts and catches no sustained attack -> capped at LAYER1_MAX_SCORE;
4. exfiltration: invisible on <= 0.77 MB/s uplinks under a 2 MB/s line ->
   a second, sustained path at 256 KB/s over 3 of 4 ticks (the 2 MB/s
   burst path is unchanged, so 1-2 tick fast-link uploads are still caught);
plus the port-scan score, which could never exceed 0.714.

Member 2's traces are the *tuning* set for these changes
(evaluation/PREREGISTRATION_threat_fp_2.md); passing them is a regression
pin, not evidence the targets hold elsewhere. The held-out check is the
re-recording that pre-registration names.
"""
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "evaluation" / "analysis"))

import client.rl_agent.anomaly_detector as ad  # noqa: E402
from client.rl_agent.anomaly_detector import (  # noqa: E402
    ANOMALOUS_THREAT_THRESHOLD, AnomalyCombiner, BandwidthExfiltrationSignature, LAYER1_MAX_SCORE,
    MitMLatencySignature, PortScanSignature, RETRANS_MIN_SEGMENTS,
    RetransmissionSpikeSignature, ZScoreBaseline,
)

M2 = ROOT / "evaluation" / "raw" / "member2"
BENIGN = ["win-jazz-hotspot-benign.jsonl", "win-hotspot-then-eduroam-benign.jsonl"]
ATTACKS = "win-eduroam-attacks.jsonl"


# ---------------------------------------------------------------- unit rules

def test_a_few_segments_is_no_retransmit_reading():
    sig = RetransmissionSpikeSignature()
    for rate in (1.0, 0.5, 1.0, 0.6667, 1.0):
        r = sig.update(rate, segments_sent=3)
        assert r["threat_score"] == 0.0
        assert not r["anomalous"]


def test_a_real_retransmit_storm_still_fires():
    sig = RetransmissionSpikeSignature()
    for _ in range(3):
        r = sig.update(0.6, segments_sent=400)
    assert r["anomalous"]
    assert r["threat_score"] >= 0.5


def test_unknown_segment_count_keeps_the_week10_behaviour():
    a, b = RetransmissionSpikeSignature(), RetransmissionSpikeSignature()
    for rate in (0.0, 0.6, 0.6, 0.1):
        assert a.update(rate) == b.update(rate, segments_sent=None)


def test_too_few_segments_stay_out_of_the_adaptive_baseline():
    sig = RetransmissionSpikeSignature()
    for _ in range(30):
        sig.update(1.0, segments_sent=RETRANS_MIN_SEGMENTS - 1)
    assert len(sig._history) == 0


def test_a_fully_failed_scan_scores_one():
    """Member 2's 50-port scan: 50 distinct ports, 50 of 50 failed. Week 10
    scored it 0.714 at most (a failure ratio of 1.4 was needed for 1.0)."""
    r = PortScanSignature().update(distinct_ports=50, connection_attempts=50, failed_attempts=50)
    assert r["anomalous"]
    assert r["threat_score"] == pytest.approx(1.0)


def test_a_scan_is_credited_to_port_scan_not_its_syn_retries():
    comb = AnomalyCombiner(layer3=_NoLayer3())
    quiet = dict(latency=60.0, packet_rate=150.0, packet_size=600.0, distinct_ports=1,
                 connection_attempts=2, failed_attempts=0, retransmit_rate=0.0,
                 latency_ms=60.0, upload_bytes_per_sec=2000.0, download_bytes_per_sec=9000.0,
                 dns_server="10.0.0.1", tcp_segments_sent=200)
    comb.update(0.1, **quiet)
    r = comb.update(0.1, **{**quiet, "distinct_ports": 50, "connection_attempts": 50,
                            "failed_attempts": 50, "retransmit_rate": 1.0, "tcp_segments_sent": 120})
    assert r["threat_score"] == pytest.approx(1.0)
    assert r["detail"]["source"] == "port_scan"


def test_layer1_alone_never_reaches_elevated():
    z = ZScoreBaseline(window=20)
    for i in range(20):
        z.update(latency=20.0 + (i % 3), packet_rate=50.0 + i, packet_size=500.0)
    for spike in (5000.0, 9000.0, 1e6):
        r = z.update(latency=spike, packet_rate=1e5, packet_size=1500.0)
        assert r["anomalous"]
        assert r["threat_score"] == pytest.approx(LAYER1_MAX_SCORE)
    assert LAYER1_MAX_SCORE < 0.5


def test_a_four_g_congestion_episode_is_not_mitm():
    """Ticks 47-66 of Member 2's hotspot run, verbatim (ms; None = lost
    probe, fed as the last reachable reading the way threat.rs does)."""
    sig = MitMLatencySignature()
    last = 0.0
    for ms in [64, 109, 713, 636, 284, 213, 75, 622, 68, 104, 81, 106, 221, None,
               584, 357, 448, 500, 130, 174]:
        last = last if ms is None else float(ms)
        assert sig.update(last)["threat_score"] < 0.5


def test_a_persistent_relay_is_still_mitm():
    """Latency alternating 60/460 ms for a minute: a relay adding variable
    delay. Reaches the elevated band once it has lasted ~45 s."""
    sig = MitMLatencySignature()
    scores = [sig.update(60.0 + (i % 3)) ["threat_score"] for i in range(20)]
    scores += [sig.update(60.0 + 400.0 * (i % 2))["threat_score"] for i in range(14)]
    assert max(scores[:20]) < 0.05
    assert scores[-1] >= 0.5


def test_a_fast_link_upload_over_in_one_tick_is_still_caught():
    """The VM's injected 200 MB uploads finish in 1-2 ticks; the 2 MB/s
    burst path (unchanged from Week 10) catches them on the first tick."""
    sig = BandwidthExfiltrationSignature()
    sig.update(2_000, 9_000)
    assert sig.update(30_000_000, 200_000)["threat_score"] == pytest.approx(1.0)


def test_a_two_tick_upload_burst_is_not_exfiltration():
    """Eduroam ticks 109-110 of Member 2's benign run: 598 then 993 KB/s up,
    ratio 10-12, then quiet."""
    sig = BandwidthExfiltrationSignature()
    for up, down in [(1_000, 9_000), (598_000, 60_000), (993_000, 84_000), (2_000, 9_000), (1_500, 7_000)]:
        assert sig.update(up, down)["threat_score"] < 0.5


def test_week11_constants_match_the_python_source_of_truth():
    rust_src = (ROOT / "core" / "src" / "anomaly" / "mod.rs").read_text()
    for name, kind in [("RETRANS_MIN_SEGMENTS", int), ("MITM_WINDOW_TICKS", int),
                       ("MITM_PERSIST_WINDOW", int), ("MITM_PERSIST_K", int),
                       ("EXFIL_UPLOAD_BPS_THRESHOLD", float), ("EXFIL_CONSECUTIVE_TICKS", int),
                       ("EXFIL_SUSTAINED_BPS_THRESHOLD", float), ("EXFIL_SUSTAINED_TICKS", int),
                       ("EXFIL_PERSIST_WINDOW", int), ("EXFIL_PERSIST_K", int),
                       ("LAYER1_MAX_SCORE", float), ("ANOMALOUS_THREAT_THRESHOLD", float)]:
        m = re.search(rf"pub const {name}: \w+ = ([\d._]+);", rust_src)
        assert m, f"{name} not found in core/src/anomaly/mod.rs"
        assert kind(m.group(1).replace("_", "")) == getattr(ad, name), name


# ---------------------------------------------------- Member 2's traces (tuning set)

class _NoLayer3:
    def update(self, features):
        return {"anomalous": False, "threat_score": 0.0, "ready": False, "detail": {}}


@pytest.fixture(scope="module")
def replays():
    import attribute_threat as at
    out = {}
    for name in BENIGN + [ATTACKS]:
        header, ticks = at.load(M2 / name)
        out[name] = (ticks, at.replay(ticks, "after", "lo", header))
    return out


@pytest.mark.parametrize("name", BENIGN)
def test_member2_benign_sessions_meet_the_targets(replays, name):
    import attribute_threat as at
    ticks, rows = replays[name]
    m = at.benign_metrics([r["threat"] for r in rows])
    assert m["B1_elevated"] <= 0.01, m
    assert m["B2_ge_099"] <= 0.005, m
    assert m["onsets"] == 0, m
    # What's left is a network switch, never a noise-driven layer.
    for r in rows:
        if r["threat"] >= 0.5:
            assert r["source"] in ("dns_change", "exfiltration"), r


@pytest.mark.parametrize("name", BENIGN + [ATTACKS])
def test_the_anomalous_badge_means_threat_is_elevated(replays, name):
    """The dashboard's red "anomalous" badge reads the combined flag. Before
    this rule it was "any ready layer flagged", which lit it on 35 and 28 of
    360 benign ticks (Layer 1's capped hits, MitM's pre-persistence flag)
    while THREAT stayed below 0.5. Now flag <=> THREAT >= 0.5, tick for tick."""
    ticks, rows = replays[name]
    for t, r in zip(ticks, rows):
        assert r["anomalous"] is (r["threat"] >= ANOMALOUS_THREAT_THRESHOLD), (name, t["tick"], r)
    if name in BENIGN:
        assert sum(r["anomalous"] for r in rows) <= 2
        assert not any(r["anomalous"] and r["source"] in ("layer1", "mitm_latency") for r in rows)


def test_member2_attacks_are_caught_and_credited(replays):
    ticks, rows = replays[ATTACKS]
    by_tick = {t["tick"]: r for t, r in zip(ticks, rows)}
    # Port scan, 09:23:07-09:23:20 UTC: caught on the first tick.
    assert by_tick[12]["threat"] == pytest.approx(1.0)
    assert by_tick[12]["source"] == "port_scan"
    # Upload, 09:25:00-09:25:20 UTC (ticks 35-39): Week 10 peaked at 0.29.
    upload = [by_tick[t] for t in range(35, 41)]
    assert sum(r["threat"] >= 0.5 for r in upload) >= 3
    assert all(r["source"] == "exfiltration" for r in upload if r["threat"] >= 0.5)
    # Nothing else in the 6 minutes is elevated.
    others = [r for t, r in by_tick.items() if t != 12 and not 35 <= t <= 41]
    assert all(r["threat"] < 0.5 for r in others)


def test_member2_traces_replay_the_week10_client_exactly():
    """The replay is the real client: the Week 10 detector reproduces the
    logged THREAT on the traces it recorded (one tick of 792 differs, from
    the recorder's unlogged warm-up sample)."""
    import attribute_threat as at
    at.DETECTORS["before"] = at._before_detector(at.BEFORE_COMMIT)
    exact = total = 0
    for name in BENIGN + [ATTACKS]:
        header, ticks = at.load(M2 / name)
        rows = at.replay(ticks, "before", "lo", header)
        exact += sum(abs(r["threat"] - t["threat"]) <= 1e-3 for r, t in zip(rows, ticks))
        total += len(ticks)
    assert exact >= total - 1
