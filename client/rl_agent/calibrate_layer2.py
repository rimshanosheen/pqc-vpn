"""
Week 9 (Member 3 track): ground all five Layer 2 signatures in the SAME
real captures Week 8 already took for Layer 3 -- idle/browsing/beaconing on
a real NIC (en0), bulk_upload/port_scan on loopback -- instead of the
hand-set thresholds every one of them shipped with, none of which had ever
been measured against real traffic.

Why reuse Week 8's pcaps rather than capturing new ones: idle/browsing/
beaconing were already taken on a real NIC (capture_real_traffic.py's own
docstring; only bulk_upload/port_scan are loopback), and the raw packets
are still on disk (`models/real_capture/raw/*.pcap`, gitignored). Layer 2's
inputs -- distinct ports, connection attempts/failures, retransmit rate,
upload/download bytes/sec -- are all derivable from the same packets Layer
3's features already came from. Only MitM jitter needs something passive
capture alone doesn't give for free: round-trip latency. This script gets
it from TCP's own SYN -> SYN/ACK handshake timing for connections THIS
host opened during the capture -- a real, measured path RTT, not an
invented number, and arguably more honest than an active ping probe
inserted after the fact since it's latency the real traffic itself paid.

This is a real-data measurement tool, like train_isolation_forest.py and
capture_real_traffic.py before it -- it does not invent a capture.

Run with: python -m client.rl_agent.calibrate_layer2
"""
import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scapy.all import DNS, IP, TCP, UDP, rdpcap  # noqa: E402

from client.rl_agent.anomaly_detector import (  # noqa: E402
    BandwidthExfiltrationSignature, DNSServerChangeSignature,
    MitMLatencySignature, MITM_JITTER_MS_THRESHOLD, MITM_WINDOW_TICKS,
    PortScanSignature, PORT_SCAN_DISTINCT_PORTS, PORT_SCAN_FAILURE_RATIO,
    RetransmissionSpikeSignature, RETRANS_RATE_THRESHOLD,
)
from client.rl_agent.capture_real_traffic import (  # noqa: E402
    RAW_DIR, TICK_SECONDS, _direction_classifier,
)

REPORT_PATH = Path(__file__).resolve().parent / "models" / "layer2_calibration_report.json"
BOOTSTRAP_RESAMPLES = 2000  # same convention as train_isolation_forest.py

# scenario -> (is_benign, direction_mode) -- same five pcaps Week 8 took.
# attack-shaped scenarios are measured for detection rate, never used to
# set the false-positive floor, mirroring train_isolation_forest.py's own
# benign/attack split.
_SCENARIOS = {
    "idle": (True, "nic"),
    "browsing": (True, "nic"),
    "beaconing": (False, "nic"),
    "bulk_upload": (False, "nc_port"),
    "port_scan": (False, "tcp_flags"),
}


def _tick_buckets(packets, tick_seconds: float) -> dict[int, list]:
    start = float(packets[0].time)
    buckets: dict[int, list] = {}
    for pkt in packets:
        if IP not in pkt:
            continue
        idx = int((float(pkt.time) - start) // tick_seconds)
        buckets.setdefault(idx, []).append(pkt)
    return buckets


def _layer2_features_per_tick(path: Path, mode: str) -> list[dict]:
    """One scenario's pcap -> chronological per-tick Layer 2 inputs:
    distinct_ports, connection_attempts, failed_attempts, retransmit_rate,
    upload_bps, download_bps, latency_ms (None if no handshake completed
    that tick), dns_server (None if no DNS response seen that tick)."""
    packets = rdpcap(str(path))
    if not packets:
        return []
    classify = _direction_classifier(mode, packets)
    buckets = _tick_buckets(packets, TICK_SECONDS)

    # Passive SYN -> SYN/ACK RTT and retransmit detection need the whole
    # capture's chronological order, not just one tick at a time.
    syn_sent: dict[tuple, float] = {}       # (dst, dport, sport) -> time
    seen_segments: set[tuple] = set()        # (src,dst,sport,dport,seq)
    rtt_by_tick: dict[int, list[float]] = {}
    retransmit_by_tick: dict[int, int] = {}
    tcp_count_by_tick: dict[int, int] = {}

    start = float(packets[0].time)
    for pkt in packets:
        if IP not in pkt or TCP not in pkt:
            continue
        idx = int((float(pkt.time) - start) // TICK_SECONDS)
        ip, tcp = pkt[IP], pkt[TCP]
        flags = tcp.flags
        payload_len = len(tcp.payload)
        # A retransmission re-sends DATA at a sequence number already seen.
        # Pure ACKs (no payload) legitimately repeat the same seq forever
        # while there's nothing new to send -- counting those as duplicates
        # would flag almost every idle ACK as a "retransmit". Only
        # data-carrying segments count, both for the denominator and the
        # duplicate check, matching the standard passive definition.
        if payload_len > 0:
            tcp_count_by_tick[idx] = tcp_count_by_tick.get(idx, 0) + 1
            key5 = (ip.src, ip.dst, tcp.sport, tcp.dport, tcp.seq)
            if key5 in seen_segments:
                retransmit_by_tick[idx] = retransmit_by_tick.get(idx, 0) + 1
            else:
                seen_segments.add(key5)

        is_outbound = classify(pkt)
        if is_outbound and "S" in flags and "A" not in flags:
            syn_sent[(ip.dst, tcp.dport, tcp.sport)] = float(pkt.time)
        elif (not is_outbound) and "S" in flags and "A" in flags:
            k = (ip.src, tcp.sport, tcp.dport)
            sent_at = syn_sent.pop(k, None)
            if sent_at is not None:
                rtt_ms = (float(pkt.time) - sent_at) * 1000.0
                rtt_by_tick.setdefault(idx, []).append(rtt_ms)

    rows = []
    last_dns_server = None
    for idx in sorted(buckets):
        pkts = buckets[idx]
        outbound_syn = [p for p in pkts if TCP in p and classify(p)
                         and "S" in p[TCP].flags and "A" not in p[TCP].flags]
        dst_ports = {p[TCP].dport for p in outbound_syn}
        attempts = len(outbound_syn)
        # A SYN counts as failed if the same 3-tuple never left syn_sent
        # (i.e. no matching SYN/ACK arrived during the whole capture).
        failed = sum(
            1 for p in outbound_syn
            if (p[IP].dst, p[TCP].dport, p[TCP].sport) in syn_sent
        )

        upload_bytes = sum(len(p) for p in pkts if classify(p))
        download_bytes = sum(len(p) for p in pkts if not classify(p))

        # The responding server's source IP on any DNS response packet
        # seen this tick.
        dns_responses = [p[IP].src for p in pkts
                          if UDP in p and p[UDP].sport == 53 and DNS in p and p[DNS].qr == 1]
        if dns_responses:
            last_dns_server = dns_responses[0]

        tcp_total = tcp_count_by_tick.get(idx, 0)
        retransmits = retransmit_by_tick.get(idx, 0)

        rtts = rtt_by_tick.get(idx)

        rows.append({
            "distinct_ports": len(dst_ports),
            "connection_attempts": attempts,
            "failed_attempts": failed,
            "retransmit_rate": (retransmits / tcp_total) if tcp_total else 0.0,
            "upload_bps": upload_bytes / TICK_SECONDS,
            "download_bps": download_bytes / TICK_SECONDS,
            "latency_ms": (float(np.mean(rtts)) if rtts else None),
            "dns_server": last_dns_server,
        })
    return rows


def _replay(rows: list[dict]) -> dict[str, list[bool]]:
    """Fresh instances of all five signatures, fed the real per-tick rows in
    chronological order (streak counters and the MitM window need real
    order, not a shuffled bag of ticks)."""
    port_scan = PortScanSignature()
    retrans = RetransmissionSpikeSignature()
    mitm = MitMLatencySignature()
    exfil = BandwidthExfiltrationSignature()
    dns = DNSServerChangeSignature()

    flags: dict[str, list[bool]] = {k: [] for k in
                                     ("port_scan", "retransmission", "mitm_jitter",
                                      "exfiltration", "dns_change")}
    last_latency = None
    for r in rows:
        flags["port_scan"].append(port_scan.update(
            r["distinct_ports"], r["connection_attempts"], r["failed_attempts"])["anomalous"])
        flags["retransmission"].append(retrans.update(r["retransmit_rate"])["anomalous"])
        latency = r["latency_ms"] if r["latency_ms"] is not None else last_latency
        if latency is not None:
            flags["mitm_jitter"].append(mitm.update(latency)["anomalous"])
            last_latency = latency
        else:
            flags["mitm_jitter"].append(False)
        flags["exfiltration"].append(exfil.update(r["upload_bps"], r["download_bps"])["anomalous"])
        if r["dns_server"] is not None:
            flags["dns_change"].append(dns.update(r["dns_server"])["anomalous"])
        else:
            flags["dns_change"].append(False)
    return flags


def _bootstrap_ci(flags: list[bool], b: int = BOOTSTRAP_RESAMPLES, seed: int = 11) -> dict:
    if not flags:
        return {"rate": 0.0, "ci95": [0.0, 0.0]}
    arr = np.array(flags, dtype=float)
    rng = np.random.default_rng(seed)
    n = len(arr)
    means = [rng.choice(arr, size=n, replace=True).mean() for _ in range(b)]
    lo, hi = np.percentile(means, [2.5, 97.5])
    return {"rate": float(arr.mean()), "ci95": [float(lo), float(hi)]}


def main() -> int:
    per_scenario_rows = {}
    for scenario, (is_benign, mode) in _SCENARIOS.items():
        path = RAW_DIR / f"{scenario}.pcap"
        if not path.exists():
            print(f"skipping {scenario}: {path} not found")
            continue
        rows = _layer2_features_per_tick(path, mode)
        per_scenario_rows[scenario] = (is_benign, rows)
        print(f"{scenario}: {len(rows)} ticks parsed into Layer 2 features")

    report = {"current_thresholds": {
        "RETRANS_RATE_THRESHOLD": RETRANS_RATE_THRESHOLD,
        "MITM_JITTER_MS_THRESHOLD": MITM_JITTER_MS_THRESHOLD,
        "PORT_SCAN_DISTINCT_PORTS": PORT_SCAN_DISTINCT_PORTS,
        "PORT_SCAN_FAILURE_RATIO": PORT_SCAN_FAILURE_RATIO,
    }, "scenarios": {}}

    for scenario, (is_benign, rows) in per_scenario_rows.items():
        flags = _replay(rows)
        label = "benign (false-positive rate)" if is_benign else "attack-shaped (detection rate)"
        print(f"\n{scenario} [{label}]:")
        scenario_report = {"is_benign": is_benign, "n_ticks": len(rows), "signatures": {}}
        for sig_name, sig_flags in flags.items():
            stats = _bootstrap_ci(sig_flags)
            print(f"  {sig_name:<15} rate={stats['rate']:.1%} "
                  f"95% CI=[{stats['ci95'][0]:.1%}, {stats['ci95'][1]:.1%}]")
            scenario_report["signatures"][sig_name] = stats
        report["scenarios"][scenario] = scenario_report

        # Raw retransmit_rate distribution is the number the team flagged by
        # name -- report it directly, not just the binary anomalous flag.
        rr = [r["retransmit_rate"] for r in rows]
        if rr:
            print(f"  raw retransmit_rate: mean={np.mean(rr):.1%} "
                  f"max={np.max(rr):.1%} (threshold is {RETRANS_RATE_THRESHOLD:.0%})")

    REPORT_PATH.write_text(json.dumps(report, indent=2))
    print(f"\nwrote {REPORT_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
