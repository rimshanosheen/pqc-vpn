# client/rl_agent/anomaly_detector.py
"""
Anomaly detection pipeline (proposal section 3.3).

Layer 1 (always-active statistical Z-score baseline over latency, packet
rate, and packet size), Layer 2 (rule-based signatures for known attack
patterns, active below 70% CPU), Layer 3 (Isolation Forest over per-tick
traffic shape, active below 40% CPU), and the combiner that folds all
three together under their respective CPU gates (`AnomalyCombiner`) are
implemented here. `IsolationForestLayer` itself is trained by
`train_isolation_forest.py`.

Every class in this module takes plain numeric inputs and is decoupled
from psutil / live sourcing, the same way ZScoreBaseline always has been —
`AnomalyCombiner` is no exception: it still takes plain numbers for every
layer's metrics (including `cpu_load`, for the gate itself). Wiring a real
network/packet-capture source into those inputs is separate, later work —
see the combiner's own docstring.
"""
import json
from collections import deque
from pathlib import Path

import numpy as np

Z_SCORE_THRESHOLD = 3.0

# Week 11 (Member 3): Layer 1 alone can no longer make THREAT "elevated"
# (>= 0.5). Its score is the squashed Z-score scaled into [0, 0.4].
#
# Why, measured on every benign recording (Member 2's Windows laptop on a
# Jazz 4G hotspot and on eduroam, this Mac on Wi-Fi + WARP) and pre-
# registered in evaluation/PREREGISTRATION_threat_fp_2.md:
#   - per tick, Layer 1 saturated on 18-24 ticks per 30 min, from all three
#     metrics, because ordinary traffic is bursty (packet rate 2-7,000/s in
#     one session). Robust (median/MAD) and log-space versions were worse
#     or no better: a robust baseline makes every burst *more* of an outlier;
#   - injected into those same recordings, a sustained +300 ms latency shift
#     reached 0.5 on 3 of 24 ticks and a 20x packet-rate flood on 0 of 24:
#     a sustained change joins the window and becomes the baseline. So the
#     per-tick test catches single-tick outliers, which on a real network
#     are bursts;
#   - a change-point version (short median vs session baseline) does catch
#     sustained shifts, but fired as often on the benign ones a real session
#     has (switching networks, starting a download).
# A traffic-statistics baseline can't tell usage from attack, so it can say
# "unusual" (up to 0.4: it still adds to THREAT, still sets `anomalous`,
# still shows in the per-layer breakdown) but not "under attack". Named
# signatures (Layer 2) and Layer 3 still reach 1.0. Note the consequence:
# with Layer 2 gated off (cpu >= LAYER2_CPU_GATE) and no Layer 3 packets,
# THREAT stays <= 0.4.
LAYER1_MAX_SCORE = 0.4


class ZScoreBaseline:
    """Rolling mean/std baseline per metric. Flags any sample whose
    Z-score exceeds Z_SCORE_THRESHOLD. Needs `window` samples before
    it can make a judgement — returns not-anomalous until then, since
    there isn't enough history to say otherwise."""

    def __init__(self, window: int = 50):
        self.window = window
        self._history = {
            "latency": deque(maxlen=window),
            "packet_rate": deque(maxlen=window),
            "packet_size": deque(maxlen=window),
        }

    def _z_score(self, metric: str, value: float) -> float:
        hist = self._history[metric]
        if len(hist) < 2:
            return 0.0
        mean = np.mean(hist)
        std = np.std(hist)
        if std == 0:
            return 0.0
        return abs((value - mean) / std)

    def update(self, latency: float, packet_rate: float, packet_size: float) -> dict:
        """Feed one sample, get back per-metric Z-scores and a combined
        threat_score in [0, 1]. History is updated with the new sample
        after scoring it, so the sample itself doesn't inflate its own
        baseline."""
        scores = {
            "latency": self._z_score("latency", latency),
            "packet_rate": self._z_score("packet_rate", packet_rate),
            "packet_size": self._z_score("packet_size", packet_size),
        }

        self._history["latency"].append(latency)
        self._history["packet_rate"].append(packet_rate)
        self._history["packet_size"].append(packet_size)

        max_z = max(scores.values())
        anomalous = max_z > Z_SCORE_THRESHOLD
        # squash to [0,1] (anything at/above 2x threshold saturates), then
        # scale into [0, LAYER1_MAX_SCORE] (Week 11, above)
        threat_score = LAYER1_MAX_SCORE * float(np.clip(max_z / (Z_SCORE_THRESHOLD * 2), 0.0, 1.0))

        return {
            "anomalous": anomalous,
            "threat_score": threat_score,
            "z_scores": scores,
            "ready": len(self._history["latency"]) >= self.window,
        }


# ------------------------------------------------------------- Layer 2
#
# Layer 1 is a statistical baseline: it learns what "normal" looks like for
# *this* session and flags deviation from it. Layer 2 is the opposite kind
# of check — a fixed rule standing in for a specific, named attack pattern,
# independent of any per-session baseline. Each class below returns the
# same key set as ZScoreBaseline (minus the metric-specific z_scores,
# replaced by a generic `detail`) so the Week 6 combiner can fold all six
# detectors together without knowing which rule produced which number.

def _ratio_score(value: float, threshold: float, ceiling: float = 2.0) -> float:
    """Squash a rule-based metric to [0, 1]: 0 at zero, saturating to 1.0
    once `value` reaches `ceiling`x the trigger threshold. Same squash shape
    ZScoreBaseline already uses for its Z-score (`max_z / (threshold * 2)`),
    generalized once here instead of five copies of the same clip-and-divide
    — and it keeps every Layer 2 class's threat_score calibrated the same
    way Layer 1's already is."""
    if threshold <= 0:
        return 0.0
    return float(np.clip(value / (threshold * ceiling), 0.0, 1.0))


PORT_SCAN_DISTINCT_PORTS = 15
# A legitimate client touches a handful of well-known ports per 5s tick (a
# page load hits 80/443 and maybe a couple more); 15 is comfortably above
# that and comfortably below even a conservative scan's per-tick footprint.
PORT_SCAN_FAILURE_RATIO = 0.7
# SYN scans deliberately never complete the handshake; ordinary flaky-network
# failures are rarely a majority of attempts. 0.7 catches the scan pattern
# while tolerating transient real-world failure noise.


# Week 13: the same question over the last 60 s of connections. A real nmap
# opens about 10 at a time, so the per-tick rule above missed 49 of 50 scans
# (evaluation/SCAN_COUNT_RESULTS.md). Limits set from normal use before the lab
# run (evaluation/SCAN_LIMITS_PRESET.md); provisional until checked on
# recordings made with the 0.5 s connection reader.
SCAN_WINDOW_PORTS = 25
SCAN_WINDOW_HOSTS = 30
SCAN_WINDOW_FAILURE_RATIO = 0.5   # for hosts only: browsing reaches many hosts too


def scan_window_score(ports: int, hosts: int, new: int, failed: int) -> float:
    """0 below the limits (normal use adds nothing to THREAT), 0.5 at a limit,
    1.0 at twice a limit."""
    score = 0.0
    if ports >= SCAN_WINDOW_PORTS:
        score = _ratio_score(ports, SCAN_WINDOW_PORTS)
    if hosts >= SCAN_WINDOW_HOSTS and new and failed / new >= SCAN_WINDOW_FAILURE_RATIO:
        score = max(score, _ratio_score(hosts, SCAN_WINDOW_HOSTS))
    return score


class PortScanSignature:
    """Fanout + failure rate: many distinct destination ports touched in one
    tick, most of which never complete — the signature of a SYN scan rather
    than normal multi-service traffic. No rolling window: the fanout is
    already visible within a single 5-second tick, so this is a per-tick
    rule, not a multi-tick statistic (`ready` is always True).

    Week 13: the caller may also pass the counts for the last 60 s
    (`scan_window_score`); the stronger of the two answers counts."""

    def update(self, distinct_ports: int, connection_attempts: int,
               failed_attempts: int, ports_60s: int = 0, hosts_60s: int = 0,
               new_60s: int = 0, failed_60s: int = 0) -> dict:
        window_score = scan_window_score(ports_60s, hosts_60s, new_60s, failed_60s)
        failure_ratio = failed_attempts / connection_attempts if connection_attempts else 0.0
        port_score = _ratio_score(distinct_ports, PORT_SCAN_DISTINCT_PORTS)
        # Week 11: saturates at a 100% failure ratio. With the usual 2x
        # ceiling it needed a ratio of 1.4, which can't happen, so a scan
        # whose every probe failed scored at most 0.714 (Member 2's
        # 50-port scan: 0.71, and THREAT was credited to retransmission).
        failure_score = _ratio_score(failure_ratio, PORT_SCAN_FAILURE_RATIO,
                                     ceiling=1.0 / PORT_SCAN_FAILURE_RATIO)
        # Both conditions must hold — high fanout alone isn't a scan if every
        # connection also succeeds (e.g. a legitimately chatty application).
        anomalous = (distinct_ports >= PORT_SCAN_DISTINCT_PORTS
                     and failure_ratio >= PORT_SCAN_FAILURE_RATIO)
        return {
            "anomalous": anomalous or window_score > 0,
            "threat_score": max(min(port_score, failure_score), window_score),
            "ready": True,
            "detail": {"distinct_ports": distinct_ports, "failure_ratio": failure_ratio,
                       "window_score": window_score},
        }


# Week 9 (Member 3 track): raised from 0.10 after real-world grounding
# surfaced a genuine measurement-surface gap, not just a bad number. The
# live reading is a SYSTEM-WIDE OS TCP-retransmit counter (traffic.rs:
# GetTcpStatisticsEx / /proc/net/snmp -- every process, not this session),
# and Member 1's real Windows laptop on real Wi-Fi measured 3-39% on that
# counter during ordinary (non-attack) use. `calibrate_layer2.py` replayed
# the SAME real Wi-Fi captures Layer 3 uses (idle/browsing/beaconing on
# en0) through this signature, but passively, from one machine's own
# packet-level retransmitted-data-segment rate -- a *different* population
# than a whole-machine OS counter -- and measured only 0.1-5.3% there.
# Neither number alone is a reliable calibration target: one may undercount
# (a single clean session's own flows vs. everything the OS saw) and the
# other is a single real sample, not a distribution. 0.25 is an interim,
# documented compromise -- comfortably above both measured "ordinary
# degraded Wi-Fi" ranges so routine congestion stops false-firing, while
# still catching disruption toward the severe end of what was actually
# observed. The real fix is a per-session adaptive baseline (Layer 1's own
# approach, applied to this metric) rather than one fixed global number
# across every real network's own ordinary induction into this problem;
# flagged here as follow-up, not done this week.
RETRANS_RATE_THRESHOLD = 0.25
RETRANS_CONSECUTIVE_TICKS = 2
# One elevated tick is a plausible one-off blip. Requiring two ticks in a
# row is what makes this a *sustained-disruption* signature rather than a
# re-implementation of Layer 1's single-sample Z-score on a new metric.


# Week 10 (Member 3): the two noise-driven signatures below contribute to
# THREAT only when their score persists. Before this, the 2-tick rules above
# gated just the `anomalous` flag, which the policy never reads; the score
# the policy does read was each tick's raw ratio, so one lost ping or one
# bad retransmit sample set THREAT = 1.0. See
# evaluation/PREREGISTRATION_threat_fp.md section 5.
SCORE_PERSIST_WINDOW = 3
SCORE_PERSIST_K = 2


def _persistent_score(recent: "deque[float]", k: int = SCORE_PERSIST_K) -> float:
    """k-th largest of the recent raw scores (0.0 with fewer than k): the
    level reached on at least k of the last `recent.maxlen` ticks."""
    if len(recent) < k:
        return 0.0
    return sorted(recent, reverse=True)[k - 1]


# Week 10 (Member 3): per-session adaptive threshold -- the follow-up the
# Week 9 comment above deferred. A robust baseline (median + K x scaled MAD)
# of this session's own recent rates, so a network whose ordinary rate is
# high stops reading as an attack, clipped to [RETRANS_RATE_THRESHOLD,
# RETRANS_RATE_CEILING]: the floor keeps today's sensitivity on clean
# networks, the ceiling keeps a slow attack from teaching the baseline that
# resending half of all segments is normal. Fixed floor until WARMUP rates.
RETRANS_BASELINE_WINDOW = 60      # ticks: 5 min at 5 s
RETRANS_BASELINE_WARMUP = 12      # ticks: 1 min
RETRANS_BASELINE_MAD_K = 4.0
RETRANS_RATE_CEILING = 0.50
_MAD_TO_SIGMA = 1.4826            # MAD -> std under normality


def retransmit_threshold(history) -> float:
    """The adaptive threshold for the next sample, from rates seen so far
    (the sample being judged is not in `history`, as in ZScoreBaseline)."""
    if len(history) < RETRANS_BASELINE_WARMUP:
        return RETRANS_RATE_THRESHOLD
    h = np.asarray(history, dtype=np.float64)
    med = float(np.median(h))
    mad = float(np.median(np.abs(h - med)))
    thr = med + RETRANS_BASELINE_MAD_K * _MAD_TO_SIGMA * mad
    return float(min(max(thr, RETRANS_RATE_THRESHOLD), RETRANS_RATE_CEILING))


# Week 11 (Member 3): a rate needs a sample behind it. Member 2's Windows
# traces: every tick with a rate >= 0.25 was an exact small fraction (1/1,
# 1/2, 1/3, 1/4, 2/3...), i.e. an idle laptop sent a handful of TCP
# segments that tick and one retransmit read as 25-100%. Below this many
# segments sent, the tick has no retransmit reading: it scores 0, breaks a
# streak, and stays out of the adaptive baseline. At 50 segments a true 5%
# rate has a binomial std of 3.1%, so the 0.25 floor is > 6 std above it.
# Pre-registered: evaluation/PREREGISTRATION_threat_fp_2.md.
RETRANS_MIN_SEGMENTS = 50


class RetransmissionSpikeSignature:
    """Sustained elevated TCP retransmission rate against this session's own
    baseline. `anomalous`: the streak rule (consecutive ticks over the
    threshold). `threat_score`: the 2-of-3 persistent ratio score.

    `segments_sent` is the number of TCP segments sent this tick (the
    rate's denominator). Fewer than RETRANS_MIN_SEGMENTS: no reading.
    None means the caller doesn't know it (callers written before Week
    11); the rate is then taken at face value, as it was."""

    def __init__(self, consecutive_ticks: int = RETRANS_CONSECUTIVE_TICKS):
        self.consecutive_ticks = consecutive_ticks
        self._streak = 0
        self._history = deque(maxlen=RETRANS_BASELINE_WINDOW)
        self._recent = deque(maxlen=SCORE_PERSIST_WINDOW)

    def update(self, retransmit_rate: float, segments_sent: int | None = None) -> dict:
        threshold = retransmit_threshold(self._history)
        if segments_sent is not None and segments_sent < RETRANS_MIN_SEGMENTS:
            self._streak = 0
            self._recent.append(0.0)
            return {
                "anomalous": False,
                "threat_score": _persistent_score(self._recent),
                "ready": True,
                "detail": {"retransmit_rate": retransmit_rate, "threshold": threshold,
                           "raw_score": 0.0, "streak": 0, "too_few_segments": segments_sent},
            }
        self._history.append(retransmit_rate)
        if retransmit_rate >= threshold:
            self._streak += 1
        else:
            self._streak = 0
        anomalous = self._streak >= self.consecutive_ticks
        raw = _ratio_score(retransmit_rate, threshold)
        self._recent.append(raw)
        return {
            "anomalous": anomalous,
            "threat_score": _persistent_score(self._recent),
            "ready": True,
            "detail": {"retransmit_rate": retransmit_rate, "threshold": threshold,
                       "raw_score": raw, "streak": self._streak},
        }


# Week 9 (Member 3 track): raised from 80.0, which turned out to be far
# below real noise. `calibrate_layer2.py` measured passive jitter (max-min
# RTT over a 3-tick window, from real TCP SYN -> SYN/ACK round trips on the
# SAME real-Wi-Fi captures idle/browsing/beaconing already used for Layer
# 3) directly on real idle/browsing/beaconing sessions: median jitter on
# real browsing alone was already 90.6ms, with a measured 165-259ms band
# at the 99th percentile across all three. 80ms false-fired on a measured
# 11.7-48.4% of real benign ticks -- not a corner case, routine. 280.0 sits
# just above the real measured ceiling (259.5ms). Likely still somewhat
# conservative: passive SYN/ACK RTT bakes in server-side processing time
# that an active ICMP probe (what live latency_ms actually is,
# state_observer.py's `_latency()`) would not, so this is a reasonable
# upper bound, not a precise one -- validating against real active-ping
# jitter is flagged as follow-up, not done this week.
MITM_JITTER_MS_THRESHOLD = 280.0
MITM_CONSECUTIVE_TICKS = 2

# Week 11 (Member 3): what the jitter is measured over, and for how long it
# must last. Member 2's Jazz 4G hotspot trace (p95 latency 396 ms, only 3
# lost probes) has ordinary congestion episodes of 4-6 consecutive slow
# pings (e.g. 713, 636, 284, 213, 622 ms) lasting up to ~25 s. Under the
# Week 10 rule (max - min over 3 ticks, 2 of 3) each one set THREAT to 1.0:
# 36 elevated ticks in 30 min. Two changes, pre-registered in
# evaluation/PREREGISTRATION_threat_fp_2.md:
#   - jitter is the *trimmed* range over 5 ticks (2nd-largest minus
#     2nd-smallest), so one slow or one fast ping can't produce it alone;
#   - the score counts when elevated in 6 of the last 9 windows (~45 s).
#     Congestion comes and goes; a relay in the path stays for the session.
# The 280 ms threshold itself is unchanged and fixed (no session baseline):
# a baseline that learns would learn a persistent relay too.
MITM_WINDOW_TICKS = 5
MITM_PERSIST_WINDOW = 9
MITM_PERSIST_K = 6


class MitMLatencySignature:
    """Checks *jitter* (spread over a short window of raw latencies), not
    absolute level — Layer 1 already flags an absolute-latency outlier. What
    is specific to an interception/relay path is variably-added latency
    tick to tick, sustained, not one clean step-change or one slow ping."""

    def __init__(self, window_ticks: int = MITM_WINDOW_TICKS,
                 consecutive_ticks: int = MITM_CONSECUTIVE_TICKS):
        self._history = deque(maxlen=window_ticks)
        self.window_ticks = window_ticks
        self.consecutive_ticks = consecutive_ticks
        self._streak = 0
        self._recent = deque(maxlen=MITM_PERSIST_WINDOW)

    def update(self, latency_ms: float) -> dict:
        """`latency_ms` is raw milliseconds, not the normalized [0,1]
        LATENCY state-vector dimension — the threshold above is only
        interpretable against raw units. `threat_score` is the 6-of-9
        persistent jitter score (Week 11), over ready windows only."""
        self._history.append(latency_ms)
        ready = len(self._history) >= self.window_ticks
        if ready:
            ordered = sorted(self._history)
            jitter = ordered[-2] - ordered[1]
        else:
            jitter = 0.0
        if ready and jitter >= MITM_JITTER_MS_THRESHOLD:
            self._streak += 1
        else:
            self._streak = 0
        anomalous = self._streak >= self.consecutive_ticks
        raw = _ratio_score(jitter, MITM_JITTER_MS_THRESHOLD)
        if ready:
            self._recent.append(raw)
        return {
            "anomalous": anomalous,
            "threat_score": _persistent_score(self._recent, MITM_PERSIST_K),
            "ready": ready,
            "detail": {"jitter_ms": jitter, "raw_score": raw, "streak": self._streak},
        }


EXFIL_UPLOAD_BPS_THRESHOLD = 2_000_000.0
# A fraction of state_observer.py's UPLOAD_CAP_BYTES_PER_SEC = 5_000_000.0
# (that file's normalization cap for "saturated" upload) — reusing a number
# the codebase already agreed on for "a lot of upload" keeps the two
# subsystems' notion of high upload consistent instead of inventing an
# unrelated figure. 2MB/s is comfortably below full saturation.
EXFIL_UPLOAD_DOWNLOAD_RATIO = 3.0
# Even upload-heavy legitimate traffic (a video call) sits close to 1:1;
# 3:1 requires a clear inversion of normal traffic shape before firing.
EXFIL_CONSECUTIVE_TICKS = 2
# Sustained means "still happening 10 seconds later" — a single burst
# (sending one large file) shouldn't fire.

# Week 11 (Member 3): a second, *sustained* path for slow uplinks. Member 2
# measured eduroam's uplink at <= 0.77 MB/s and the Jazz 4G hotspot's
# lower, so no upload there could reach the 2 MB/s line above; their 20 s
# self-targeted upload peaked at exfiltration 0.29. 256 KB/s (2 Mbit/s) is
# below any recorded link's uplink. Lowering the one line instead fails
# both ways: benign one-way bursts reached 0.6-1.0 MB/s (eduroam, 2 ticks),
# and the VM's injected 200 MB uploads finish in 1-2 ticks. What separates
# them is duration, so this path counts only in 3 of the last 4 ticks
# (benign one-way bursts in every recording lasted <= 2 ticks; Member 2's
# upload ran 5). The score is the larger of the two paths, so everything
# the burst path caught before is still caught at the same score.
# A link-relative threshold was considered and not used: nothing here
# measures uplink capacity, and a session's own upload history is mostly
# idle, so it collapses to a floor anyway (and would learn a slow, long
# exfiltration as normal). Pre-registered:
# evaluation/PREREGISTRATION_threat_fp_2.md.
EXFIL_SUSTAINED_BPS_THRESHOLD = 256_000.0
EXFIL_SUSTAINED_TICKS = 3
EXFIL_PERSIST_WINDOW = 4
EXFIL_PERSIST_K = 3


class BandwidthExfiltrationSignature:
    """Upload rate alone can't distinguish exfiltration from a legitimate
    large upload; the cheap heuristic is asymmetry — normal client traffic
    is download-dominated or roughly balanced, so a host pushing far more up
    than down is doing something atypical for ordinary consumption.

    Two paths (Week 11), the score being the larger: a *burst* at >= 2 MB/s
    (per tick, the flag after 2 consecutive ticks), and a *sustained*
    upload at >= 256 KB/s (3 of the last 4 ticks, the flag after 3
    consecutive) for links too slow to ever reach 2 MB/s."""

    def __init__(self, consecutive_ticks: int = EXFIL_CONSECUTIVE_TICKS):
        self.consecutive_ticks = consecutive_ticks
        self._streak = 0
        self._sustained_streak = 0
        self._recent = deque(maxlen=EXFIL_PERSIST_WINDOW)

    def update(self, upload_bytes_per_sec: float, download_bytes_per_sec: float) -> dict:
        ratio = upload_bytes_per_sec / max(download_bytes_per_sec, 1.0)
        one_way = ratio >= EXFIL_UPLOAD_DOWNLOAD_RATIO
        ratio_part = _ratio_score(ratio, EXFIL_UPLOAD_DOWNLOAD_RATIO)

        burst_line = one_way and upload_bytes_per_sec >= EXFIL_UPLOAD_BPS_THRESHOLD
        self._streak = self._streak + 1 if burst_line else 0
        burst = min(_ratio_score(upload_bytes_per_sec, EXFIL_UPLOAD_BPS_THRESHOLD), ratio_part)

        sustained_line = one_way and upload_bytes_per_sec >= EXFIL_SUSTAINED_BPS_THRESHOLD
        self._sustained_streak = self._sustained_streak + 1 if sustained_line else 0
        self._recent.append(min(_ratio_score(upload_bytes_per_sec, EXFIL_SUSTAINED_BPS_THRESHOLD), ratio_part))
        sustained = _persistent_score(self._recent, EXFIL_PERSIST_K)

        anomalous = (self._streak >= self.consecutive_ticks
                     or self._sustained_streak >= EXFIL_SUSTAINED_TICKS)
        return {
            "anomalous": anomalous,
            "threat_score": max(burst, sustained),
            "ready": True,
            "detail": {"upload_bps": upload_bytes_per_sec, "ratio": ratio, "streak": self._streak,
                       "sustained_streak": self._sustained_streak,
                       "burst_score": burst, "sustained_score": sustained},
        }


class DNSServerChangeSignature:
    """Deliberately the odd one out: edge-triggered on a discrete state
    change, not windowed statistics. A DNS-server change (a classic
    MitM/DNS-hijack technique) is already fully informative on the first
    observation after it happens — forcing a rolling window onto it would
    just delay detection of an event that doesn't need one.

    Known, explicit limitation (not silently swept under the rug): this
    fires on ANY DNS change, including benign ones (switching wifi
    networks). Properly suppressing benign changes needs an explicit
    "expect a reconfiguration" hook, analogous to
    `StateObserver.mark_rekey()` — out of scope for this week.
    """

    def __init__(self, expected: str | None = None):
        self._last = expected

    def update(self, dns_server: str) -> dict:
        # First observation only seeds the baseline — can't call something
        # "changed" with no prior value, matching ZScoreBaseline's own
        # "not enough history to say otherwise" stance.
        ready = self._last is not None
        anomalous = ready and dns_server != self._last
        changed_from = self._last
        self._last = dns_server
        return {
            "anomalous": anomalous,
            # Binary signature match, not a continuous metric — there's no
            # meaningful "how far over the line" for a value that either
            # changed or didn't.
            "threat_score": 1.0 if anomalous else 0.0,
            "ready": ready,
            "detail": {"previous": changed_from, "current": dns_server},
        }


# ------------------------------------------------------------- Combiner
#
# Fold Layer 1 (always on), the five Layer 2 signatures (gated below 70%
# CPU), and Layer 3 (gated below 40% CPU — stricter, since it is the most
# expensive layer) into the single `threat_score` the state vector's THREAT
# dimension wants (contracts/state_vector.json: "Combined anomaly score
# across whichever detection layers the CPU gate allows; the consumer never
# needs to know which are active").

LAYER2_CPU_GATE = 0.70
# Normalized [0,1], matching StateObserver.cpu_load() (psutil.cpu_percent()
# / 100) — the same value the combiner's caller is expected to pass in, so
# the gate compares directly against it instead of a second, raw-percent
# convention living only in this module.

ANOMALOUS_THREAT_THRESHOLD = 0.5
# Week 11 (Member 3): the combined `anomalous` flag is THREAT >= this line,
# the same "elevated" line the evaluation's targets use. Every layer's score
# was designed to reach 0.5 exactly at its trigger point, so "any ready layer
# flagged" and "THREAT >= 0.5" used to agree. Two Week 11 changes broke that:
# Layer 1 is capped at LAYER1_MAX_SCORE (< 0.5) but still flags at z > 3, and
# MitM flags after 2 jittery windows while its score needs 6 of 9. Replayed on
# Member 2's benign Windows traces, the old rule raised the dashboard's
# "anomalous" badge on 35 and 28 of 360 ticks (Layer 1 49, MitM 16, none of
# them elevated); this rule raises it on 2 and 1. Per-layer flags are kept
# unchanged as diagnostics in `detail`.


PATH_HOLD_TICKS = 120
# Week 11 (Member 3), decision D-B in contracts/RESPONSE_SPEC.md: the policy's
# THREAT input carries *path* evidence only. Today that is the MitM jitter
# score: the one signal against which a stronger KEM buys anything (an on-path
# party can record the tunnel for later decryption). Scans, uploads,
# retransmission, DNS changes and Layer 1 stay in the combined THREAT, which
# drives the UI badge and log, not the policy.
#
# 120 ticks = 10 minutes (spec R3): once path evidence appears, the input
# holds its peak for 10 minutes after the evidence was last seen. A relay that
# comes and goes then doesn't make the agent flap 768 <-> 1024, where each
# flap is a handshake, and a ~2 s stall for 1024 on a path-MTU black hole.
# The policy sees no history, so the hold has to live in its input.


class PathThreat:
    """Policy-facing path threat: the max MitM score over the last
    `PATH_HOLD_TICKS` ticks on which Layer 2 ran.

    A tick with Layer 2 gated off (`mitm_score=None`) neither adds nor ages
    anything: high CPU must not wipe out evidence already seen, and it can't
    add any either.
    """

    def __init__(self, hold_ticks: int = PATH_HOLD_TICKS):
        self._recent: deque = deque(maxlen=hold_ticks)

    def update(self, mitm_score: "float | None") -> float:
        if mitm_score is not None:
            self._recent.append(float(mitm_score))
        return max(self._recent, default=0.0)


class AnomalyCombiner:
    """Owns one ZScoreBaseline (Layer 1), the five Layer 2 signatures, and
    one IsolationForestLayer (Layer 3), and combines whichever of them are
    active into one reading.

    Deliberately still decoupled from psutil / live network sourcing, same
    as every class above: `update()` takes `cpu_load` and every Layer 1/2/3
    metric as plain numbers (Layer 3's raw packet arrays included — this
    combiner never touches a socket). Wiring those to real device/network
    sources (psutil for cpu_load, a packet-capture or netstat-derived
    source for the Layer 2 metrics, a capture for Layer 3's packets) is
    separate, later work — there is no live daemon to call this yet, the
    same reason StateObserver's own live psutil reads have so far only ever
    been exercised by demo.py.

    `layer3` defaults to a real `IsolationForestLayer()` (which loads the
    shipped `.joblib` + calibration) but can be injected — tests pass a
    pre-built `IsolationForestLayer(model=..., calibration=...)` instead of
    touching disk.
    """

    def __init__(self, window: int = 50, layer3: "IsolationForestLayer | None" = None):
        self.layer1 = ZScoreBaseline(window=window)
        self.port_scan = PortScanSignature()
        self.retransmission = RetransmissionSpikeSignature()
        self.mitm_latency = MitMLatencySignature()
        self.exfiltration = BandwidthExfiltrationSignature()
        self.dns_change = DNSServerChangeSignature()
        self.layer3 = layer3 if layer3 is not None else IsolationForestLayer()

    def update(
        self,
        cpu_load: float,
        *,
        latency: float,
        packet_rate: float,
        packet_size: float,
        distinct_ports: int,
        connection_attempts: int,
        failed_attempts: int,
        retransmit_rate: float,
        latency_ms: float,
        upload_bytes_per_sec: float,
        download_bytes_per_sec: float,
        dns_server: str,
        tcp_segments_sent: int | None = None,
        packet_sizes=(),
        arrival_times=(),
        outbound=(),
        ports_60s: int = 0,
        hosts_60s: int = 0,
        new_60s: int = 0,
        failed_60s: int = 0,
    ) -> dict:
        """One tick. `cpu_load` is normalized [0,1] (StateObserver.cpu_load()).
        Layer 1 always runs. The five Layer 2 signatures run only when
        `cpu_load < LAYER2_CPU_GATE`; Layer 3 runs only when
        `cpu_load < LAYER3_CPU_GATE` (the stricter of the two gates, since
        it is the most expensive layer) — when gated off, a layer is simply
        not called this tick, so a transient CPU spike doesn't corrupt its
        streak/window state, it just means it sits this tick out. The same
        applies to Layer 3's raw packet arrays: when its gate is closed
        they are not reduced via `tick_features`, even if the caller passed
        them in.

        Returns the module's usual {anomalous, threat_score, ready, detail}
        shape: `ready` mirrors Layer 1's own `ready` (the always-on floor
        every prior direct-ZScoreBaseline caller relied on); `threat_score`
        is the max — not average — over every active layer whose own
        `ready` is True, so one confirmed signature isn't diluted by quiet
        ones (including a not-yet-`ready` Layer 3, which contributes
        nothing rather than a masking 0.0 — see `tick_features`'s
        `LAYER3_MIN_PACKETS` floor); `detail` carries a per-layer breakdown
        for debugging and tests, which the state-vector consumer is free to
        ignore.
        """
        layer1_result = self.layer1.update(
            latency=latency, packet_rate=packet_rate, packet_size=packet_size,
        )

        layer2_active = cpu_load < LAYER2_CPU_GATE
        layer3_active = cpu_load < LAYER3_CPU_GATE
        layer_results = {"layer1": layer1_result}

        if layer2_active:
            layer_results["port_scan"] = self.port_scan.update(
                distinct_ports=distinct_ports,
                connection_attempts=connection_attempts,
                failed_attempts=failed_attempts,
                ports_60s=ports_60s, hosts_60s=hosts_60s,
                new_60s=new_60s, failed_60s=failed_60s,
            )
            layer_results["retransmission"] = self.retransmission.update(
                retransmit_rate=retransmit_rate,
                segments_sent=tcp_segments_sent,
            )
            layer_results["mitm_latency"] = self.mitm_latency.update(
                latency_ms=latency_ms,
            )
            layer_results["exfiltration"] = self.exfiltration.update(
                upload_bytes_per_sec=upload_bytes_per_sec,
                download_bytes_per_sec=download_bytes_per_sec,
            )
            layer_results["dns_change"] = self.dns_change.update(
                dns_server=dns_server,
            )

        if layer3_active:
            features = tick_features(packet_sizes, arrival_times, outbound)
            layer_results["layer3"] = self.layer3.update(features)

        # Only a ready layer's threat_score counts — an unready layer (not
        # enough history yet) contributes nothing rather than a misleading
        # 0.0 that would mask a real hit from a layer that IS ready.
        contributing = [r for r in layer_results.values() if r["ready"]]
        threat_score = max((r["threat_score"] for r in contributing), default=0.0)
        anomalous = bool(threat_score >= ANOMALOUS_THREAT_THRESHOLD)

        return {
            "anomalous": anomalous,
            "threat_score": threat_score,
            "ready": layer1_result["ready"],
            "detail": {
                "layer2_active": layer2_active,
                "layer3_active": layer3_active,
                "layers": layer_results,
                "source": threat_source(layer_results),
            },
        }


# Week 10 (Member 3): attribution. Field order of the per-layer breakdown,
# shared with the Rust port's `LayerScores` and `contracts/anomaly_vectors.json`.
LAYER_NAMES = ("layer1", "port_scan", "retransmission", "mitm_latency",
               "exfiltration", "dns_change", "layer3")


def layer_scores(layer_results: dict) -> dict:
    """{layer: threat_score, or None when the layer was gated off this tick
    or not yet ready}. None and 0.0 differ on purpose: None contributed
    nothing to the max, 0.0 was counted and was quiet."""
    out = {}
    for name in LAYER_NAMES:
        r = layer_results.get(name)
        out[name] = float(r["threat_score"]) if r is not None and r["ready"] else None
    return out


def threat_source(layer_results: dict) -> str | None:
    """Name of the layer that set the combined `threat_score` (the max over
    ready layers); ties go to the earlier name in LAYER_NAMES. None when no
    ready layer scored above 0."""
    best, best_score = None, 0.0
    for name, score in layer_scores(layer_results).items():
        if score is not None and score > best_score:
            best, best_score = name, score
    return best


# ------------------------------------------------------------- Layer 3
#
# Layers 1 and 2 each watch one metric against a baseline or a fixed rule.
# Layer 3 looks at the *shape* of a tick's traffic as a whole (how big the
# packets are, how fast and how regularly they arrive, which way the bytes
# flow) and asks whether that combination looks like anything seen in benign
# traffic. That catches patterns no single-metric rule names: a beacon's
# clockwork regularity, a scan's tiny uniform packets, an upload-dominated
# flow. The model is an Isolation Forest trained on benign traffic only
# (`train_isolation_forest.py`), so it needs no labelled attacks.

LAYER3_CPU_GATE = 0.40
# Same units as LAYER2_CPU_GATE; stricter than it, since Layer 3 is the
# most expensive layer. Read by AnomalyCombiner.update() above.

LAYER3_FEATURES = (
    "out_size_mean",    # bytes per outbound packet (0 if none)
    "in_size_mean",     # bytes per inbound packet (0 if none)
    "pkt_size_std",     # bytes, both directions pooled; ~0 = uniform packets (a scan)
    "log_pkt_rate",     # log10(1 + packets/sec)
    "iat_cv",           # std/mean of inter-arrival times; ~0 = clockwork, ~1 = Poisson, >1 = bursty
    "upload_share",     # outbound bytes / total bytes
)
# Frozen order: the saved model, its calibration file, and the Week 8 Rust
# port all index features by position. `tests/test_phase7.py` pins it.
#
# Packet size is split by direction rather than pooled into one mean/std.
# An Isolation Forest cannot score a point *beyond* the range it was trained
# on any higher than the benign points at that edge, so an attack that is
# just "more upload than any benign tick" (exfiltration) scored like a video
# call when described by a pooled size and `upload_share` alone: 0% detected
# in the first training run. Split by direction, exfiltration becomes
# high-rate traffic with tiny inbound packets, a region *inside* the feature
# ranges that no benign profile occupies, which is what the forest can see.
#
# Inter-arrival *mean* is left out on purpose: over a 5 s tick it is just
# 1 / packet rate, so it would be a second copy of `log_pkt_rate`. The
# coefficient of variation carries what the rate does not (regularity) and
# is unit-free, so it means the same thing at 2 packets/s and at 2,000.

LAYER3_MIN_PACKETS = 3
# Fewer than three packets gives at most one inter-arrival gap, so `iat_cv`
# is undefined. Such a tick is reported not-`ready` rather than scored on
# made-up numbers, the same stance ZScoreBaseline takes before its window
# fills. Idle ticks with almost no traffic land here, which is fine: there is
# nothing on the wire to judge.

LAYER3_MODEL_PATH = Path(__file__).resolve().parent / "models" / "isolation_forest.joblib"
LAYER3_CALIBRATION_PATH = LAYER3_MODEL_PATH.with_name("isolation_forest_calibration.json")


def tick_features(packet_sizes, arrival_times, outbound, tick_seconds: float = 5.0):
    """Reduce one tick's packets to the Layer 3 feature vector.

    Plain arrays in, like every other class in this module: the caller owns
    capture. `packet_sizes` in bytes, `arrival_times` in seconds (any origin,
    sorted or not), `outbound` a bool per packet. Returns a dict keyed by
    LAYER3_FEATURES, or None when the tick has fewer than LAYER3_MIN_PACKETS
    packets.
    """
    sizes = np.asarray(packet_sizes, dtype=float)
    if sizes.size < LAYER3_MIN_PACKETS:
        return None
    times = np.sort(np.asarray(arrival_times, dtype=float))
    out = np.asarray(outbound, dtype=bool)

    gaps = np.diff(times)
    gap_mean = gaps.mean()
    total = sizes.sum()
    return {
        "out_size_mean": float(sizes[out].mean()) if out.any() else 0.0,
        "in_size_mean": float(sizes[~out].mean()) if (~out).any() else 0.0,
        "pkt_size_std": float(sizes.std()),
        "log_pkt_rate": float(np.log10(1.0 + sizes.size / tick_seconds)),
        "iat_cv": float(gaps.std() / gap_mean) if gap_mean > 0 else 0.0,
        "upload_share": float(sizes[out].sum() / total) if total > 0 else 0.0,
    }


class IsolationForestLayer:
    """Layer 3: Isolation Forest novelty score over one tick's traffic shape.

    Per-tick, like PortScanSignature. The shape is visible within a single
    5 s tick, so there is no window. Takes a feature dict from
    `tick_features` (or None for a tick too sparse to judge).

    `threat_score` uses the same squash as the other layers: 0 at the median
    benign score, 0.5 at the anomaly threshold, 1.0 at twice that distance.
    Both reference points come from held-out benign traffic and are stored in
    the calibration file next to the model, so they are never retyped here.
    """

    def __init__(self, model=None, calibration: dict | None = None):
        if model is None:
            import joblib
            model = joblib.load(LAYER3_MODEL_PATH)
        if calibration is None:
            calibration = json.loads(LAYER3_CALIBRATION_PATH.read_text())
        if tuple(calibration["features"]) != LAYER3_FEATURES:
            raise ValueError("calibration feature order does not match LAYER3_FEATURES; "
                             "retrain with train_isolation_forest.py")
        self.model = model
        self.score_median = float(calibration["score_median"])
        self.score_threshold = float(calibration["score_threshold"])

    def raw_score(self, features: dict) -> float:
        """Anomaly score, higher = more anomalous (sklearn's
        `-score_samples`, in about [0.3, 0.8])."""
        x = np.array([[features[name] for name in LAYER3_FEATURES]])
        return float(-self.model.score_samples(x)[0])

    def update(self, features: dict | None) -> dict:
        if features is None:
            return {"anomalous": False, "threat_score": 0.0, "ready": False,
                    "detail": {"raw_score": None}}
        raw = self.raw_score(features)
        span = self.score_threshold - self.score_median
        threat = float(np.clip((raw - self.score_median) / (2.0 * span), 0.0, 1.0))
        return {
            "anomalous": raw >= self.score_threshold,
            "threat_score": threat,
            "ready": True,
            "detail": {"raw_score": raw},
        }
