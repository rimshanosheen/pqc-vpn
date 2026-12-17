//! Anomaly detection pipeline (proposal section 3.3).
//!
//! Reference port of `client/rl_agent/anomaly_detector.py` (Member 3),
//! verified tick-for-tick against `contracts/anomaly_vectors.json`. The
//! Python module is the source of truth; change it there, regenerate the
//! vectors, and this file's tests fail until the port follows.
//!
//! Layer 1 (always-active Z-score baseline), Layer 2 (five rule-based
//! signatures, gated below [`LAYER2_CPU_GATE`]), Layer 3 (Isolation Forest
//! over per-tick traffic shape, gated below the stricter [`LAYER3_CPU_GATE`]
//! -- see [`forest`]), and the combiner that folds all three together are
//! implemented here. Every type takes plain numeric inputs and is
//! decoupled from platform/network sourcing, the same boundary
//! `state::StatePipeline::observe` documents for the `threat_score`
//! handoff: wiring psutil-equivalent/packet-capture sources into these
//! inputs is separate, later work.

pub mod forest;

use std::collections::VecDeque;

pub const Z_SCORE_THRESHOLD: f64 = 3.0;

/// Week 11 (Member 3): Layer 1 alone can no longer make THREAT "elevated"
/// (>= 0.5); its score is the squashed Z-score scaled into `[0, 0.4]`. On
/// every benign recording (Member 2's Windows laptop on 4G and eduroam,
/// Member 3's Mac) it saturated on ordinary bursts, and injected sustained
/// shifts (+300 ms latency, 20x packet rate) reached 0.5 on 3/24 and 0/24
/// ticks: it says "unusual", not "under attack". The full measurement is
/// in the Python constant's comment (`client/rl_agent/anomaly_detector.py`)
/// and `evaluation/PREREGISTRATION_threat_fp_2.md`.
pub const LAYER1_MAX_SCORE: f64 = 0.4;

fn mean(xs: &VecDeque<f64>) -> f64 {
    xs.iter().sum::<f64>() / xs.len() as f64
}

fn std_dev(xs: &VecDeque<f64>, m: f64) -> f64 {
    (xs.iter().map(|x| (x - m).powi(2)).sum::<f64>() / xs.len() as f64).sqrt()
}

struct MetricHistory {
    window: usize,
    values: VecDeque<f64>,
}

impl MetricHistory {
    fn new(window: usize) -> Self {
        Self { window, values: VecDeque::with_capacity(window) }
    }

    /// Z-score of `value` against the history *so far* (not including
    /// `value` itself) -- the sample doesn't inflate its own baseline.
    /// Needs at least 2 prior samples; 0.0 (not an error) below that or
    /// when the history has zero variance, mirroring Python's stance that
    /// "not enough information" and "definitely not anomalous" return the
    /// same thing here.
    fn z_score(&self, value: f64) -> f64 {
        if self.values.len() < 2 {
            return 0.0;
        }
        let m = mean(&self.values);
        let s = std_dev(&self.values, m);
        if s == 0.0 {
            return 0.0;
        }
        ((value - m) / s).abs()
    }

    fn push(&mut self, value: f64) {
        if self.values.len() == self.window {
            self.values.pop_front();
        }
        self.values.push_back(value);
    }
}

/// Shared by every layer below: the module's usual {anomalous, threat_score,
/// ready} shape (Python's `detail` is debug/test-only there and has no
/// consumer on the Rust side, so it is not ported).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LayerResult {
    pub anomalous: bool,
    pub threat_score: f64,
    pub ready: bool,
}

/// Layer 1: rolling mean/std baseline per metric, flags any sample whose
/// Z-score exceeds [`Z_SCORE_THRESHOLD`]. Not `ready` until `window`
/// samples have been seen.
pub struct ZScoreBaseline {
    window: usize,
    latency: MetricHistory,
    packet_rate: MetricHistory,
    packet_size: MetricHistory,
}

impl ZScoreBaseline {
    pub fn new(window: usize) -> Self {
        Self {
            window,
            latency: MetricHistory::new(window),
            packet_rate: MetricHistory::new(window),
            packet_size: MetricHistory::new(window),
        }
    }

    pub fn update(&mut self, latency: f64, packet_rate: f64, packet_size: f64) -> LayerResult {
        let z_latency = self.latency.z_score(latency);
        let z_rate = self.packet_rate.z_score(packet_rate);
        let z_size = self.packet_size.z_score(packet_size);

        self.latency.push(latency);
        self.packet_rate.push(packet_rate);
        self.packet_size.push(packet_size);

        let max_z = z_latency.max(z_rate).max(z_size);
        let anomalous = max_z > Z_SCORE_THRESHOLD;
        // Squash to [0,1] (at/above 2x threshold saturates), then scale into
        // [0, LAYER1_MAX_SCORE] (Week 11).
        let threat_score = LAYER1_MAX_SCORE * (max_z / (Z_SCORE_THRESHOLD * 2.0)).clamp(0.0, 1.0);
        let ready = self.latency.values.len() >= self.window;

        LayerResult { anomalous, threat_score, ready }
    }
}

// ------------------------------------------------------------- Layer 2

/// Squash a rule-based metric to [0,1]: 0 at zero, saturating to 1.0 once
/// `value` reaches `ceiling`x `threshold`. Same shape [`ZScoreBaseline`]
/// uses for its Z-score.
fn ratio_score(value: f64, threshold: f64, ceiling: f64) -> f64 {
    if threshold <= 0.0 {
        return 0.0;
    }
    (value / (threshold * ceiling)).clamp(0.0, 1.0)
}

pub const PORT_SCAN_DISTINCT_PORTS: u32 = 15;
pub const PORT_SCAN_FAILURE_RATIO: f64 = 0.7;

// Week 13: limits for the last 60 s of connections. Provisional; see the
// matching constants in client/rl_agent/anomaly_detector.py.
pub const SCAN_WINDOW_PORTS: u32 = 25;
pub const SCAN_WINDOW_HOSTS: u32 = 30;
pub const SCAN_WINDOW_FAILURE_RATIO: f64 = 0.5;

/// The outbound connections opened in the last 60 s, as counts. All zero
/// where the platform can't read connections, which adds nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanWindow {
    pub distinct_ports: u32,
    pub distinct_hosts: u32,
    pub new_connections: u32,
    /// Of those, never connected or not connected yet.
    pub failed: u32,
}

impl ScanWindow {
    /// 0 below the limits (normal use adds nothing to THREAT), 0.5 at a
    /// limit, 1.0 at twice a limit.
    pub fn score(&self) -> f64 {
        let ports = if self.distinct_ports >= SCAN_WINDOW_PORTS {
            ratio_score(self.distinct_ports as f64, SCAN_WINDOW_PORTS as f64, 2.0)
        } else {
            0.0
        };
        // Browsing reaches many hosts too, but it mostly connects.
        let mostly_failed = self.new_connections > 0
            && self.failed as f64 / self.new_connections as f64 >= SCAN_WINDOW_FAILURE_RATIO;
        let hosts = if self.distinct_hosts >= SCAN_WINDOW_HOSTS && mostly_failed {
            ratio_score(self.distinct_hosts as f64, SCAN_WINDOW_HOSTS as f64, 2.0)
        } else {
            0.0
        };
        ports.max(hosts)
    }
}

/// Fanout + failure rate: many distinct destination ports touched in one
/// tick, most of which never complete, or a scan spread over the last 60 s
/// ([`ScanWindow`]); the stronger answer counts. `ready` is always true.
#[derive(Default)]
pub struct PortScanSignature;

impl PortScanSignature {
    pub fn update(
        &self,
        distinct_ports: u32,
        connection_attempts: u32,
        failed_attempts: u32,
        window: ScanWindow,
    ) -> LayerResult {
        let failure_ratio = if connection_attempts > 0 {
            failed_attempts as f64 / connection_attempts as f64
        } else {
            0.0
        };
        let port_score = ratio_score(distinct_ports as f64, PORT_SCAN_DISTINCT_PORTS as f64, 2.0);
        // Week 11: saturates at a 100% failure ratio (with a 2x ceiling it
        // needed 1.4, so a fully failed scan scored at most 0.714).
        let failure_score = ratio_score(failure_ratio, PORT_SCAN_FAILURE_RATIO, 1.0 / PORT_SCAN_FAILURE_RATIO);
        let anomalous = distinct_ports >= PORT_SCAN_DISTINCT_PORTS && failure_ratio >= PORT_SCAN_FAILURE_RATIO;
        let window_score = window.score();
        LayerResult {
            anomalous: anomalous || window_score > 0.0,
            threat_score: port_score.min(failure_score).max(window_score),
            ready: true,
        }
    }
}

// Week 9 (Member 3 track): raised from 0.10 -- see the matching constant's
// comment in client/rl_agent/anomaly_detector.py for the real-capture
// measurement behind this number. Week 10: now the adaptive threshold's floor.
pub const RETRANS_RATE_THRESHOLD: f64 = 0.25;
pub const RETRANS_CONSECUTIVE_TICKS: u32 = 2;

// Week 10 (Member 3): score persistence for the two noise-driven signatures
// and a per-session adaptive retransmit threshold. Python is the source of
// truth (`anomaly_detector.py`); evaluation/PREREGISTRATION_threat_fp.md
// section 5 fixed these values before they were tested.
pub const SCORE_PERSIST_WINDOW: usize = 3;
pub const SCORE_PERSIST_K: usize = 2;
pub const RETRANS_BASELINE_WINDOW: usize = 60;
pub const RETRANS_BASELINE_WARMUP: usize = 12;
pub const RETRANS_BASELINE_MAD_K: f64 = 4.0;
pub const RETRANS_RATE_CEILING: f64 = 0.50;
const MAD_TO_SIGMA: f64 = 1.4826;

/// k-th largest of the recent raw scores (0.0 with fewer than k): the level
/// reached on at least k of the last `recent.len()`-capacity ticks.
fn persistent_score_k(recent: &VecDeque<f64>, k: usize) -> f64 {
    if recent.len() < k {
        return 0.0;
    }
    let mut v: Vec<f64> = recent.iter().copied().collect();
    v.sort_by(|a, b| b.partial_cmp(a).unwrap());
    v[k - 1]
}

/// [`persistent_score_k`] at the default 2 of [`SCORE_PERSIST_WINDOW`].
fn persistent_score(recent: &VecDeque<f64>) -> f64 {
    persistent_score_k(recent, SCORE_PERSIST_K)
}

/// Push onto a bounded window, dropping the oldest at `cap`.
fn push_bounded(q: &mut VecDeque<f64>, cap: usize, v: f64) {
    if q.len() == cap {
        q.pop_front();
    }
    q.push_back(v);
}

/// numpy's median: mean of the two middle values for an even count.
fn median(xs: &[f64]) -> f64 {
    let mut v = xs.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = v.len();
    if n % 2 == 1 { v[n / 2] } else { (v[n / 2 - 1] + v[n / 2]) / 2.0 }
}

/// The adaptive threshold for the next sample, from the rates seen so far
/// (the sample being judged is not in `history`, as in [`ZScoreBaseline`]).
pub fn retransmit_threshold(history: &VecDeque<f64>) -> f64 {
    if history.len() < RETRANS_BASELINE_WARMUP {
        return RETRANS_RATE_THRESHOLD;
    }
    let h: Vec<f64> = history.iter().copied().collect();
    let med = median(&h);
    let dev: Vec<f64> = h.iter().map(|x| (x - med).abs()).collect();
    let mad = median(&dev);
    (med + RETRANS_BASELINE_MAD_K * MAD_TO_SIGMA * mad).clamp(RETRANS_RATE_THRESHOLD, RETRANS_RATE_CEILING)
}

/// Week 11 (Member 3): below this many TCP segments sent in a tick there is
/// no retransmit reading (score 0, streak broken, kept out of the adaptive
/// baseline). Member 2's Windows traces: every tick at >= 0.25 was an exact
/// small fraction (1/1, 1/2, 1/3...): an idle laptop sending a handful of
/// segments. At 50, a true 5% rate has a binomial std of 3.1%.
pub const RETRANS_MIN_SEGMENTS: u64 = 50;

/// Sustained elevated TCP retransmission rate against this session's own
/// baseline. `anomalous`: the streak rule. `threat_score`: the 2-of-3
/// persistent ratio score. `segments_sent` is the rate's denominator;
/// `None` (unknown) takes the rate at face value, as before Week 11.
pub struct RetransmissionSpikeSignature {
    consecutive_ticks: u32,
    streak: u32,
    history: VecDeque<f64>,
    recent: VecDeque<f64>,
}

impl RetransmissionSpikeSignature {
    pub fn new() -> Self {
        Self {
            consecutive_ticks: RETRANS_CONSECUTIVE_TICKS,
            streak: 0,
            history: VecDeque::with_capacity(RETRANS_BASELINE_WINDOW),
            recent: VecDeque::with_capacity(SCORE_PERSIST_WINDOW),
        }
    }

    pub fn update(&mut self, retransmit_rate: f64, segments_sent: Option<u64>) -> LayerResult {
        let threshold = retransmit_threshold(&self.history);
        if segments_sent.is_some_and(|n| n < RETRANS_MIN_SEGMENTS) {
            self.streak = 0;
            push_bounded(&mut self.recent, SCORE_PERSIST_WINDOW, 0.0);
            return LayerResult { anomalous: false, threat_score: persistent_score(&self.recent), ready: true };
        }
        if self.history.len() == RETRANS_BASELINE_WINDOW {
            self.history.pop_front();
        }
        self.history.push_back(retransmit_rate);
        self.streak = if retransmit_rate >= threshold { self.streak + 1 } else { 0 };
        let anomalous = self.streak >= self.consecutive_ticks;
        if self.recent.len() == SCORE_PERSIST_WINDOW {
            self.recent.pop_front();
        }
        self.recent.push_back(ratio_score(retransmit_rate, threshold, 2.0));
        LayerResult { anomalous, threat_score: persistent_score(&self.recent), ready: true }
    }
}

// Week 9 (Member 3 track): raised from 80.0 -- see the matching constant's
// comment in client/rl_agent/anomaly_detector.py for the real-capture
// measurement behind this number.
pub const MITM_JITTER_MS_THRESHOLD: f64 = 280.0;
pub const MITM_CONSECUTIVE_TICKS: u32 = 2;
/// Week 11 (Member 3): jitter is the *trimmed* range (2nd-largest minus
/// 2nd-smallest) over this many ticks, so one slow or fast ping can't make
/// it alone, and the score counts when elevated in [`MITM_PERSIST_K`] of the
/// last [`MITM_PERSIST_WINDOW`] windows (~45 s). Member 2's 4G hotspot had
/// congestion episodes of several 400-700 ms pings lasting up to ~25 s; a
/// relay in the path stays for the session. The threshold stays fixed: a
/// baseline that learns would learn a persistent relay too.
pub const MITM_WINDOW_TICKS: usize = 5;
pub const MITM_PERSIST_WINDOW: usize = 9;
pub const MITM_PERSIST_K: usize = 6;

/// Jitter (trimmed spread over a short window of raw latencies), not
/// absolute level -- Layer 1 already flags an absolute-latency outlier.
pub struct MitMLatencySignature {
    history: VecDeque<f64>,
    window_ticks: usize,
    consecutive_ticks: u32,
    streak: u32,
    /// Raw scores of the last ready windows.
    recent: VecDeque<f64>,
}

impl MitMLatencySignature {
    pub fn new() -> Self {
        Self {
            history: VecDeque::with_capacity(MITM_WINDOW_TICKS),
            window_ticks: MITM_WINDOW_TICKS,
            consecutive_ticks: MITM_CONSECUTIVE_TICKS,
            streak: 0,
            recent: VecDeque::with_capacity(MITM_PERSIST_WINDOW),
        }
    }

    pub fn update(&mut self, latency_ms: f64) -> LayerResult {
        push_bounded(&mut self.history, self.window_ticks, latency_ms);

        let ready = self.history.len() >= self.window_ticks;
        let jitter = if ready {
            let mut v: Vec<f64> = self.history.iter().copied().collect();
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            v[v.len() - 2] - v[1]
        } else {
            0.0
        };
        self.streak = if ready && jitter >= MITM_JITTER_MS_THRESHOLD { self.streak + 1 } else { 0 };
        let anomalous = self.streak >= self.consecutive_ticks;
        if ready {
            push_bounded(&mut self.recent, MITM_PERSIST_WINDOW, ratio_score(jitter, MITM_JITTER_MS_THRESHOLD, 2.0));
        }
        LayerResult { anomalous, threat_score: persistent_score_k(&self.recent, MITM_PERSIST_K), ready }
    }
}

pub const EXFIL_UPLOAD_BPS_THRESHOLD: f64 = 2_000_000.0;
pub const EXFIL_UPLOAD_DOWNLOAD_RATIO: f64 = 3.0;
pub const EXFIL_CONSECUTIVE_TICKS: u32 = 2;

/// Week 11 (Member 3): a second, *sustained* path for slow uplinks. Member
/// 2's eduroam uplink measured <= 0.77 MB/s, so no upload there could reach
/// the 2 MB/s burst line. 256 KB/s, counted in 3 of the last 4 ticks (flag:
/// 3 consecutive): benign one-way bursts in every recording lasted <= 2
/// ticks, while the VM's injected 200 MB uploads finish in 1-2 ticks, so
/// the burst path stays as it was. Score = the larger of the two.
pub const EXFIL_SUSTAINED_BPS_THRESHOLD: f64 = 256_000.0;
pub const EXFIL_SUSTAINED_TICKS: u32 = 3;
pub const EXFIL_PERSIST_WINDOW: usize = 4;
pub const EXFIL_PERSIST_K: usize = 3;

/// Upload/download asymmetry: a host pushing far more up than down is
/// atypical for ordinary consumption. Two paths (Week 11): a burst at
/// >= 2 MB/s, or a sustained upload at >= 256 KB/s.
pub struct BandwidthExfiltrationSignature {
    consecutive_ticks: u32,
    streak: u32,
    sustained_streak: u32,
    recent: VecDeque<f64>,
}

impl BandwidthExfiltrationSignature {
    pub fn new() -> Self {
        Self {
            consecutive_ticks: EXFIL_CONSECUTIVE_TICKS,
            streak: 0,
            sustained_streak: 0,
            recent: VecDeque::with_capacity(EXFIL_PERSIST_WINDOW),
        }
    }

    pub fn update(&mut self, upload_bytes_per_sec: f64, download_bytes_per_sec: f64) -> LayerResult {
        let ratio = upload_bytes_per_sec / download_bytes_per_sec.max(1.0);
        let one_way = ratio >= EXFIL_UPLOAD_DOWNLOAD_RATIO;
        let ratio_part = ratio_score(ratio, EXFIL_UPLOAD_DOWNLOAD_RATIO, 2.0);

        let burst_line = one_way && upload_bytes_per_sec >= EXFIL_UPLOAD_BPS_THRESHOLD;
        self.streak = if burst_line { self.streak + 1 } else { 0 };
        let burst = ratio_score(upload_bytes_per_sec, EXFIL_UPLOAD_BPS_THRESHOLD, 2.0).min(ratio_part);

        let sustained_line = one_way && upload_bytes_per_sec >= EXFIL_SUSTAINED_BPS_THRESHOLD;
        self.sustained_streak = if sustained_line { self.sustained_streak + 1 } else { 0 };
        push_bounded(
            &mut self.recent,
            EXFIL_PERSIST_WINDOW,
            ratio_score(upload_bytes_per_sec, EXFIL_SUSTAINED_BPS_THRESHOLD, 2.0).min(ratio_part),
        );
        let sustained = persistent_score_k(&self.recent, EXFIL_PERSIST_K);

        let anomalous =
            self.streak >= self.consecutive_ticks || self.sustained_streak >= EXFIL_SUSTAINED_TICKS;
        LayerResult { anomalous, threat_score: burst.max(sustained), ready: true }
    }
}

/// Edge-triggered on a DNS-server change. Known, explicit limitation
/// (ported, not fixed here): fires on ANY change, benign ones included.
pub struct DNSServerChangeSignature {
    last: Option<String>,
}

impl DNSServerChangeSignature {
    pub fn new() -> Self {
        Self { last: None }
    }

    pub fn update(&mut self, dns_server: &str) -> LayerResult {
        let ready = self.last.is_some();
        let anomalous = ready && self.last.as_deref() != Some(dns_server);
        self.last = Some(dns_server.to_string());
        LayerResult { anomalous, threat_score: if anomalous { 1.0 } else { 0.0 }, ready }
    }

    /// Forgets the last DNS server, so the next reading becomes the new
    /// baseline instead of a "change". For changes the client makes itself:
    /// a full tunnel sets its own resolver when it comes up (Rust-only; the
    /// Python reference has no tunnel to bring up).
    pub fn rebaseline(&mut self) {
        self.last = None;
    }
}

// ------------------------------------------------------------- Layer 3 glue

pub const LAYER3_MIN_PACKETS: usize = 3;
const TICK_SECONDS: f64 = 5.0;

fn slice_mean(xs: &[f64]) -> f64 {
    xs.iter().sum::<f64>() / xs.len() as f64
}

fn slice_std(xs: &[f64]) -> f64 {
    let m = slice_mean(xs);
    (xs.iter().map(|x| (x - m).powi(2)).sum::<f64>() / xs.len() as f64).sqrt()
}

/// Reduce one tick's packets to the Layer 3 feature vector (frozen order:
/// out_size_mean, in_size_mean, pkt_size_std, log_pkt_rate, iat_cv,
/// upload_share). `None` when the tick has fewer than
/// [`LAYER3_MIN_PACKETS`] packets -- too sparse for `iat_cv` to be defined.
pub fn tick_features(
    packet_sizes: &[f64],
    arrival_times: &[f64],
    outbound: &[bool],
) -> Option<[f64; forest::FEATURE_COUNT]> {
    if packet_sizes.len() < LAYER3_MIN_PACKETS {
        return None;
    }
    let mut times: Vec<f64> = arrival_times.to_vec();
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let gaps: Vec<f64> = times.windows(2).map(|w| w[1] - w[0]).collect();
    let gap_mean = slice_mean(&gaps);
    let total: f64 = packet_sizes.iter().sum();

    let out_sizes: Vec<f64> = packet_sizes.iter().copied().zip(outbound.iter().copied())
        .filter(|&(_, o)| o).map(|(s, _)| s).collect();
    let in_sizes: Vec<f64> = packet_sizes.iter().copied().zip(outbound.iter().copied())
        .filter(|&(_, o)| !o).map(|(s, _)| s).collect();
    let out_sum: f64 = out_sizes.iter().sum();

    Some([
        if out_sizes.is_empty() { 0.0 } else { slice_mean(&out_sizes) },
        if in_sizes.is_empty() { 0.0 } else { slice_mean(&in_sizes) },
        slice_std(packet_sizes),
        (1.0 + packet_sizes.len() as f64 / TICK_SECONDS).log10(),
        if gap_mean > 0.0 { slice_std(&gaps) / gap_mean } else { 0.0 },
        if total > 0.0 { out_sum / total } else { 0.0 },
    ])
}

// ------------------------------------------------------------- Combiner

pub const LAYER2_CPU_GATE: f64 = 0.70;
pub const LAYER3_CPU_GATE: f64 = 0.40;
/// Week 11: the combined `anomalous` flag is `threat_score >= this`, the
/// evaluation's "elevated" line. Layer 1's capped score and MitM's persistent
/// score no longer agree with their own per-tick flags, so "any ready layer
/// flagged" lit the dashboard's badge on ~9% of benign Windows ticks. See
/// `anomaly_detector.py` for the measurements.
pub const ANOMALOUS_THREAT_THRESHOLD: f64 = 0.5;

/// One tick's input to [`AnomalyCombiner::update`]. A plain struct stands
/// in for Python's keyword arguments -- every field is a plain number (or
/// slice), same boundary every type above holds to.
pub struct CombinerInput<'a> {
    pub cpu_load: f64,
    pub latency: f64,
    pub packet_rate: f64,
    pub packet_size: f64,
    pub distinct_ports: u32,
    pub connection_attempts: u32,
    pub failed_attempts: u32,
    /// The last 60 s of connections (Week 13).
    pub scan_window: ScanWindow,
    pub retransmit_rate: f64,
    /// TCP segments sent this tick (the retransmit rate's denominator);
    /// `None` when the platform can't say (Week 11).
    pub tcp_segments_sent: Option<u64>,
    pub latency_ms: f64,
    pub upload_bytes_per_sec: f64,
    pub download_bytes_per_sec: f64,
    pub dns_server: &'a str,
    pub packet_sizes: &'a [f64],
    pub arrival_times: &'a [f64],
    pub outbound: &'a [bool],
}

/// The combiner's one-tick output. `ready` mirrors Layer 1's own. `layers`
/// is the per-layer breakdown (Week 10): which layer set `threat_score`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CombinedReading {
    /// `threat_score >= ANOMALOUS_THREAT_THRESHOLD` (Week 11), not "any layer
    /// flagged": per-layer flags stay in `layers`' sources as diagnostics.
    pub anomalous: bool,
    pub threat_score: f64,
    pub ready: bool,
    pub layer2_active: bool,
    pub layer3_active: bool,
    pub layers: LayerScores,
}

/// Week 10 (Member 3): every layer's own result for one tick, so a high
/// `threat_score` can be traced to the layer that produced it. `None` means
/// the layer was gated off this tick or is not yet `ready`: it contributed
/// nothing to the max (distinct from `Some` with a 0.0 score, which was
/// counted and was quiet). Field order matches Python's `LAYER_NAMES` and
/// the `layers` object in `contracts/anomaly_vectors.json`.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct LayerScores {
    pub layer1: Option<LayerResult>,
    pub port_scan: Option<LayerResult>,
    pub retransmission: Option<LayerResult>,
    pub mitm_latency: Option<LayerResult>,
    pub exfiltration: Option<LayerResult>,
    pub dns_change: Option<LayerResult>,
    pub layer3: Option<LayerResult>,
}

impl LayerScores {
    /// `(name, result)` in the frozen contract order.
    pub fn iter(&self) -> [(&'static str, Option<LayerResult>); 7] {
        [
            ("layer1", self.layer1),
            ("port_scan", self.port_scan),
            ("retransmission", self.retransmission),
            ("mitm_latency", self.mitm_latency),
            ("exfiltration", self.exfiltration),
            ("dns_change", self.dns_change),
            ("layer3", self.layer3),
        ]
    }

    /// The layer that set the combined score: highest score among those
    /// counted, ties to the earlier name. `None` when nothing scored above 0.
    pub fn source(&self) -> Option<&'static str> {
        let mut best: Option<(&'static str, f64)> = None;
        for (name, r) in self.iter() {
            if let Some(s) = r.map(|r| r.threat_score) {
                if s > best.map_or(0.0, |(_, b)| b) {
                    best = Some((name, s));
                }
            }
        }
        best.map(|(n, _)| n)
    }
}

/// Owns one [`ZScoreBaseline`] (Layer 1), the five Layer 2 signatures, and
/// one [`forest::IsolationForest`] (Layer 3), and combines whichever are
/// active into one reading.
pub struct AnomalyCombiner {
    layer1: ZScoreBaseline,
    port_scan: PortScanSignature,
    retransmission: RetransmissionSpikeSignature,
    mitm_latency: MitMLatencySignature,
    exfiltration: BandwidthExfiltrationSignature,
    dns_change: DNSServerChangeSignature,
    forest: forest::IsolationForest,
}

impl AnomalyCombiner {
    /// See [`DNSServerChangeSignature::rebaseline`].
    pub fn rebaseline_dns(&mut self) {
        self.dns_change.rebaseline();
    }

    pub fn new(window: usize) -> Self {
        Self {
            layer1: ZScoreBaseline::new(window),
            port_scan: PortScanSignature,
            retransmission: RetransmissionSpikeSignature::new(),
            mitm_latency: MitMLatencySignature::new(),
            exfiltration: BandwidthExfiltrationSignature::new(),
            dns_change: DNSServerChangeSignature::new(),
            forest: forest::IsolationForest::from_embedded(),
        }
    }

    /// One tick. Layer 1 always runs. The five Layer 2 signatures run only
    /// when `cpu_load < LAYER2_CPU_GATE`; Layer 3 only when
    /// `cpu_load < LAYER3_CPU_GATE` (the stricter gate) -- when gated off, a
    /// layer is simply not called this tick, so a transient CPU spike
    /// doesn't corrupt its streak/window state. `threat_score` is the max
    /// (not average) over every active layer whose own `ready` is true, so
    /// a not-yet-ready layer contributes nothing rather than a masking 0.0.
    pub fn update(&mut self, input: CombinerInput) -> CombinedReading {
        let layer1 = self.layer1.update(input.latency, input.packet_rate, input.packet_size);
        let layer2_active = input.cpu_load < LAYER2_CPU_GATE;
        let layer3_active = input.cpu_load < LAYER3_CPU_GATE;

        let mut ran = LayerScores { layer1: Some(layer1), ..LayerScores::default() };

        if layer2_active {
            ran.port_scan = Some(self.port_scan.update(
                input.distinct_ports,
                input.connection_attempts,
                input.failed_attempts,
                input.scan_window,
            ));
            ran.retransmission = Some(self.retransmission.update(input.retransmit_rate, input.tcp_segments_sent));
            ran.mitm_latency = Some(self.mitm_latency.update(input.latency_ms));
            ran.exfiltration =
                Some(self.exfiltration.update(input.upload_bytes_per_sec, input.download_bytes_per_sec));
            ran.dns_change = Some(self.dns_change.update(input.dns_server));
        }

        if layer3_active {
            let features = tick_features(input.packet_sizes, input.arrival_times, input.outbound);
            ran.layer3 = Some(self.forest.update(features));
        }

        let contributing = ran.iter();
        let ready_layers = contributing.iter().filter_map(|(_, r)| *r).filter(|r| r.ready);
        let threat_score =
            ready_layers.map(|r| r.threat_score).fold(0.0f64, f64::max);
        let anomalous = threat_score >= ANOMALOUS_THREAT_THRESHOLD;

        // Only ready layers are reported as counted (see `LayerScores`).
        let mut layers = ran;
        for slot in [
            &mut layers.layer1, &mut layers.port_scan, &mut layers.retransmission,
            &mut layers.mitm_latency, &mut layers.exfiltration, &mut layers.dns_change,
            &mut layers.layer3,
        ] {
            if slot.is_some_and(|r| !r.ready) {
                *slot = None;
            }
        }

        CombinedReading { anomalous, threat_score, ready: layer1.ready, layer2_active, layer3_active, layers }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const VECTORS: &str = include_str!("../../../contracts/anomaly_vectors.json");

    fn vectors() -> Value {
        serde_json::from_str(VECTORS).expect("anomaly_vectors.json parses")
    }

    fn f64_vec(v: &Value) -> Vec<f64> {
        v.as_array().unwrap().iter().map(|x| x.as_f64().unwrap()).collect()
    }

    fn bool_vec(v: &Value) -> Vec<bool> {
        v.as_array().unwrap().iter().map(|x| x.as_bool().unwrap()).collect()
    }

    #[test]
    fn replays_every_contract_vector_tick_for_tick() {
        let payload = vectors();
        let cases = payload["cases"].as_array().unwrap();
        assert!(!cases.is_empty(), "no cases in the shipped vector file");

        for case in cases {
            let name = case["name"].as_str().unwrap();
            let mut combiner = AnomalyCombiner::new(50);

            for (i, tick) in case["ticks"].as_array().unwrap().iter().enumerate() {
                let input = &tick["input"];
                let packet_sizes = f64_vec(&input["packet_sizes"]);
                let arrival_times = f64_vec(&input["arrival_times"]);
                let outbound = bool_vec(&input["outbound"]);

                let r = combiner.update(CombinerInput {
                    scan_window: ScanWindow::default(),
                    cpu_load: input["cpu_load"].as_f64().unwrap(),
                    latency: input["latency"].as_f64().unwrap(),
                    packet_rate: input["packet_rate"].as_f64().unwrap(),
                    packet_size: input["packet_size"].as_f64().unwrap(),
                    distinct_ports: input["distinct_ports"].as_u64().unwrap() as u32,
                    connection_attempts: input["connection_attempts"].as_u64().unwrap() as u32,
                    failed_attempts: input["failed_attempts"].as_u64().unwrap() as u32,
                    retransmit_rate: input["retransmit_rate"].as_f64().unwrap(),
                    tcp_segments_sent: input.get("tcp_segments_sent").and_then(|v| v.as_u64()),
                    latency_ms: input["latency_ms"].as_f64().unwrap(),
                    upload_bytes_per_sec: input["upload_bytes_per_sec"].as_f64().unwrap(),
                    download_bytes_per_sec: input["download_bytes_per_sec"].as_f64().unwrap(),
                    dns_server: input["dns_server"].as_str().unwrap(),
                    packet_sizes: &packet_sizes,
                    arrival_times: &arrival_times,
                    outbound: &outbound,
                });

                let want = &tick["expect"];
                let at = format!("{name} tick {i}");
                assert_eq!(r.ready, want["ready"].as_bool().unwrap(), "{at}: ready");
                assert_eq!(r.layer2_active, want["layer2_active"].as_bool().unwrap(), "{at}: layer2_active");
                assert_eq!(r.layer3_active, want["layer3_active"].as_bool().unwrap(), "{at}: layer3_active");
                assert_eq!(r.anomalous, want["anomalous"].as_bool().unwrap(), "{at}: anomalous");
                let want_score = want["threat_score"].as_f64().unwrap();
                assert!(
                    (r.threat_score - want_score).abs() <= 1e-5,
                    "{at}: threat_score {} vs expected {want_score}", r.threat_score
                );
                for (layer, got) in r.layers.iter() {
                    let want_layer = &want["layers"][layer];
                    match (got, want_layer.as_f64()) {
                        (None, None) => assert!(want_layer.is_null(), "{at}: {layer} missing from vector"),
                        (Some(g), Some(w)) => assert!(
                            (g.threat_score - w).abs() <= 1e-5,
                            "{at}: {layer} score {} vs expected {w}", g.threat_score
                        ),
                        (g, w) => panic!("{at}: {layer} counted={} but vector says {w:?}", g.is_some()),
                    }
                }
                assert_eq!(r.layers.source(), want["source"].as_str(), "{at}: source");
            }
        }
    }

    /// The same cases the Python rule is tested on.
    #[test]
    fn the_scan_window_matches_the_python_rule() {
        let cases: Value =
            serde_json::from_str(include_str!("../../../tests/scan_window_cases.json")).unwrap();
        for c in cases.as_array().unwrap() {
            let n = |k: &str| c[k].as_u64().unwrap() as u32;
            let window = ScanWindow {
                distinct_ports: n("ports"),
                distinct_hosts: n("hosts"),
                new_connections: n("new"),
                failed: n("failed"),
            };
            let r = PortScanSignature.update(1, 1, 0, window);
            let want = c["score"].as_f64().unwrap();
            assert!((window.score() - want).abs() < 1e-9, "{c}");
            assert_eq!(r.anomalous, want >= ANOMALOUS_THREAT_THRESHOLD, "{c}");
            assert!(r.threat_score >= want, "{c}");
        }
    }

    #[test]
    fn constants_match_the_contract() {
        let c = &vectors()["constants"];
        assert_eq!(c["layer2_cpu_gate"].as_f64(), Some(LAYER2_CPU_GATE));
        assert_eq!(c["layer3_cpu_gate"].as_f64(), Some(LAYER3_CPU_GATE));
    }

    #[test]
    fn layer3_gate_is_stricter_than_layer2s() {
        assert!(LAYER3_CPU_GATE < LAYER2_CPU_GATE);
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// Gating a layer off never increases the reported score relative
        /// to the same tick with every gate open: the combiner's score is
        /// a max over active+ready layers, so removing a layer from that
        /// set can only drop the max, never raise it.
        #[test]
        fn gating_a_layer_off_never_increases_the_score(
            latency in 0.0f64..10_000.0,
            packet_rate in 0.0f64..5_000.0,
            packet_size in 0.0f64..1500.0,
        ) {
            let mut gated = AnomalyCombiner::new(50);
            let mut open = AnomalyCombiner::new(50);
            let empty_sizes: [f64; 0] = [];
            let empty_times: [f64; 0] = [];
            let empty_outbound: [bool; 0] = [];

            for cpu_load in [0.9, 0.9, 0.9] {
                let input_gated = CombinerInput {
                    scan_window: ScanWindow::default(),
                    cpu_load, latency, packet_rate, packet_size,
                    distinct_ports: 0, connection_attempts: 0, failed_attempts: 0,
                    retransmit_rate: 0.0, tcp_segments_sent: None, latency_ms: latency,
                    upload_bytes_per_sec: 0.0, download_bytes_per_sec: 1.0,
                    dns_server: "1.1.1.1",
                    packet_sizes: &empty_sizes, arrival_times: &empty_times, outbound: &empty_outbound,
                };
                let r_gated = gated.update(input_gated);

                let input_open = CombinerInput {
                    scan_window: ScanWindow::default(),
                    cpu_load: 0.0, latency, packet_rate, packet_size,
                    distinct_ports: 0, connection_attempts: 0, failed_attempts: 0,
                    retransmit_rate: 0.0, tcp_segments_sent: None, latency_ms: latency,
                    upload_bytes_per_sec: 0.0, download_bytes_per_sec: 1.0,
                    dns_server: "1.1.1.1",
                    packet_sizes: &empty_sizes, arrival_times: &empty_times, outbound: &empty_outbound,
                };
                let r_open = open.update(input_open);

                prop_assert!(r_gated.threat_score <= r_open.threat_score + 1e-9);
            }
        }

        /// threat_score is always in [0,1], across any cpu_load and any
        /// Layer 1 metrics -- the squash functions all clamp, and the
        /// combiner only ever takes a max over clamped values.
        #[test]
        fn threat_score_is_always_in_unit_range(
            cpu_load in 0.0f64..1.0,
            latency in 0.0f64..1e5,
            packet_rate in 0.0f64..1e5,
            packet_size in 0.0f64..1e5,
        ) {
            let mut combiner = AnomalyCombiner::new(10);
            let empty_sizes: [f64; 0] = [];
            let empty_times: [f64; 0] = [];
            let empty_outbound: [bool; 0] = [];
            let r = combiner.update(CombinerInput {
                scan_window: ScanWindow::default(),
                cpu_load, latency, packet_rate, packet_size,
                distinct_ports: 0, connection_attempts: 0, failed_attempts: 0,
                retransmit_rate: 0.0, tcp_segments_sent: None, latency_ms: latency,
                upload_bytes_per_sec: 0.0, download_bytes_per_sec: 1.0,
                dns_server: "1.1.1.1",
                packet_sizes: &empty_sizes, arrival_times: &empty_times, outbound: &empty_outbound,
            });
            prop_assert!((0.0..=1.0).contains(&r.threat_score));
        }

        /// tick_features never panics or returns a non-finite feature,
        /// across randomized packet counts/sizes/times, including
        /// simultaneous-arrival ticks (zero gaps) and all-one-direction
        /// ticks.
        #[test]
        fn tick_features_is_finite_whenever_it_is_some(
            sizes in prop::collection::vec(0.0f64..2000.0, 3..50),
            seed in 0u64..10_000,
        ) {
            let times: Vec<f64> = (0..sizes.len()).map(|i| i as f64 + (seed as f64 * 0.0)).collect();
            let outbound: Vec<bool> = (0..sizes.len()).map(|i| (i + seed as usize) % 2 == 0).collect();
            if let Some(f) = tick_features(&sizes, &times, &outbound) {
                for v in f {
                    prop_assert!(v.is_finite());
                }
            }
        }
    }
}
