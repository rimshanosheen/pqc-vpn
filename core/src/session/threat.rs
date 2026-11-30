//! Live readings → Member 3's anomaly combiner → the `THREAT` dimension
//! (Member 1, Week 8).
//!
//! `core::anomaly` takes plain numbers on purpose (its module docs: "wiring
//! psutil-equivalent/packet-capture sources into these inputs is separate,
//! later work"). This is that wiring: it maps one tick's
//! [`DeviceReadings`] and [`TrafficSample`] onto a [`CombinerInput`], in the
//! units the Python reference and `contracts/anomaly_vectors.json` use
//! (latency in ms, packet rate in packets/s, sizes in bytes).

use crate::anomaly::{AnomalyCombiner, CombinedReading, CombinerInput, PathThreat};
use crate::state::{DeviceReadings, TrafficSample};

/// Layer 1's rolling window, in ticks: the Python default
/// (`AnomalyCombiner(window=50)`) and what the contract vectors replay at.
/// At 5 s per tick, Layer 1 is ready about 4 minutes into a session.
pub const LAYER1_WINDOW: usize = 50;

/// The desktop ping's own 1 s timeout. Until Week 10 this was fed to the
/// anomaly layers whenever the probe got no reply.
///
/// Week 10 (Member 3): no longer fed to the layers. One lost ICMP echo on
/// ordinary Wi-Fi then read as ~950 ms of "jitter" next to 50 ms readings
/// and set THREAT to 1.0 through the MitM signature (attribution in
/// `evaluation/analysis/attribute_threat.py`). An unanswered probe is a
/// missing reading, so the layers get the last reachable one instead (0.0
/// before any). The state vector still saturates unreachable to 1.0
/// (`StatePipeline`), so a host that stays unreachable is still visible to
/// the policy. Pre-registered: evaluation/PREREGISTRATION_threat_fp.md 5.1.
pub const UNREACHABLE_LATENCY_MS: f64 = 1000.0;

/// Placeholder DNS identity before any DNS server has ever been read.
const DNS_UNKNOWN: &str = "unknown";

/// Owns the per-session anomaly state.
pub struct ThreatMonitor {
    combiner: AnomalyCombiner,
    /// Last DNS server successfully read. A failed read reuses it, so a
    /// transient read failure is never mistaken for a DNS-server change
    /// (Layer 2's DNS signature fires on *any* change).
    last_dns: Option<String>,
    /// Last reachable probe latency in ms; stands in for a lost probe.
    last_latency_ms: Option<f64>,
    /// Week 11 (D-B): what the policy sees as `THREAT`.
    path: PathThreat,
    path_threat: f64,
}

impl Default for ThreatMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl ThreatMonitor {
    pub fn new() -> Self {
        Self {
            combiner: AnomalyCombiner::new(LAYER1_WINDOW),
            last_dns: None,
            last_latency_ms: None,
            path: PathThreat::new(),
            path_threat: 0.0,
        }
    }

    /// The policy's `THREAT` after the last [`update`](Self::update): path
    /// evidence only (Week 11, D-B). The combined score [`update`] returns
    /// drives the UI's badge and log, not the policy.
    pub fn path_threat(&self) -> f64 {
        self.path_threat
    }

    /// One tick of anomaly detection.
    pub fn update(&mut self, readings: &DeviceReadings, sample: &TrafficSample) -> CombinedReading {
        if let Some(dns) = &sample.dns_server {
            self.last_dns = Some(dns.clone());
        }
        let dns = self.last_dns.as_deref().unwrap_or(DNS_UNKNOWN);

        if let Some(d) = readings.latency {
            self.last_latency_ms = Some(d.as_secs_f64() * 1000.0);
        }
        let latency_ms = self.last_latency_ms.unwrap_or(0.0);

        let sizes: Vec<f64> = sample.packets.iter().map(|p| p.size).collect();
        let times: Vec<f64> = sample.packets.iter().map(|p| p.time).collect();
        let outbound: Vec<bool> = sample.packets.iter().map(|p| p.outbound).collect();

        let reading = self.combiner.update(CombinerInput {
            cpu_load: readings.cpu_load as f64,
            latency: latency_ms,
            packet_rate: sample.packet_rate,
            packet_size: sample.mean_packet_size,
            distinct_ports: sample.distinct_dest_ports,
            connection_attempts: sample.connection_attempts,
            failed_attempts: sample.failed_attempts,
            retransmit_rate: sample.retransmit_rate,
            tcp_segments_sent: sample.tcp_segments_sent,
            latency_ms,
            upload_bytes_per_sec: sample.upload_bytes_per_sec,
            download_bytes_per_sec: sample.download_bytes_per_sec,
            dns_server: dns,
            packet_sizes: &sizes,
            arrival_times: &times,
            outbound: &outbound,
        });
        // An unready MitM window is 0.0 path evidence, the same as Python's
        // `MitMLatencySignature` (its persistent score over no windows).
        let mitm = reading
            .layer2_active
            .then(|| reading.layers.mitm_latency.map_or(0.0, |r| r.threat_score));
        self.path_threat = self.path.update(mitm);
        reading
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::anomaly::{LAYER2_CPU_GATE, LAYER3_CPU_GATE};
    use crate::state::{ConnectionType, PacketRecord};

    fn readings(cpu: f32) -> DeviceReadings {
        DeviceReadings {
            cpu_load: cpu,
            ram_available_fraction: 0.8,
            latency: Some(Duration::from_millis(20)),
            upload_rate_bytes_per_sec: 1000.0,
            connection_type: ConnectionType::Wired,
        }
    }

    fn quiet() -> TrafficSample {
        TrafficSample {
            packet_rate: 50.0,
            mean_packet_size: 500.0,
            upload_bytes_per_sec: 10_000.0,
            download_bytes_per_sec: 50_000.0,
            distinct_dest_ports: 2,
            connection_attempts: 3,
            failed_attempts: 0,
            retransmit_rate: 0.0,
            tcp_segments_sent: Some(200),
            dns_server: Some("1.1.1.1".into()),
            packets: Vec::new(),
        }
    }

    #[test]
    fn quiet_traffic_scores_zero() {
        let mut m = ThreatMonitor::new();
        for _ in 0..5 {
            let r = m.update(&readings(0.2), &quiet());
            // Graded, not binary: Layer 2's exfiltration check gives a
            // small score to any upload, so quiet is near zero, not zero.
            assert!(r.threat_score < 0.05, "{}", r.threat_score);
            assert!(!r.anomalous);
        }
    }

    fn at_latency(cpu: f32, ms: u64) -> DeviceReadings {
        DeviceReadings { latency: Some(Duration::from_millis(ms)), ..readings(cpu) }
    }

    /// Week 11 (D-B): a scan is shown to the user, but it is not path
    /// evidence, so the policy's THREAT stays at zero.
    #[test]
    fn a_port_scan_raises_the_ui_threat_but_not_the_policys() {
        let mut m = ThreatMonitor::new();
        for _ in 0..6 {
            m.update(&readings(0.2), &quiet());
        }
        let scan = TrafficSample { distinct_dest_ports: 50, connection_attempts: 50, failed_attempts: 50, ..quiet() };
        let r = m.update(&readings(0.2), &scan);
        assert!(r.threat_score >= 0.99 && r.anomalous);
        assert_eq!(m.path_threat(), 0.0);
    }

    /// Week 11 (D-B): sustained relay-like jitter reaches the policy, and
    /// holds through a gated tick and after the jitter stops (spec R3).
    #[test]
    fn sustained_jitter_is_path_evidence_and_is_held() {
        let mut m = ThreatMonitor::new();
        for i in 0..20u64 {
            m.update(&at_latency(0.2, 60 + i % 3), &quiet());
        }
        assert!(m.path_threat() < 0.05);
        for i in 0..14u64 {
            m.update(&at_latency(0.2, 60 + 400 * (i % 2)), &quiet());
        }
        let peak = m.path_threat();
        assert!(peak >= 0.5, "{peak}");
        m.update(&at_latency(0.95, 60), &quiet()); // Layer 2 gated off
        assert_eq!(m.path_threat(), peak);
        for _ in 0..30 {
            m.update(&at_latency(0.2, 60), &quiet());
        }
        assert_eq!(m.path_threat(), peak, "held for PATH_HOLD_TICKS");
        for _ in 0..crate::anomaly::PATH_HOLD_TICKS {
            m.update(&at_latency(0.2, 60), &quiet());
        }
        assert!(m.path_threat() < 0.05, "released after the hold");
    }

    #[test]
    fn port_scan_inputs_reach_layer_2() {
        let mut m = ThreatMonitor::new();
        let scan = TrafficSample { distinct_dest_ports: 40, connection_attempts: 40, failed_attempts: 38, ..quiet() };
        let r = m.update(&readings(0.2), &scan);
        assert!(r.layer2_active);
        assert!(r.anomalous);
        assert!(r.threat_score > 0.5);
    }

    /// Week 11: Member 2's idle Windows laptop. A tick that sent 2 segments
    /// and resent 1 reads 50%; that is too small a sample to be a reading.
    #[test]
    fn an_idle_tick_with_few_segments_is_not_a_retransmit_spike() {
        let mut m = ThreatMonitor::new();
        let idle = TrafficSample { retransmit_rate: 0.5, tcp_segments_sent: Some(2), ..quiet() };
        for _ in 0..6 {
            let r = m.update(&readings(0.2), &idle);
            assert_eq!(r.layers.retransmission.map(|l| l.threat_score), Some(0.0));
            assert!(r.threat_score < 0.5);
        }
        let busy = TrafficSample { retransmit_rate: 0.6, tcp_segments_sent: Some(300), ..quiet() };
        m.update(&readings(0.2), &busy);
        let r = m.update(&readings(0.2), &busy);
        assert!(r.threat_score >= 0.5, "a real storm on a busy link still counts");
    }

    #[test]
    fn layer_2_is_gated_off_under_cpu_load() {
        let mut m = ThreatMonitor::new();
        let spike = TrafficSample { retransmit_rate: 0.5, ..quiet() };
        let r = m.update(&readings(LAYER2_CPU_GATE as f32 + 0.05), &spike);
        assert!(!r.layer2_active);
        // Layer 1 isn't ready yet, so nothing contributes.
        assert_eq!(r.threat_score, 0.0);
    }

    #[test]
    fn a_failed_dns_read_is_not_a_dns_change() {
        let mut m = ThreatMonitor::new();
        m.update(&readings(0.2), &quiet());
        let r = m.update(&readings(0.2), &TrafficSample { dns_server: None, ..quiet() });
        assert!(!r.anomalous);
        let r = m.update(&readings(0.2), &quiet());
        assert!(!r.anomalous, "same server after a failed read is no change");
        let r = m.update(&readings(0.2), &TrafficSample { dns_server: Some("9.9.9.9".into()), ..quiet() });
        assert!(r.anomalous, "a real change still fires");
    }

    #[test]
    fn packets_feed_layer_3_when_present() {
        let mut m = ThreatMonitor::new();
        let packets: Vec<PacketRecord> = (0..20)
            .map(|i| PacketRecord { size: 400.0 + i as f64, time: i as f64 * 0.2, outbound: i % 2 == 0 })
            .collect();
        let r = m.update(&readings(LAYER3_CPU_GATE as f32 - 0.1), &TrafficSample { packets, ..quiet() });
        assert!(r.layer3_active);
        assert!((0.0..=1.0).contains(&r.threat_score));
    }

    /// Week 10: one lost probe between ordinary readings is a missing
    /// reading, not a 1000 ms one, so it can't fake MitM jitter.
    #[test]
    fn a_lost_probe_is_not_read_as_jitter() {
        let mut m = ThreatMonitor::new();
        let lost = DeviceReadings { latency: None, ..readings(0.2) };
        for r in [readings(0.2), readings(0.2), readings(0.2), lost, readings(0.2), readings(0.2), lost, lost] {
            let out = m.update(&r, &quiet());
            let mitm = out.layers.mitm_latency.map_or(0.0, |l| l.threat_score);
            assert!(mitm < 0.05, "lost probe raised the MitM score to {mitm}");
            assert!(out.threat_score < 0.05, "{}", out.threat_score);
        }
    }
}
