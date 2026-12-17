//! Week 10 (Member 3): record what the anomaly layers see on *this* machine's
//! real network, with no VPN server and no tunnel.
//!
//! The question it answers: on an ordinary network with no attack running,
//! which layer drives `THREAT`, and from which raw input? It runs the live
//! client's exact detector path (`SysinfoDeviceState` + `SystemTrafficSignals`
//! -> `ThreatMonitor`, one tick every 5 s, a warm-up sample first, the same
//! as `VpnSession`), and logs every raw input and every layer's own score per
//! tick. `evaluation/analysis/attribute_threat.py` reads the output.
//!
//! macOS: `traffic.rs` reads no retransmit counter here (macOS is out of the
//! delivery plan's scope) and this release's `netstat -s` reports zeros.
//! With `--macos-retx` the recorder sums `nettop`'s per-process `re-tx` and
//! `bytes_out` (both cumulative bytes) and feeds delta(re-tx)/delta(bytes_out)
//! to the combiner as `retransmit_rate`. That is a byte ratio over live
//! sockets, not Windows'/Linux's segment ratio; the record says so in
//! `retransmit_source`.
//!
//! Week 11: every tick also logs `tcp_segments_sent`, the rate's denominator
//! (Windows/Linux: the OS segment counter delta; macOS `--macos-retx`:
//! delta(bytes_out) / 1448, an MSS-sized estimate), because the
//! retransmission signature ignores a rate built on fewer than
//! `RETRANS_MIN_SEGMENTS` segments.
//!
//! Week 13: `distinct_ports_60s`, `distinct_hosts_60s`, `new_60s` and
//! `failed_60s` describe the connections opened in the last 60 s
//! (`traffic::WindowCounts`). They come from reading the TCP table every
//! `connection_poll_ms`; the per-tick counts still compare one reading per
//! tick. Counts only, never addresses; always 0 on macOS, which has no
//! connection readings. Header `v` is 5. (`v` 4 had the first two, read
//! once per tick: do not mix the two versions.)
//!
//!   cargo run -p desktop --example record_detector -- \
//!       --minutes 30 --label home-wifi --out trace.jsonl [--macos-retx]

use std::fs::File;
use std::io::{BufWriter, Write};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use desktop_lib::device_state::SysinfoDeviceState;
use desktop_lib::traffic::SystemTrafficSignals;
use vpn_core::state::{DeviceReadings, TrafficSignals};
use vpn_core::session::ThreatMonitor;

const TICK: Duration = Duration::from_secs(5);

fn unix_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_millis()
}

/// `(sum bytes_out, sum re-tx bytes)` over every process `nettop` lists.
fn nettop_totals() -> Option<(u64, u64)> {
    let out = Command::new("nettop")
        .args(["-P", "-L", "1", "-x", "-n", "-J", "bytes_out,re-tx"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next()?.split(',').collect();
    let col = |name: &str| header.iter().position(|h| *h == name);
    let (bo, rt) = (col("bytes_out")?, col("re-tx")?);
    let (mut sent, mut retx) = (0u64, 0u64);
    for line in lines {
        let f: Vec<&str> = line.split(',').collect();
        sent += f.get(bo).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        retx += f.get(rt).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    }
    Some((sent, retx))
}

fn main() {
    let (mut minutes, mut label, mut out, mut macos_retx) =
        (30.0f64, String::from("unlabelled"), String::from("detector.jsonl"), false);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_else(|| panic!("{a} needs a value"));
        match a.as_str() {
            "--minutes" => minutes = val().parse().expect("--minutes"),
            "--label" => label = val(),
            "--out" => out = val(),
            "--macos-retx" => macos_retx = true,
            other => panic!("unknown argument {other}"),
        }
    }

    let device = SysinfoDeviceState::new();
    let traffic = SystemTrafficSignals::new();
    let mut monitor = ThreatMonitor::new();
    let mut nettop_prev = if macos_retx { nettop_totals() } else { None };

    let mut w = BufWriter::new(File::create(&out).expect("create --out"));
    let header = serde_json::json!({
        "kind": "header", "v": 5, "connection_poll_ms": desktop_lib::traffic::POLL.as_millis() as u64, "scenario": "benign-detector-only", "label": label,
        "minutes": minutes, "t_unix_ms": unix_ms().to_string(),
        "os": std::env::consts::OS, "arch": std::env::consts::ARCH,
        "retransmit_source": if macos_retx { "nettop re-tx bytes / bytes_out (macOS)" } else { "traffic.rs (OS segment counters; zero on macOS)" },
        "note": "no VPN server or tunnel: detector inputs only, every layer's score per tick",
    });
    writeln!(w, "{header}").unwrap();

    /// macOS stand-in: (rate, MSS-sized segments) from nettop; elsewhere the
    /// sample's own reading, unchanged.
    const MSS: u64 = 1448;
    let mut next_retx = |sample_rate: f64, sample_segments: Option<u64>| -> (f64, Option<u64>) {
        if !macos_retx {
            return (sample_rate, sample_segments);
        }
        let now = nettop_totals();
        let reading = match (nettop_prev, now) {
            (Some((s0, r0)), Some((s1, r1))) if s1 > s0 && r1 >= r0 => {
                (((r1 - r0) as f64 / (s1 - s0) as f64).clamp(0.0, 1.0), Some((s1 - s0).div_ceil(MSS)))
            }
            // a socket closed and took its counters with it, or nothing sent
            _ => (0.0, None),
        };
        nettop_prev = now;
        reading
    };

    // Warm-up sample, as `VpnSession::connect` takes one before tick 1.
    {
        let readings = DeviceReadings::read(&device);
        let mut s = traffic.sample();
        (s.retransmit_rate, s.tcp_segments_sent) = next_retx(s.retransmit_rate, s.tcp_segments_sent);
        monitor.update(&readings, &s);
    }

    let deadline = Instant::now() + Duration::from_secs_f64(minutes * 60.0);
    let mut tick = 0u64;
    let mut next = Instant::now() + TICK;
    while Instant::now() < deadline {
        std::thread::sleep(next.saturating_duration_since(Instant::now()));
        next += TICK;
        tick += 1;

        let readings = DeviceReadings::read(&device);
        let mut s = traffic.sample();
        let window = traffic.window_counts();
        (s.retransmit_rate, s.tcp_segments_sent) = next_retx(s.retransmit_rate, s.tcp_segments_sent);
        let r = monitor.update(&readings, &s);

        let layers: serde_json::Map<String, serde_json::Value> = r
            .layers
            .iter()
            .into_iter()
            .map(|(n, l)| (n.to_string(), l.map(|l| l.threat_score).into()))
            .collect();
        let latency_ms = readings.latency.map(|d| d.as_secs_f64() * 1000.0);
        let rec = serde_json::json!({
            "kind": "tick", "tick": tick, "t_unix_ms": unix_ms().to_string(),
            "threat": r.threat_score, "anomalous": r.anomalous, "threat_source": r.layers.source(),
            "layers": layers,
            "layer1_ready": r.ready, "layer2_active": r.layer2_active, "layer3_active": r.layer3_active,
            "cpu_load": readings.cpu_load, "latency_ms": latency_ms,
            // Same field names record_trace.rs writes, so one analysis reads both.
            "state": [readings.cpu_load, 0.0,
                      latency_ms.map_or(1.0, |l| (l / 300.0).min(1.0)), 0.0, 0.0, 0.0, r.threat_score],
            "retransmit_rate": s.retransmit_rate, "tcp_segments_sent": s.tcp_segments_sent,
            "distinct_ports": s.distinct_dest_ports,
            "distinct_ports_60s": window.distinct_ports, "distinct_hosts_60s": window.distinct_hosts,
            "new_60s": window.new_connections, "failed_60s": window.failed,
            "new_connections": s.connection_attempts, "failed_connections": s.failed_attempts,
            "upload_bytes_per_sec": s.upload_bytes_per_sec, "download_bytes_per_sec": s.download_bytes_per_sec,
            "packet_rate": s.packet_rate, "mean_packet_size": s.mean_packet_size, "dns_server": s.dns_server,
        });
        writeln!(w, "{rec}").unwrap();
        w.flush().unwrap();
        if tick % 12 == 0 {
            eprintln!("[{label}] tick {tick:>4}  threat {:.2}  source {:?}", r.threat_score, r.layers.source());
        }
    }
    eprintln!("[{label}] {tick} ticks -> {out}");
}
