//! Week 10 (Member 3): real handshakes, timed one by one, for `evaluation/`.
//!
//! Runs `rounds` randomized complete blocks: every round does one handshake
//! at each requested ML-KEM level, in an order shuffled per round from
//! `--seed`. So the levels are interleaved in time and no level always runs
//! first (a strict ABAB order would give one level a fixed position effect).
//! Each handshake is `vpn_core::protocol::transport::handshake`, the
//! client's real call path: TCP connect, ClientHello -> ServerHello ->
//! ClientFinish -> ServerFinish, close.
//!
//! One JSON line per handshake goes to `--out`: wall time, this process's
//! user and system CPU time for that handshake (getrusage deltas; the example
//! is single-threaded), and wall-clock start/end in Unix nanoseconds. The
//! start/end times are what lets `evaluation/analysis/pcap_decompose.py`
//! line each record up with its TCP flow in a pcap taken on the same host.
//!
//! The client's WireGuard key is derived from a fixed `--wg-seed` (not from
//! `--seed`, which only orders the levels), so every handshake from every
//! run is a reconnect of the same peer: the server's registry gains one
//! entry in total, not one per handshake or per run. `--pace-ms` (default 2500) keeps the rate
//! under the server's per-IP limit (`guard.rs`: burst 20, 30/min), so the
//! guard never refuses a measurement.
//!
//! ```text
//! cargo run --release -p vpn_core --example hs_timing -- \
//!     --server 168.144.73.113:51821 --vk @server-vk.hex \
//!     --rounds 30 --warmup 2 --label wifi-droplet --out evaluation/raw/hs/wifi.jsonl
//! ```

use std::fs::OpenOptions;
use std::io::Write;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::SeedableRng;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use vpn_core::crypto::MlKemLevel;
use vpn_core::protocol::handshake;
use x25519_dalek::{PublicKey, StaticSecret};

// `getrusage` is Unix-only. Without this gate the example failed to build on
// Windows, and with it `cargo test -p vpn_core`. On other platforms the tool
// refuses to run instead of reporting made-up CPU times.
#[cfg(not(unix))]
fn cpu_times_ns() -> (u64, u64) {
    panic!("hs_timing measures CPU time with getrusage; run it on Linux or macOS")
}

#[cfg(unix)]
fn cpu_times_ns() -> (u64, u64) {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `ru` is a valid, writable rusage; RUSAGE_SELF is always valid.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    assert_eq!(rc, 0, "getrusage failed");
    let tv = |t: libc::timeval| t.tv_sec as u64 * 1_000_000_000 + t.tv_usec as u64 * 1_000;
    (tv(ru.ru_utime), tv(ru.ru_stime))
}

fn unix_ns() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock before 1970").as_nanos()
}

fn level(s: &str) -> MlKemLevel {
    match s {
        "512" => MlKemLevel::MlKem512,
        "768" => MlKemLevel::MlKem768,
        "1024" => MlKemLevel::MlKem1024,
        other => panic!("unknown level {other} (512, 768 or 1024)"),
    }
}

fn main() {
    let mut server = String::from("168.144.73.113:51821");
    let mut vk_arg = String::from("@server-vk.hex");
    let (mut rounds, mut warmup, mut pace_ms, mut seed) = (10u32, 2u32, 2500u64, 1u64);
    // Added to every recorded round number, so blocks of one condition run
    // in several invocations (interleaved with other conditions) stay
    // uniquely numbered and pairable.
    let mut round_offset = 0u32;
    let mut wg_seed_n = 0x5157_4b45_5931u64; // fixed: one evaluation peer on the server
    let mut levels = vec![MlKemLevel::MlKem512, MlKemLevel::MlKem768, MlKemLevel::MlKem1024];
    let mut label = String::from("unlabelled");
    let mut out = String::from("hs_timing.jsonl");

    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_else(|| panic!("{a} needs a value"));
        match a.as_str() {
            "--server" => server = val(),
            "--vk" => vk_arg = val(),
            "--rounds" => rounds = val().parse().expect("--rounds"),
            "--warmup" => warmup = val().parse().expect("--warmup"),
            "--pace-ms" => pace_ms = val().parse().expect("--pace-ms"),
            "--seed" => seed = val().parse().expect("--seed"),
            "--round-offset" => round_offset = val().parse().expect("--round-offset"),
            "--wg-seed" => wg_seed_n = val().parse().expect("--wg-seed"),
            "--levels" => levels = val().split(',').map(level).collect(),
            "--label" => label = val(),
            "--out" => out = val(),
            other => panic!("unknown argument {other}"),
        }
    }

    let vk_hex = match vk_arg.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path).expect("read verifying key file"),
        None => vk_arg,
    };
    let vk = hex::decode(vk_hex.trim()).expect("verifying key is not hex");

    let mut rng = StdRng::seed_from_u64(seed);
    let mut wg_seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut StdRng::seed_from_u64(wg_seed_n), &mut wg_seed);
    let wg_pub = PublicKey::from(&StaticSecret::from(wg_seed)).to_bytes();

    let mut file = OpenOptions::new().create(true).append(true).open(&out).expect("open --out");
    let pace = Duration::from_millis(pace_ms);
    let total = warmup + rounds;
    eprintln!("{label}: {total} rounds x {} levels against {server} ({warmup} warm-up)", levels.len());

    for round in 0..total {
        let mut order = levels.clone();
        order.shuffle(&mut rng);
        for (pos, lvl) in order.into_iter().enumerate() {
            let t0_unix = unix_ns();
            let (u0, s0) = cpu_times_ns();
            let t0 = Instant::now();
            let result = handshake(server.as_str(), lvl, wg_pub, &vk, Duration::from_secs(15));
            let wall = t0.elapsed();
            let (u1, s1) = cpu_times_ns();
            let t1_unix = unix_ns();

            let (ok, err, algo) = match &result {
                Ok(e) => (true, None, Some(e.algo.name())),
                Err(e) => (false, Some(e.to_string()), None),
            };
            let rec = serde_json::json!({
                "v": 1,
                "label": label,
                "server": server,
                "seed": seed,
                "round": round_offset + round,
                "pos": pos,
                "warmup": round < warmup,
                "level": lvl.name(),
                "t_start_unix_ns": t0_unix.to_string(),
                "t_end_unix_ns": t1_unix.to_string(),
                "wall_ns": wall.as_nanos() as u64,
                "cpu_user_ns": u1 - u0,
                "cpu_sys_ns": s1 - s0,
                "ok": ok,
                "error": err,
                "algo": algo,
            });
            writeln!(file, "{rec}").expect("write record");
            eprintln!(
                "round {round:>3} {:<11} {:>8.2} ms  {}",
                lvl.name(),
                wall.as_secs_f64() * 1e3,
                if ok { "ok" } else { "FAILED" }
            );
            std::thread::sleep(pace);
        }
    }
}
