//! Week 10 (Member 3): record a real session's per-tick state sequence.
//!
//! The same loop as `vertical_slice` (the desktop app's Connect button:
//! live device readings + live traffic signals -> anomaly layers -> state
//! vector -> RL agent -> decision gate -> real handshakes against a real
//! server), but every tick is written to a JSON-lines file instead of only
//! printed: the full 7-dim state, the threat reading and which layers ran,
//! Layer 2's raw inputs, byte/packet rates, the policy's probabilities, the
//! gate's decision and what the handshake actually did, with a wall-clock
//! timestamp.
//!
//! `evaluation/analysis/replay.py` replays these recorded sequences through
//! every policy being compared. Only TIME_SINCE_REKEY depends on the policy
//! (it resets on each key rotation), so it is recomputed per policy from the
//! recorded timestamps; every other dimension is exogenous to the policy and
//! is replayed exactly as recorded.
//!
//! ```text
//! cargo run --release -p desktop --example record_trace -- \
//!     --server HOST:PORT --vk @server-vk.hex --minutes 30 \
//!     --scenario idle --session 1 --out evaluation/raw/traces/idle-1.jsonl
//! ```
//!
//! `--data-dir DIR` holds the client's WireGuard identity (`vpn::start`);
//! default: `$TMPDIR/pqc-record-trace`.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use desktop_lib::vpn::{self, ClientConfig, SessionEvent};

fn unix_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_millis()
}

fn main() {
    let mut config = ClientConfig::default();
    let (mut minutes, mut scenario, mut session, mut out) =
        (30.0f64, String::from("unlabelled"), 1u32, String::from("trace.jsonl"));
    let mut data_dir = std::env::temp_dir().join("pqc-record-trace");
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_else(|| panic!("{a} needs a value"));
        match a.as_str() {
            "--server" => config.server_addr = val(),
            "--vk" => {
                let v = val();
                config.verifying_key_hex = match v.strip_prefix('@') {
                    Some(path) => std::fs::read_to_string(path).expect("read verifying key file"),
                    None => v,
                };
            }
            "--minutes" => minutes = val().parse().expect("--minutes"),
            "--scenario" => scenario = val(),
            "--session" => session = val().parse().expect("--session"),
            "--out" => out = val(),
            "--data-dir" => data_dir = val().into(),
            other => panic!("unknown argument {other}"),
        }
    }

    let mut w = BufWriter::new(File::create(&out).expect("create --out"));
    let header = serde_json::json!({
        "kind": "header", "v": 1, "scenario": scenario, "session": session,
        "server": config.server_addr, "minutes": minutes, "t_unix_ms": unix_ms().to_string(),
        "os": std::env::consts::OS, "arch": std::env::consts::ARCH,
    });
    writeln!(w, "{header}").unwrap();

    let (tx, rx) = mpsc::channel();
    std::fs::create_dir_all(&data_dir).expect("create --data-dir");
    let running = vpn::start(config, data_dir, move |e| {
        let _ = tx.send((unix_ms(), e));
    })
    .unwrap_or_else(|e| panic!("bad config: {e}"));

    let deadline = Instant::now() + Duration::from_secs_f64(minutes * 60.0);
    let mut ticks = 0u64;
    let mut status = 0;
    while Instant::now() < deadline {
        let Ok((t, event)) = rx.recv_timeout(Duration::from_secs(1)) else { continue };
        let mut rec = serde_json::to_value(&event).expect("serialize event");
        rec["t_unix_ms"] = serde_json::Value::String(t.to_string());
        writeln!(w, "{rec}").unwrap();
        w.flush().unwrap();
        match event {
            SessionEvent::Connected { in_force, .. } => eprintln!("[{scenario}#{session}] connected at {in_force}"),
            SessionEvent::Tick(v) => {
                ticks += 1;
                if ticks % 12 == 0 {
                    eprintln!(
                        "[{scenario}#{session}] tick {:>4}  threat {:.2}  in force {}  rotations {}",
                        v.tick, v.threat, v.in_force, v.psk_rotations
                    );
                }
            }
            SessionEvent::Error { message } => {
                eprintln!("[{scenario}#{session}] ERROR {message}");
                status = 1;
                break;
            }
            SessionEvent::Stopped => break,
        }
    }
    running.stop();
    eprintln!("[{scenario}#{session}] {ticks} ticks -> {out}");
    std::process::exit(status);
}
