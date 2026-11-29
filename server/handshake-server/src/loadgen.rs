//! Load / soak generator — Week 10.
//!
//! Drives many concurrent PQC clients against a handshake server: full
//! handshakes, live rekeys, reconnects of known WireGuard keys, and (with
//! `chaos > 0`) the abuse a public server sees — downgrade attempts, rekeys
//! for the wrong session, replayed hellos, clients that vanish mid-handshake,
//! and garbage bytes.
//!
//! It is a **correctness test under load**, not only a throughput probe:
//! every operation has an expected outcome (success, or a specific
//! `PROTOCOL.md` §4.7 error code), and anything else is counted as
//! *unexpected*. A clean run has zero unexpected outcomes. `0x07
//! RATE_LIMITED` is tallied separately, since whether it is expected depends
//! on how the target's guard is configured.
//!
//! Every worker owns a small pool of WireGuard keys, so the server's peer
//! table stays bounded (`workers × keys_per_worker` peers) while keys are
//! reused — every handshake after the first on a key is a reconnect.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::Rng;
use serde::Serialize;

use crate::client_handshake;
use crate::kdf;
use crate::report::Stats;
use crate::wire::{AlgoCode, ClientHello, Message, RekeyRequest};

const IO_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone)]
pub struct LoadConfig {
    pub target: String,
    pub verifying_key: Vec<u8>,
    pub workers: usize,
    pub duration: Duration,
    pub keys_per_worker: usize,
    /// Rekeys after each full handshake (each to an equal-or-stronger level).
    pub rekeys_per_session: u32,
    /// Probability, per session, of also performing one abusive operation.
    pub chaos: f64,
    /// Pause between sessions, per worker.
    pub think: Duration,
    /// Levels a full handshake picks from.
    pub algos: Vec<AlgoCode>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OpKind {
    Handshake,
    Rekey,
    Downgrade,
    WrongSession,
    Replay,
    Abort,
    Garbage,
}

impl OpKind {
    pub fn name(self) -> &'static str {
        match self {
            OpKind::Handshake => "handshake",
            OpKind::Rekey => "rekey",
            OpKind::Downgrade => "downgrade",
            OpKind::WrongSession => "wrong_session",
            OpKind::Replay => "replay",
            OpKind::Abort => "abort",
            OpKind::Garbage => "garbage",
        }
    }
}

/// How one operation ended, relative to what it should have done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Did what it should (success, or the expected error code).
    AsExpected,
    /// `0x07 RATE_LIMITED`.
    RateLimited,
    Unexpected(String),
}

#[derive(Debug, Default, Clone)]
struct Tally {
    n: u64,
    as_expected: u64,
    rate_limited: u64,
    unexpected: u64,
    latencies_ms: Vec<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KindReport {
    pub n: u64,
    pub as_expected: u64,
    pub rate_limited: u64,
    pub unexpected: u64,
    /// Client-observed latency of the operations that went as expected.
    pub latency_ms: Stats,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoadReport {
    pub target: String,
    pub workers: usize,
    pub duration_s: f64,
    pub ops: u64,
    pub ops_per_s: f64,
    /// Completed full handshakes + rekeys per second (the PQC work rate).
    pub pqc_handshakes_per_s: f64,
    pub unexpected: u64,
    pub rate_limited: u64,
    pub by_kind: BTreeMap<String, KindReport>,
    /// Up to 20 examples of unexpected outcomes.
    pub unexpected_samples: Vec<String>,
    /// Full-handshake latency per level.
    pub handshake_ms_by_algo: BTreeMap<String, Stats>,
}

impl LoadReport {
    pub fn passed(&self) -> bool {
        self.unexpected == 0 && self.ops > 0
    }
}

// ---------------------------------------------------------------------------
// One client connection
// ---------------------------------------------------------------------------

/// A dropped SYN must show up as a failure, not hide as a minute of latency
/// (the OS default is ~6 SYN retries, about 63 s — how the Week 10 conntrack
/// finding first appeared).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

fn connect(target: &str) -> std::io::Result<TcpStream> {
    use std::net::ToSocketAddrs;
    let addr = target
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no address"))?;
    let s = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
    s.set_read_timeout(Some(IO_TIMEOUT))?;
    s.set_write_timeout(Some(IO_TIMEOUT))?;
    s.set_nodelay(true)?;
    Ok(s)
}

/// What the server did with a handshake attempt.
enum Reply {
    Finished { session_id: [u8; 16] },
    Error(u8),
}

/// A complete handshake (or rekey, if `session` is given). `hello_out`
/// receives the `ClientHello` sent, for replay tests.
fn run_handshake(
    cfg: &LoadConfig,
    wg_pub: [u8; 32],
    algo: AlgoCode,
    session: Option<[u8; 16]>,
    hello_out: &mut Option<ClientHello>,
) -> Result<Reply, String> {
    let state = client_handshake::start(algo, rand::random(), wg_pub);
    *hello_out = Some(state.hello().clone());
    let mut s = connect(&cfg.target).map_err(|e| format!("connect: {e}"))?;
    let first = match session {
        Some(session_id) => Message::RekeyRequest(RekeyRequest { session_id, hello: state.hello().clone() }),
        None => Message::ClientHello(state.hello().clone()),
    };
    first.write(&mut s).map_err(|e| format!("send hello: {e}"))?;
    let sh = match Message::read(&mut s).map_err(|e| format!("read ServerHello: {e}"))? {
        Message::ServerHello(sh) => sh,
        Message::Error(e) => return Ok(Reply::Error(e.code)),
        other => return Err(format!("expected ServerHello, got {other:?}")),
    };
    let (keys, fin, transcript) =
        state.finish(&sh, &cfg.verifying_key).map_err(|e| format!("verify ServerHello: {e:?}"))?;
    Message::ClientFinish(fin.clone()).write(&mut s).map_err(|e| format!("send finish: {e}"))?;
    match Message::read(&mut s).map_err(|e| format!("read ServerFinish: {e}"))? {
        Message::ServerFinish(sf) => {
            if sf.session_id != fin.session_id {
                return Err("ServerFinish session id mismatch".into());
            }
            if !kdf::verify_server_tag(&keys.confirm_key, &transcript, &sf.server_tag) {
                return Err("ServerFinish tag did not verify".into());
            }
            Ok(Reply::Finished { session_id: sf.session_id })
        }
        Message::Error(e) => Ok(Reply::Error(e.code)),
        other => Err(format!("expected ServerFinish, got {other:?}")),
    }
}

/// Map a reply against the expected one. `expect_code: None` = success.
fn judge(reply: Result<Reply, String>, expect_code: Option<u8>) -> (Outcome, Option<[u8; 16]>) {
    match (reply, expect_code) {
        (Ok(Reply::Finished { session_id }), None) => (Outcome::AsExpected, Some(session_id)),
        (Ok(Reply::Error(0x07)), _) => (Outcome::RateLimited, None),
        (Ok(Reply::Error(c)), Some(want)) if c == want => (Outcome::AsExpected, None),
        (Ok(Reply::Error(c)), want) => {
            (Outcome::Unexpected(format!("got Error 0x{c:02x}, expected {}", fmt_want(want))), None)
        }
        (Ok(Reply::Finished { .. }), Some(want)) => {
            (Outcome::Unexpected(format!("succeeded, expected Error 0x{want:02x}")), None)
        }
        (Err(e), _) => (Outcome::Unexpected(e), None),
    }
}

fn fmt_want(w: Option<u8>) -> String {
    w.map(|c| format!("Error 0x{c:02x}")).unwrap_or_else(|| "success".into())
}

/// Send `msg` and expect an `Error` of `want` (or a rate limit) in reply.
fn expect_error_reply(cfg: &LoadConfig, msg: Message, want: u8) -> Outcome {
    let mut s = match connect(&cfg.target) {
        Ok(s) => s,
        Err(e) => return Outcome::Unexpected(format!("connect: {e}")),
    };
    if let Err(e) = msg.write(&mut s) {
        return Outcome::Unexpected(format!("send: {e}"));
    }
    match Message::read(&mut s) {
        Ok(Message::Error(e)) if e.code == want => Outcome::AsExpected,
        Ok(Message::Error(e)) if e.code == 0x07 => Outcome::RateLimited,
        Ok(other) => Outcome::Unexpected(format!("expected Error 0x{want:02x}, got {other:?}")),
        Err(e) => Outcome::Unexpected(format!("read: {e}")),
    }
}

/// Send a hello, read the ServerHello, then hang up without finishing.
fn abort_mid_handshake(cfg: &LoadConfig, wg_pub: [u8; 32]) -> Outcome {
    let state = client_handshake::start(AlgoCode::MlKem512, rand::random(), wg_pub);
    let mut s = match connect(&cfg.target) {
        Ok(s) => s,
        Err(e) => return Outcome::Unexpected(format!("connect: {e}")),
    };
    if let Err(e) = Message::ClientHello(state.hello().clone()).write(&mut s) {
        return Outcome::Unexpected(format!("send: {e}"));
    }
    match Message::read(&mut s) {
        Ok(Message::ServerHello(_)) => Outcome::AsExpected, // and drop the socket
        Ok(Message::Error(e)) if e.code == 0x07 => Outcome::RateLimited,
        Ok(other) => Outcome::Unexpected(format!("expected ServerHello, got {other:?}")),
        Err(e) => Outcome::Unexpected(format!("read: {e}")),
    }
}

/// Random bytes instead of a frame: the server must answer
/// `0x01 UNSUPPORTED_VERSION` or `0x02 MALFORMED` and close.
fn send_garbage(cfg: &LoadConfig) -> Outcome {
    let mut s = match connect(&cfg.target) {
        Ok(s) => s,
        Err(e) => return Outcome::Unexpected(format!("connect: {e}")),
    };
    let mut junk = [0u8; 64];
    rand::thread_rng().fill(&mut junk[..]);
    if let Err(e) = s.write_all(&junk) {
        return Outcome::Unexpected(format!("send: {e}"));
    }
    match Message::read(&mut s) {
        Ok(Message::Error(e)) if e.code == 0x01 || e.code == 0x02 => Outcome::AsExpected,
        Ok(Message::Error(e)) if e.code == 0x07 => Outcome::RateLimited,
        Ok(other) => Outcome::Unexpected(format!("garbage got {other:?}")),
        Err(_) => {
            // A frame header claiming a huge length may make the server wait
            // for bytes that never come; it must then time out and close —
            // reading EOF here is fine, a hang is caught by IO_TIMEOUT.
            let mut b = [0u8; 1];
            match s.read(&mut b) {
                Ok(0) | Err(_) => Outcome::AsExpected,
                Ok(_) => Outcome::Unexpected("garbage: unexpected bytes".into()),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Workers
// ---------------------------------------------------------------------------

#[derive(Default)]
struct WorkerResult {
    tallies: BTreeMap<OpKind, Tally>,
    by_algo: BTreeMap<String, Vec<f64>>,
    samples: Vec<String>,
}

impl WorkerResult {
    fn record(&mut self, kind: OpKind, outcome: Outcome, started: Instant) {
        let t = self.tallies.entry(kind).or_default();
        t.n += 1;
        match outcome {
            Outcome::AsExpected => {
                t.as_expected += 1;
                t.latencies_ms.push(started.elapsed().as_secs_f64() * 1000.0);
            }
            Outcome::RateLimited => t.rate_limited += 1,
            Outcome::Unexpected(msg) => {
                t.unexpected += 1;
                if self.samples.len() < 20 {
                    self.samples.push(format!("{}: {msg}", kind.name()));
                }
            }
        }
    }
}

struct KeyState {
    wg_pub: [u8; 32],
    session: Option<([u8; 16], AlgoCode)>,
    last_hello: Option<ClientHello>,
}

fn worker(cfg: Arc<LoadConfig>, deadline: Instant, ops: Arc<AtomicU64>) -> WorkerResult {
    let mut rng = rand::thread_rng();
    let mut keys: Vec<KeyState> = (0..cfg.keys_per_worker.max(1))
        .map(|_| KeyState { wg_pub: rand::random(), session: None, last_hello: None })
        .collect();
    let mut res = WorkerResult::default();
    let mut i = 0usize;
    let bump = |ops: &AtomicU64| ops.fetch_add(1, Ordering::Relaxed);

    while Instant::now() < deadline {
        let idx = i % keys.len();
        i += 1;
        let k = &mut keys[idx];

        // full handshake (a reconnect if this key was used before)
        let algo = cfg.algos[rng.gen_range(0..cfg.algos.len())];
        let t = Instant::now();
        let (outcome, sid) = judge(run_handshake(&cfg, k.wg_pub, algo, None, &mut k.last_hello), None);
        if outcome == Outcome::AsExpected {
            res.by_algo.entry(algo.name().to_string()).or_default().push(t.elapsed().as_secs_f64() * 1000.0);
        }
        res.record(OpKind::Handshake, outcome, t);
        bump(&ops);
        k.session = sid.map(|s| (s, algo));

        // live rekeys, each to an equal-or-stronger level (REKEY_ESCALATES)
        for _ in 0..cfg.rekeys_per_session {
            let Some((sid, cur)) = k.session else { break };
            if Instant::now() >= deadline {
                break;
            }
            let stronger: Vec<AlgoCode> =
                [AlgoCode::MlKem512, AlgoCode::MlKem768, AlgoCode::MlKem1024].into_iter().filter(|a| *a >= cur).collect();
            let to = stronger[rng.gen_range(0..stronger.len())];
            let t = Instant::now();
            let (outcome, _) = judge(run_handshake(&cfg, k.wg_pub, to, Some(sid), &mut k.last_hello), None);
            let ok = outcome == Outcome::AsExpected;
            res.record(OpKind::Rekey, outcome, t);
            bump(&ops);
            if ok {
                k.session = Some((sid, to));
            }
        }

        // chaos: one abusive operation, each with a known correct answer
        if cfg.chaos > 0.0 && rng.gen_bool(cfg.chaos.min(1.0)) {
            let t = Instant::now();
            let pick = rng.gen_range(0..5);
            let (kind, outcome) = match (pick, k.session) {
                (0, Some((sid, cur))) if cur > AlgoCode::MlKem512 => {
                    let mut h = None;
                    let reply = run_handshake(&cfg, k.wg_pub, AlgoCode::MlKem512, Some(sid), &mut h);
                    (OpKind::Downgrade, judge(reply, Some(0x05)).0)
                }
                (0, _) | (1, _) => {
                    // A rekey claiming a session this key doesn't hold:
                    // UNKNOWN_SESSION whether the key is registered or not
                    // (the registry checks the session before the algorithm).
                    let mut h = None;
                    let reply = run_handshake(&cfg, k.wg_pub, AlgoCode::MlKem768, Some(rand::random()), &mut h);
                    (OpKind::WrongSession, judge(reply, Some(0x04)).0)
                }
                (2, _) if k.last_hello.is_some() => {
                    let hello = k.last_hello.clone().unwrap();
                    (OpKind::Replay, expect_error_reply(&cfg, Message::ClientHello(hello), 0x06))
                }
                (2, _) | (3, _) => (OpKind::Abort, abort_mid_handshake(&cfg, rand::random())),
                _ => (OpKind::Garbage, send_garbage(&cfg)),
            };
            res.record(kind, outcome, t);
            bump(&ops);
        }

        if !cfg.think.is_zero() {
            std::thread::sleep(cfg.think);
        }
    }
    res
}

/// Run the load for `cfg.duration`. `progress` is called about every 10 s
/// with (elapsed, ops so far).
pub fn run(cfg: LoadConfig, mut progress: impl FnMut(Duration, u64)) -> LoadReport {
    let cfg = Arc::new(cfg);
    let ops = Arc::new(AtomicU64::new(0));
    let start = Instant::now();
    let deadline = start + cfg.duration;
    let handles: Vec<_> = (0..cfg.workers.max(1))
        .map(|_| {
            let (cfg, ops) = (Arc::clone(&cfg), Arc::clone(&ops));
            std::thread::spawn(move || worker(cfg, deadline, ops))
        })
        .collect();
    while Instant::now() < deadline && !handles.iter().all(|h| h.is_finished()) {
        std::thread::sleep(Duration::from_millis(250).min(deadline.saturating_duration_since(Instant::now())));
        let e = start.elapsed();
        if e.as_secs() > 0 && e.as_millis() % 10_000 < 250 {
            progress(e, ops.load(Ordering::Relaxed));
        }
    }
    let mut merged = WorkerResult::default();
    for h in handles {
        let r = h.join().unwrap_or_default();
        for (k, t) in r.tallies {
            let m = merged.tallies.entry(k).or_default();
            m.n += t.n;
            m.as_expected += t.as_expected;
            m.rate_limited += t.rate_limited;
            m.unexpected += t.unexpected;
            m.latencies_ms.extend(t.latencies_ms);
        }
        for (a, v) in r.by_algo {
            merged.by_algo.entry(a).or_default().extend(v);
        }
        for s in r.samples {
            if merged.samples.len() < 20 {
                merged.samples.push(s);
            }
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    let total: u64 = merged.tallies.values().map(|t| t.n).sum();
    let pqc_done: u64 = [OpKind::Handshake, OpKind::Rekey]
        .iter()
        .filter_map(|k| merged.tallies.get(k))
        .map(|t| t.as_expected)
        .sum();
    let r2 = |x: f64| (x * 100.0).round() / 100.0;
    LoadReport {
        target: cfg.target.clone(),
        workers: cfg.workers,
        duration_s: r2(elapsed),
        ops: total,
        ops_per_s: r2(total as f64 / elapsed),
        pqc_handshakes_per_s: r2(pqc_done as f64 / elapsed),
        unexpected: merged.tallies.values().map(|t| t.unexpected).sum(),
        rate_limited: merged.tallies.values().map(|t| t.rate_limited).sum(),
        by_kind: merged
            .tallies
            .into_iter()
            .map(|(k, t)| {
                (
                    k.name().to_string(),
                    KindReport {
                        n: t.n,
                        as_expected: t.as_expected,
                        rate_limited: t.rate_limited,
                        unexpected: t.unexpected,
                        latency_ms: Stats::of(t.latencies_ms),
                    },
                )
            })
            .collect(),
        unexpected_samples: merged.samples,
        handshake_ms_by_algo: merged.by_algo.into_iter().map(|(a, v)| (a, Stats::of(v))).collect(),
    }
}

/// Human-readable rendering.
pub fn render(r: &LoadReport) -> String {
    use std::fmt::Write as _;
    let mut o = String::new();
    let _ = writeln!(
        o,
        "{} — {} workers, {:.0}s: {} ops ({:.1}/s), {:.1} PQC handshakes+rekeys/s",
        if r.passed() { "PASS" } else { "FAIL" },
        r.workers,
        r.duration_s,
        r.ops,
        r.ops_per_s,
        r.pqc_handshakes_per_s
    );
    let _ = writeln!(o, "unexpected outcomes: {}   rate-limited (0x07): {}", r.unexpected, r.rate_limited);
    let _ = writeln!(o, "{:<14}{:>8}{:>10}{:>8}{:>8}  latency ms (as expected): p50 / p95 / max", "op", "n", "expected", "0x07", "unexp");
    for (k, v) in &r.by_kind {
        let _ = writeln!(
            o,
            "{k:<14}{:>8}{:>10}{:>8}{:>8}  {:>8.1} / {:>8.1} / {:>8.1}",
            v.n, v.as_expected, v.rate_limited, v.unexpected, v.latency_ms.p50, v.latency_ms.p95, v.latency_ms.max
        );
    }
    let _ = writeln!(o, "full handshake latency by level (ms):");
    for (a, st) in &r.handshake_ms_by_algo {
        let _ = writeln!(o, "  {a:<12} n={:<6} p50 {:>8.1}  p95 {:>8.1}  max {:>8.1}", st.n, st.p50, st.p95, st.max);
    }
    for s in &r.unexpected_samples {
        let _ = writeln!(o, "  ! {s}");
    }
    o
}
