//! Week 10 — the load generator against an in-process server: a short chaos
//! run must end with zero unexpected outcomes, the server must give back every
//! connection slot afterwards, and with a tight guard every refusal must be a
//! clean `0x07` (never an unexpected outcome).

use std::net::TcpListener;
use std::sync::Arc;
use std::time::{Duration, Instant};

use handshake_server::events::EventLog;
use handshake_server::guard::{Guard, GuardConfig};
use handshake_server::identity::ServerIdentity;
use handshake_server::loadgen::{self, LoadConfig};
use handshake_server::registry::Registry;
use handshake_server::server::{self, ServerContext};
use handshake_server::tunnel::{DryRun, TunnelSettings};
use handshake_server::wire::AlgoCode;

fn start(guard: GuardConfig) -> (String, Vec<u8>, Arc<ServerContext>, Arc<Guard>, Arc<EventLog>) {
    let ctx = Arc::new(ServerContext {
        identity: ServerIdentity::generate(),
        registry: Registry::new([10, 9, 0, 0], 200),
        installer: Box::new(DryRun),
        tunnel: TunnelSettings { server_wg_pubkey: [0x5a; 32], wg_port: 51830, subnet_base: [10, 9, 0, 0] },
    });
    let vk = ctx.identity.verifying_key_bytes();
    let guard = Arc::new(Guard::new(guard));
    let log = Arc::new(EventLog::in_memory());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (c, g, l) = (Arc::clone(&ctx), Arc::clone(&guard), Arc::clone(&log));
    std::thread::spawn(move || server::serve_logged(listener, c, g, l));
    (addr, vk.to_vec(), ctx, guard, log)
}

fn cfg(target: String, vk: Vec<u8>, secs: u64, chaos: f64) -> LoadConfig {
    LoadConfig {
        target,
        verifying_key: vk,
        workers: 4,
        duration: Duration::from_secs(secs),
        keys_per_worker: 2,
        rekeys_per_session: 2,
        chaos,
        think: Duration::ZERO,
        algos: vec![AlgoCode::MlKem512, AlgoCode::MlKem768, AlgoCode::MlKem1024],
    }
}

#[test]
fn chaos_run_has_no_unexpected_outcomes_and_releases_every_slot() {
    let relaxed = GuardConfig { rate_burst: 1_000_000, rate_per_minute: 1_000_000, max_concurrent: 256, ..Default::default() };
    let (addr, vk, ctx, guard, log) = start(relaxed);
    let r = loadgen::run(cfg(addr, vk, 4, 0.5), |_, _| {});
    assert!(r.passed(), "unexpected outcomes: {:?}", r.unexpected_samples);
    assert_eq!(r.rate_limited, 0);
    assert!(r.by_kind["handshake"].as_expected > 0 && r.by_kind["rekey"].as_expected > 0);
    // peers stay bounded by the key pools: 4 workers x 2 keys
    assert!(ctx.registry.len() <= 8, "registry grew to {}", ctx.registry.len());
    // every connection slot comes back (aborted handshakes time out server-side)
    let deadline = Instant::now() + Duration::from_secs(15);
    while guard.active_connections() > 0 {
        assert!(Instant::now() < deadline, "{} connection slots never released", guard.active_connections());
        std::thread::sleep(Duration::from_millis(100));
    }
    // and the session log saw the run
    assert_eq!(log.records_of("handshake").len() as u64, r.by_kind["handshake"].as_expected);
}

#[test]
fn a_tight_guard_refuses_cleanly_never_unexpectedly() {
    let tight = GuardConfig { rate_burst: 5, rate_per_minute: 0, ..Default::default() };
    let (addr, vk, _ctx, _guard, log) = start(tight);
    let r = loadgen::run(cfg(addr, vk, 2, 0.0), |_, _| {});
    assert!(r.passed(), "unexpected outcomes: {:?}", r.unexpected_samples);
    assert!(r.rate_limited > 0, "a burst of 5 must refuse most of a 2 s run");
    assert!(!log.records_of("refused").is_empty());
}
