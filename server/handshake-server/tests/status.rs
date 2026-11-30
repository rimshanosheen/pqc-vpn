//! Week 11: the read-only status page. Real handshakes over loopback populate
//! the registry and the session log; a fake WireGuard sets tunnel state.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use handshake_server::client_handshake;
use handshake_server::events::{key_b64, EventLog};
use handshake_server::guard::{Guard, GuardConfig};
use handshake_server::identity::ServerIdentity;
use handshake_server::registry::{Registry, DEFAULT_MAX_PEERS};
use handshake_server::server::{self, ServerContext};
use handshake_server::status::{self, ServerInfo};
use handshake_server::tunnel::{InstallError, PskInstaller, TunnelSettings};
use handshake_server::wire::{AlgoCode, Message, RekeyRequest};
use serde_json::Value;

#[derive(Default, Clone)]
struct FakeWg {
    handshakes: Arc<Mutex<HashMap<[u8; 32], SystemTime>>>,
    transfer: Arc<Mutex<HashMap<[u8; 32], (u64, u64)>>>,
    broken: Arc<Mutex<bool>>,
}

impl PskInstaller for FakeWg {
    fn install(&self, _: &[u8; 32], _: &[u8; 32], _: Ipv4Addr, _: AlgoCode) -> Result<(), InstallError> {
        Ok(())
    }
    fn list_installed_peers(&self) -> Result<Vec<[u8; 32]>, InstallError> {
        Ok(vec![])
    }
    fn remove_peer(&self, _: &[u8; 32]) -> Result<(), InstallError> {
        Ok(())
    }
    fn last_handshakes(&self) -> Result<HashMap<[u8; 32], SystemTime>, InstallError> {
        if *self.broken.lock().unwrap() {
            return Err(InstallError::Spawn("wg show: interface gone".into()));
        }
        Ok(self.handshakes.lock().unwrap().clone())
    }
    fn transfer(&self) -> Result<HashMap<[u8; 32], (u64, u64)>, InstallError> {
        Ok(self.transfer.lock().unwrap().clone())
    }
    fn describe(&self) -> String {
        "fake (test)".into()
    }
}

struct Rig {
    addr: SocketAddr,
    ctx: Arc<ServerContext>,
    log: Arc<EventLog>,
    wg: FakeWg,
}

fn rig() -> Rig {
    let wg = FakeWg::default();
    let ctx = Arc::new(ServerContext {
        identity: ServerIdentity::generate(),
        registry: Registry::new([10, 8, 0, 0], DEFAULT_MAX_PEERS),
        installer: Box::new(wg.clone()),
        tunnel: TunnelSettings { server_wg_pubkey: [0x5a; 32], wg_port: 51820, subnet_base: [10, 8, 0, 0] },
    });
    let log = Arc::new(EventLog::in_memory());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (c, g, l) = (Arc::clone(&ctx), Arc::new(Guard::new(GuardConfig::default())), Arc::clone(&log));
    std::thread::spawn(move || server::serve_logged(listener, c, g, l));
    Rig { addr, ctx, log, wg }
}

fn connect(r: &Rig, wg_pub: [u8; 32], algo: AlgoCode, session: Option<[u8; 16]>) -> [u8; 16] {
    let state = client_handshake::start(algo, rand::random(), wg_pub);
    let mut s = TcpStream::connect(r.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    match session {
        Some(session_id) => Message::RekeyRequest(RekeyRequest { session_id, hello: state.hello().clone() }),
        None => Message::ClientHello(state.hello().clone()),
    }
    .write(&mut s)
    .unwrap();
    let Message::ServerHello(sh) = Message::read(&mut s).unwrap() else { panic!("no ServerHello") };
    let (_, fin, _) = state.finish(&sh, &r.ctx.identity.verifying_key_bytes()).unwrap();
    Message::ClientFinish(fin).write(&mut s).unwrap();
    let Message::ServerFinish(sf) = Message::read(&mut s).unwrap() else { panic!("no ServerFinish") };
    sf.session_id
}

fn wait_for(log: &EventLog, event: &str, n: usize) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while log.records_of(event).len() < n {
        assert!(Instant::now() < deadline, "timed out waiting for {n} '{event}'");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn info() -> ServerInfo {
    ServerInfo {
        version: "0.1.0".into(),
        commit: "abc1234".into(),
        started: SystemTime::now() - Duration::from_secs(120),
        tunnel_cidr: "10.8.0.0/24".into(),
        max_peers: DEFAULT_MAX_PEERS,
    }
}

/// Two peers: A has a live tunnel and rekeyed once, B never brought one up.
fn two_peers(r: &Rig) -> ([u8; 32], [u8; 32], [u8; 16]) {
    let (a, b) = ([0xa1; 32], [0xb2; 32]);
    let sid_a = connect(r, a, AlgoCode::MlKem512, None);
    connect(r, a, AlgoCode::MlKem768, Some(sid_a));
    connect(r, b, AlgoCode::MlKem1024, None);
    wait_for(&r.log, "handshake", 2);
    wait_for(&r.log, "rekey", 1);
    r.wg.handshakes.lock().unwrap().insert(a, SystemTime::now() - Duration::from_secs(12));
    r.wg.transfer.lock().unwrap().insert(a, (7540, 9120));
    (a, b, sid_a)
}

#[test]
fn status_json_reports_peers_tunnels_and_recent_events() {
    let r = rig();
    let (a, b, _) = two_peers(&r);
    let doc = status::status_json(&r.ctx, &r.log, &info(), SystemTime::now());

    assert_eq!(doc["v"], 1);
    assert_eq!(doc["health"], "ok");
    assert_eq!(doc["server"]["commit"], "abc1234");
    assert!(doc["server"]["uptime_s"].as_u64().unwrap() >= 120);
    assert_eq!(doc["counts"]["peers"], 2);
    assert_eq!(doc["counts"]["tunnels_up"], 1);

    let peers = doc["peers"].as_array().unwrap();
    let pa = peers.iter().find(|p| p["peer"] == key_b64(&a)).expect("peer A listed");
    assert_eq!(pa["tunnel"], "up");
    assert_eq!(pa["algo"], "ML-KEM-768", "the rekey escalated A");
    assert_eq!(pa["rekeys"], 1);
    assert_eq!(pa["rx_bytes"], 7540);
    assert_eq!(pa["tx_bytes"], 9120);
    assert!((12..=14).contains(&pa["last_wg_handshake_s"].as_u64().unwrap()));
    let pb = peers.iter().find(|p| p["peer"] == key_b64(&b)).expect("peer B listed");
    assert_eq!(pb["tunnel"], "never");
    assert!(pb["last_wg_handshake_s"].is_null());
    assert!(pb["rx_bytes"].is_null());

    let kinds: Vec<&str> = doc["recent_events"].as_array().unwrap().iter().map(|e| e["event"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["handshake", "rekey", "handshake"]);
}

#[test]
fn status_never_exposes_session_ids() {
    let r = rig();
    let (_, _, sid_a) = two_peers(&r);
    let text = status::status_json(&r.ctx, &r.log, &info(), SystemTime::now()).to_string();
    assert!(!text.contains("session_id"), "no session_id field anywhere");
    assert!(!text.contains(&hex::encode(sid_a)), "no session id value anywhere");
    // ... while the session log itself still has them.
    assert!(r.log.records_of("handshake")[0]["session_id"].is_string());
}

#[test]
fn a_broken_wg_show_is_degraded_not_an_error() {
    let r = rig();
    two_peers(&r);
    *r.wg.broken.lock().unwrap() = true;
    let doc = status::status_json(&r.ctx, &r.log, &info(), SystemTime::now());
    assert_eq!(doc["health"], "degraded");
    assert_eq!(doc["counts"]["peers"], 2);
    assert!(doc["peers"][0]["tunnel"].is_null());
}

#[test]
fn recent_events_are_bounded() {
    let log = EventLog::null();
    for i in 0..(handshake_server::events::RECENT_MAX + 30) {
        log.emit(handshake_server::events::Event::Refused { src: format!("198.51.100.{}", i % 250), code: 7, reason: "rate".into() });
    }
    assert_eq!(log.recent(usize::MAX).len(), handshake_server::events::RECENT_MAX);
    assert_eq!(log.recent(5).len(), 5);
}

fn http(addr: SocketAddr, request: &str) -> (String, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(request.as_bytes()).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    let (head, body) = resp.split_once("\r\n\r\n").unwrap();
    (head.lines().next().unwrap().to_string(), body.to_string())
}

#[test]
fn http_endpoints() {
    let r = rig();
    two_peers(&r);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (c, l) = (Arc::clone(&r.ctx), Arc::clone(&r.log));
    std::thread::spawn(move || status::serve(listener, &c, &l, &info()));

    let (line, body) = http(addr, "GET /status.json HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(line, "HTTP/1.1 200 OK");
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["counts"]["peers"], 2);

    assert_eq!(http(addr, "GET /healthz HTTP/1.1\r\n\r\n"), ("HTTP/1.1 200 OK".into(), "ok\n".into()));
    let (line, page) = http(addr, "GET / HTTP/1.1\r\n\r\n");
    assert_eq!(line, "HTTP/1.1 200 OK");
    assert!(page.contains("status.json"));
    assert_eq!(http(addr, "GET /peers.json HTTP/1.1\r\n\r\n").0, "HTTP/1.1 404 Not Found");
    assert_eq!(http(addr, "POST /status.json HTTP/1.1\r\nContent-Length: 0\r\n\r\n").0, "HTTP/1.1 405 Method Not Allowed");
}

#[test]
fn a_silent_client_does_not_block_the_page() {
    let r = rig();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (c, l) = (Arc::clone(&r.ctx), Arc::clone(&r.log));
    std::thread::spawn(move || status::serve(listener, &c, &l, &info()));

    let _idle = TcpStream::connect(addr).unwrap(); // connects, never sends
    let t = Instant::now();
    assert_eq!(http(addr, "GET /healthz HTTP/1.1\r\n\r\n").1, "ok\n");
    assert!(t.elapsed() < Duration::from_secs(5), "served within the read timeout");
}
