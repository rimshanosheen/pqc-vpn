//! Read-only status page (Week 11).
//!
//! A tiny HTTP/1.1 server, std-only, meant to be bound to the tunnel address
//! (`--status-bind 10.8.0.1:8080`) so only connected VPN clients can reach it,
//! never the public internet. It serves:
//!
//! - `GET /status.json` — health, peers and recent session events (schema
//!   below; Member 1's dashboard reads it);
//! - `GET /healthz`     — `ok`;
//! - `GET /`            — a small HTML page that renders `/status.json`.
//!
//! Everything else is `404`/`405`. It never changes server state.
//!
//! **No secrets.** PSKs and the identity seed are never in memory here. It
//! also leaves out `session_id`: with a peer's public key (which is shown), a
//! session id is what a `RekeyRequest` is looked up by (`PROTOCOL.md` §4.6), so
//! publishing both would let any reader push a fresh PSK onto someone else's
//! peer and cut their tunnel until their client recovers. Event records are
//! copied with `session_id` removed for the same reason.
//!
//! `status.json`, schema `v` 1 (additive changes only within v1):
//!
//! ```json
//! {
//!   "v": 1, "server_time_ms": 1796060000000, "health": "ok",
//!   "server": { "version": "0.1.0", "commit": "1fc6852", "started_ms": …, "uptime_s": 3600,
//!               "psk_install": "wg set on wg0", "tunnel_cidr": "10.8.0.0/24", "max_peers": 64 },
//!   "counts": { "peers": 2, "tunnels_up": 1 },
//!   "peers": [ { "peer": "<base64 WireGuard public key>", "assigned_ip": "10.8.0.3",
//!                "algo": "ML-KEM-768", "tunnel": "up" | "down" | "never",
//!                "last_wg_handshake_s": 12, "rx_bytes": 7540, "tx_bytes": 9120,
//!                "session_age_s": 600, "last_pqc_s": 590, "rekeys": 1 } ],
//!   "recent_events": [ { "v": 1, "ts_ms": …, "event": "rekey", "peer": "…", … } ]
//! }
//! ```
//!
//! `health` is `ok`, or `degraded` when `wg show` cannot be read (the tunnel
//! fields are then `null`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::events::{key_b64, EventLog, TUNNEL_DOWN_AFTER};
use crate::server::ServerContext;

/// How many recent session events `/status.json` includes.
pub const STATUS_EVENTS: usize = 50;
/// Per-connection read/write timeout: the page must never stall the server.
const IO_TIMEOUT: Duration = Duration::from_secs(3);
/// How long to wait between attempts to bind (wg0's address may not exist yet).
const BIND_RETRY: Duration = Duration::from_secs(10);

/// What the page says about the server itself.
#[derive(Debug, Clone)]
pub struct ServerInfo {
    pub version: String,
    /// The deployed commit (`QRYPT_BUILD_COMMIT`, set by the Docker build).
    pub commit: String,
    pub started: SystemTime,
    pub tunnel_cidr: String,
    pub max_peers: usize,
}

fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn secs_since(t: SystemTime, now: SystemTime) -> u64 {
    now.duration_since(t).map(|d| d.as_secs()).unwrap_or(0)
}

/// The `/status.json` document at time `now`.
pub fn status_json(ctx: &ServerContext, log: &EventLog, info: &ServerInfo, now: SystemTime) -> Value {
    let handshakes = ctx.installer.last_handshakes();
    let transfer = ctx.installer.transfer().unwrap_or_default();
    let wg_ok = handshakes.is_ok();
    let handshakes = handshakes.unwrap_or_default();

    let mut peers: Vec<Value> = Vec::new();
    let mut tunnels_up = 0;
    let mut keys = ctx.registry.pubkeys();
    keys.sort();
    for key in keys {
        let Some(p) = ctx.registry.get(&key) else { continue };
        let last_hs = handshakes.get(&key).copied();
        let tunnel = match last_hs {
            _ if !wg_ok => Value::Null,
            Some(t) if now.duration_since(t).unwrap_or_default() < TUNNEL_DOWN_AFTER => {
                tunnels_up += 1;
                "up".into()
            }
            Some(_) => "down".into(),
            None => "never".into(),
        };
        let (rx, tx) = match transfer.get(&key) {
            Some(&(rx, tx)) => (json!(rx), json!(tx)),
            None => (Value::Null, Value::Null),
        };
        peers.push(json!({
            "peer": key_b64(&key),
            "assigned_ip": p.assigned_ip.to_string(),
            "algo": p.algo.name(),
            "tunnel": tunnel,
            "last_wg_handshake_s": last_hs.map(|t| secs_since(t, now)),
            "rx_bytes": rx,
            "tx_bytes": tx,
            "session_age_s": secs_since(p.created, now),
            "last_pqc_s": secs_since(p.last_activity, now),
            "rekeys": p.rekeys,
        }));
    }

    let recent_events: Vec<Value> = log
        .recent(STATUS_EVENTS)
        .into_iter()
        .map(|mut r| {
            if let Value::Object(m) = &mut r {
                m.remove("session_id");
            }
            r
        })
        .collect();

    json!({
        "v": 1,
        "server_time_ms": unix_ms(now),
        "health": if wg_ok { "ok" } else { "degraded" },
        "server": {
            "version": info.version,
            "commit": info.commit,
            "started_ms": unix_ms(info.started),
            "uptime_s": secs_since(info.started, now),
            "psk_install": ctx.installer.describe(),
            "tunnel_cidr": info.tunnel_cidr,
            "max_peers": info.max_peers,
        },
        "counts": { "peers": peers.len(), "tunnels_up": tunnels_up },
        "peers": peers,
        "recent_events": recent_events,
    })
}

/// Bind `addr` in the background (retrying until its address exists, e.g.
/// until `wg0` is up) and serve requests one at a time. Never returns an
/// error to the caller: the status page must not take the handshake server
/// down with it.
pub fn spawn_status_server(addr: SocketAddr, ctx: Arc<ServerContext>, log: Arc<EventLog>, info: ServerInfo) {
    std::thread::spawn(move || {
        let listener = loop {
            match TcpListener::bind(addr) {
                Ok(l) => break l,
                Err(e) => {
                    eprintln!("status page: bind {addr} failed ({e}); retrying in {}s", BIND_RETRY.as_secs());
                    std::thread::sleep(BIND_RETRY);
                }
            }
        };
        println!("status page    : http://{addr}/ (read-only)");
        serve(listener, &ctx, &log, &info);
    });
}

/// Accept loop. Requests are tiny and rare, so one at a time is enough, and
/// the timeouts stop a slow client from holding it.
pub fn serve(listener: TcpListener, ctx: &ServerContext, log: &EventLog, info: &ServerInfo) {
    for stream in listener.incoming().flatten() {
        let _ = handle(stream, ctx, log, info);
    }
}

fn handle(stream: TcpStream, ctx: &ServerContext, log: &EventLog, info: &ServerInfo) -> std::io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut reader = BufReader::new(stream.try_clone()?);

    let mut request_line = String::new();
    // Bound the request line; drain (and bound) the headers.
    reader.by_ref().take(2048).read_line(&mut request_line)?;
    let mut header = String::new();
    for _ in 0..64 {
        header.clear();
        if reader.by_ref().take(4096).read_line(&mut header)? == 0 || header == "\r\n" || header == "\n" {
            break;
        }
    }

    let mut parts = request_line.split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let path = target.split('?').next().unwrap_or("");

    let (status, ctype, body) = match (method, path) {
        ("GET", "/status.json") => {
            let doc = status_json(ctx, log, info, SystemTime::now());
            ("200 OK", "application/json", doc.to_string())
        }
        ("GET", "/healthz") => ("200 OK", "text/plain; charset=utf-8", "ok\n".to_string()),
        ("GET", "/") => ("200 OK", "text/html; charset=utf-8", INDEX_HTML.to_string()),
        ("GET", _) => ("404 Not Found", "text/plain; charset=utf-8", "not found\n".to_string()),
        _ => ("405 Method Not Allowed", "text/plain; charset=utf-8", "read-only\n".to_string()),
    };

    let mut out = stream;
    write!(
        out,
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\n\
         X-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    out.flush()
}

const INDEX_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>QryptVPN server status</title>
<style>
 body{font:14px/1.45 system-ui,sans-serif;margin:24px;color:#1b1f24;background:#f6f7f9}
 h1{font-size:20px;margin:0 0 4px} .sub{color:#5b6470;margin-bottom:16px}
 table{border-collapse:collapse;width:100%;background:#fff;margin:8px 0 20px}
 th,td{text-align:left;padding:6px 10px;border-bottom:1px solid #e3e6ea;font-variant-numeric:tabular-nums}
 th{background:#eef1f4;font-weight:600} .up{color:#137333;font-weight:600} .down,.never{color:#a50e0e}
 code{font-size:12px}
</style></head><body>
<h1>QryptVPN server status</h1><div class="sub" id="sub">loading…</div>
<h2>Peers</h2><table id="peers"></table>
<h2>Recent events</h2><table id="events"></table>
<script>
const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const short = k => k ? esc(k.slice(0, 8)) + "…" : "";
async function load() {
  try {
    const s = await (await fetch("status.json", {cache: "no-store"})).json();
    document.getElementById("sub").textContent =
      `health ${s.health} · ${s.counts.tunnels_up}/${s.counts.peers} tunnels up · v${s.server.version} (${s.server.commit}) · up ${Math.round(s.server.uptime_s/60)} min`;
    document.getElementById("peers").innerHTML =
      "<tr><th>peer</th><th>ip</th><th>algo</th><th>tunnel</th><th>last WG handshake</th><th>rx / tx bytes</th><th>rekeys</th></tr>" +
      s.peers.map(p => `<tr><td><code>${short(p.peer)}</code></td><td>${esc(p.assigned_ip)}</td><td>${esc(p.algo)}</td>
        <td class="${esc(p.tunnel)}">${esc(p.tunnel)}</td><td>${p.last_wg_handshake_s == null ? "" : p.last_wg_handshake_s + " s ago"}</td>
        <td>${p.rx_bytes ?? ""} / ${p.tx_bytes ?? ""}</td><td>${p.rekeys}</td></tr>`).join("");
    document.getElementById("events").innerHTML =
      "<tr><th>time (local)</th><th>event</th><th>peer</th><th>details</th></tr>" +
      s.recent_events.slice().reverse().map(e => {
        const {v, ts_ms, event, peer, ...rest} = e;
        return `<tr><td>${new Date(ts_ms).toLocaleTimeString()}</td><td>${esc(event)}</td><td><code>${short(peer)}</code></td>
          <td><code>${esc(JSON.stringify(rest))}</code></td></tr>`;
      }).join("");
  } catch (err) { document.getElementById("sub").textContent = "cannot load status.json: " + err; }
}
load(); setInterval(load, 5000);
</script></body></html>
"#;
