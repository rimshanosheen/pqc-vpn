//! The client session on the desktop (Member 1): real device readings +
//! real traffic signals → anomaly layers → RL agent → real handshakes
//! against the server → a real WireGuard tunnel, one tick every 5 s on a
//! background thread.
//!
//! Used by the Tauri commands in `lib.rs` and by
//! `examples/vertical_slice.rs` (the same loop, headless).
//!
//! Week 8 was the vertical slice with a placeholder tunnel
//! ([`PendingTunnel`]). Week 9 makes the tunnel real:
//! - [`TunnelMode::WireGuard`] configures a local WireGuard interface with
//!   the PQC-derived PSK and hot-swaps it on every rekey (`wg_tunnel`);
//! - the client's WireGuard key pair is persistent (`wg_identity`), so the
//!   server sees one peer per machine and a rekey comes from the same peer;
//! - WireGuard's packets go through Member 2's obfuscated TCP relay when
//!   `relay_addr` is set (the default), because the networks we use block
//!   WireGuard's UDP (`relay_client`);
//! - a tunnel with no WireGuard handshake for 3 minutes is re-keyed from
//!   scratch (`core::session::DEAD_TUNNEL_AFTER`).
//!
//! [`TunnelMode::DryRun`] keeps the Week 8 behaviour (handshakes, no local
//! interface) for machines without WireGuard or admin rights.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use vpn_core::protocol::VERIFYING_KEY_LEN;
use vpn_core::rl::gate::{CONFIRM_TICKS, TICK_SECONDS};
use vpn_core::rl::{Action, Policy, PolicyAction};
use vpn_core::session::{KeyRotation, Outcome, ServerEndpoint, TickReport, VpnSession};
use vpn_core::state::{SessionPsk, TunnelConfig, TunnelError, TunnelHandle, TunnelStatus};

use crate::device_state::SysinfoDeviceState;
use crate::killswitch::{self, Allowed, Firewall, Proto, Rules};
use crate::relay_client::RelayClient;
use crate::traffic::SystemTrafficSignals;
use crate::wg_identity::WgIdentity;
use crate::wg_tunnel::{default_runner, Routing, Tools, WgTunnel, FULL_TUNNEL_DNS};

/// Member 2's droplet (`server/CONNECTING.md`), handshake port.
pub const DEFAULT_SERVER_ADDR: &str = "168.144.73.113:51821";
/// The same droplet's WireGuard-over-TCP relay.
pub const DEFAULT_RELAY_ADDR: &str = "168.144.73.113:443";
/// That server's ML-DSA-65 key, pinned in the client
/// (`server/PROTOCOL.md` §5.2: shipped with the installer, never fetched).
pub const DEFAULT_VERIFYING_KEY_HEX: &str = include_str!("../../../server-vk.hex");

/// The rekey intervals the user may pick when the agent is off, in minutes.
/// Nothing above 60: that is the rotation cap (RESPONSE_SPEC R4).
pub const REKEY_INTERVALS_MIN: [u32; 4] = [10, 15, 30, 60];
pub const DEFAULT_REKEY_INTERVAL_MIN: u32 = 60;

fn default_rl_agent() -> bool {
    true
}

fn default_rekey_interval() -> u32 {
    DEFAULT_REKEY_INTERVAL_MIN
}

/// The user's choice as core's [`KeyRotation`]. Rejects any interval that is
/// not on the list, whatever the frontend sent.
pub fn key_rotation(rl_agent: bool, interval_min: u32) -> Result<KeyRotation, String> {
    if !REKEY_INTERVALS_MIN.contains(&interval_min) {
        return Err(format!("rekey interval must be one of {REKEY_INTERVALS_MIN:?} minutes, not {interval_min}"));
    }
    Ok(if rl_agent {
        KeyRotation::Agent
    } else {
        KeyRotation::Timer(Duration::from_secs(u64::from(interval_min) * 60))
    })
}

/// Whether the session configures a real WireGuard interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelMode {
    /// A real interface (needs WireGuard installed and admin rights).
    #[default]
    #[serde(rename = "wireguard")]
    WireGuard,
    /// Handshakes only; the PSK is installed on the server, not locally.
    DryRun,
}

/// Which traffic the WireGuard tunnel carries (`wg_tunnel::Routing`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteMode {
    /// Only the tunnel subnet, `10.8.0.0/24` (`server/CONNECTING.md`).
    #[default]
    Split,
    /// All IPv4 traffic, except the server's and relay's own addresses.
    Full,
}

/// Where to connect, and how.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub server_addr: String,
    /// Hex of the server's 1952-byte verifying key.
    pub verifying_key_hex: String,
    #[serde(default)]
    pub tunnel: TunnelMode,
    /// `host:port` of the WireGuard-over-TCP relay; `None` sends
    /// WireGuard's UDP straight to the server. Ignored in dry-run mode.
    #[serde(default)]
    pub relay_addr: Option<String>,
    /// Split (default) or full tunnel. Ignored in dry-run mode.
    #[serde(default)]
    pub routing: RouteMode,
    /// Whether the RL agent times key rotation. Off: a fixed timer does.
    #[serde(default = "default_rl_agent")]
    pub rl_agent: bool,
    /// The timer when the agent is off; one of [`REKEY_INTERVALS_MIN`].
    #[serde(default = "default_rekey_interval")]
    pub rekey_interval_min: u32,
    /// Full tunnel only: lets local devices (printers, file shares) be
    /// reached outside the tunnel. Off by default.
    #[serde(default)]
    pub allow_lan: bool,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            server_addr: DEFAULT_SERVER_ADDR.to_string(),
            verifying_key_hex: DEFAULT_VERIFYING_KEY_HEX.trim().to_string(),
            tunnel: TunnelMode::WireGuard,
            relay_addr: Some(DEFAULT_RELAY_ADDR.to_string()),
            routing: RouteMode::Split,
            rl_agent: true,
            rekey_interval_min: DEFAULT_REKEY_INTERVAL_MIN,
            allow_lan: false,
        }
    }
}

/// Remembers the last address of each server name, in the data directory.
const ADDRESSES_FILE: &str = "server-addresses.json";

/// `host:port` with the host resolved to its first IPv4 address.
fn resolve_v4(addr: &str) -> Result<(Ipv4Addr, u16), String> {
    addr.to_socket_addrs()
        .map_err(|e| format!("full tunnel: cannot resolve {addr}: {e}"))?
        .find_map(|a| match a {
            SocketAddr::V4(a) => Some((*a.ip(), a.port())),
            SocketAddr::V6(_) => None,
        })
        .ok_or_else(|| format!("full tunnel: {addr} has no IPv4 address"))
}

impl ClientConfig {
    /// The same config with the server and relay as addresses. The kill
    /// switch blocks name lookups outside the tunnel, so names are looked up
    /// before it goes on, and the answers are kept in `dir`: reconnecting
    /// while it is already on (`blocked`) reuses them. An old address is
    /// safe to try, since the server has to prove its pinned key.
    fn resolved(
        mut self,
        dir: &std::path::Path,
        blocked: bool,
        lookup: impl Fn(&str) -> Result<(Ipv4Addr, u16), String>,
    ) -> Result<Self, String> {
        let path = dir.join(ADDRESSES_FILE);
        let mut known: BTreeMap<String, Ipv4Addr> =
            std::fs::read_to_string(&path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        let mut learned = false;
        for addr in std::iter::once(&mut self.server_addr).chain(self.relay_addr.as_mut()) {
            if addr.parse::<SocketAddr>().is_ok_and(|a| a.is_ipv4()) {
                continue;
            }
            let (host, port) = addr.rsplit_once(':').ok_or_else(|| format!("{addr} is not host:port"))?;
            let (ip, port) = if blocked {
                let ip = known.get(host).ok_or_else(|| {
                    format!(
                        "the address of {host} can't be looked up while the internet is blocked. \
                         Choose \"Restore internet without the VPN\", then connect again"
                    )
                })?;
                (*ip, port.parse().map_err(|_| format!("{addr} has no valid port"))?)
            } else {
                let (ip, port) = lookup(addr)?;
                learned |= known.insert(host.to_string(), ip) != Some(ip);
                (ip, port)
            };
            *addr = format!("{ip}:{port}");
        }
        if learned {
            // Best effort: without it, a later Reconnect explains itself.
            let _ = std::fs::create_dir_all(dir);
            let _ = serde_json::to_string(&known).map(|t| std::fs::write(&path, t));
        }
        Ok(self)
    }

    /// What this session needs outside its tunnel.
    fn firewall_rules(&self) -> Result<Rules, String> {
        let servers = std::iter::once(&self.server_addr)
            .chain(self.relay_addr.as_ref())
            .map(|a| resolve_v4(a).map(|(ip, port)| Allowed { ip, proto: Proto::Tcp, port }))
            .collect::<Result<_, _>>()?;
        Ok(Rules { servers, tunnel: None, allow_lan: self.allow_lan })
    }

    /// The tunnel routing this config asks for. A full tunnel bypasses the
    /// handshake server and the relay (resolved to IPv4 here), so neither
    /// connection is routed into the tunnel it carries.
    pub fn routing(&self) -> Result<Routing, String> {
        match self.routing {
            RouteMode::Split => Ok(Routing::Split),
            RouteMode::Full => {
                let mut bypass = Vec::new();
                for addr in std::iter::once(&self.server_addr).chain(self.relay_addr.as_ref()) {
                    let resolved = addr
                        .to_socket_addrs()
                        .map_err(|e| format!("full tunnel: cannot resolve {addr}: {e}"))?;
                    let v4: Vec<Ipv4Addr> = resolved
                        .filter_map(|a| match a.ip() {
                            IpAddr::V4(ip) => Some(ip),
                            IpAddr::V6(_) => None,
                        })
                        .collect();
                    if v4.is_empty() {
                        return Err(format!("full tunnel: {addr} has no IPv4 address"));
                    }
                    bypass.extend(v4.into_iter().filter(|ip| !ip.is_loopback()));
                }
                bypass.sort();
                bypass.dedup();
                Ok(Routing::Full { bypass, dns: FULL_TUNNEL_DNS.to_vec() })
            }
        }
    }

    fn verifying_key(&self) -> Result<Vec<u8>, String> {
        let bytes = hex::decode(self.verifying_key_hex.trim())
            .map_err(|e| format!("verifying key is not hex: {e}"))?;
        if bytes.len() != VERIFYING_KEY_LEN {
            return Err(format!(
                "verifying key is {} bytes, an ML-DSA-65 key is {VERIFYING_KEY_LEN}",
                bytes.len()
            ));
        }
        Ok(bytes)
    }
}

/// Records what a real tunnel would be configured with; configures
/// nothing. [`TunnelMode::DryRun`].
#[derive(Debug, Default)]
pub struct PendingTunnel {
    config: Mutex<Option<(Ipv4Addr, SocketAddr)>>,
    rotations: AtomicU32,
}

impl PendingTunnel {
    pub fn rotations(&self) -> u32 {
        self.rotations.load(Ordering::Relaxed)
    }
}

impl TunnelHandle for PendingTunnel {
    fn bring_up(&self, config: &TunnelConfig) -> Result<(), TunnelError> {
        *self.config.lock().unwrap() = Some((config.assigned_ip, config.server_endpoint));
        Ok(())
    }

    fn rotate_psk(&self, _psk: &SessionPsk) -> Result<(), TunnelError> {
        if self.config.lock().unwrap().is_none() {
            return Err(TunnelError::InterfaceUnavailable("rotate_psk before bring_up".into()));
        }
        self.rotations.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn tear_down(&self) -> Result<(), TunnelError> {
        *self.config.lock().unwrap() = None;
        Ok(())
    }

    fn status(&self) -> Result<TunnelStatus, TunnelError> {
        let c = *self.config.lock().unwrap();
        Ok(TunnelStatus { up: c.is_some(), assigned_ip: c.map(|(ip, _)| ip), last_handshake_age: None })
    }
}

/// The tunnel the desktop session drives: real or dry-run.
pub enum DesktopTunnel {
    WireGuard(WgTunnel),
    DryRun(PendingTunnel),
}

impl DesktopTunnel {
    pub fn rotations(&self) -> u32 {
        match self {
            DesktopTunnel::WireGuard(t) => t.rotations(),
            DesktopTunnel::DryRun(t) => t.rotations(),
        }
    }

    fn inner(&self) -> &dyn TunnelHandle {
        match self {
            DesktopTunnel::WireGuard(t) => t,
            DesktopTunnel::DryRun(t) => t,
        }
    }
}

impl TunnelHandle for DesktopTunnel {
    fn bring_up(&self, config: &TunnelConfig) -> Result<(), TunnelError> {
        self.inner().bring_up(config)
    }
    fn rotate_psk(&self, psk: &SessionPsk) -> Result<(), TunnelError> {
        self.inner().rotate_psk(psk)
    }
    fn tear_down(&self) -> Result<(), TunnelError> {
        self.inner().tear_down()
    }
    fn status(&self) -> Result<TunnelStatus, TunnelError> {
        self.inner().status()
    }
}

/// One tick, shaped for the frontend and the terminal.
#[derive(Debug, Clone, Serialize)]
pub struct TickView {
    pub tick: u64,
    pub in_force: &'static str,
    /// The policy's raw choice, before the gate.
    pub raw_choice: &'static str,
    /// Softmax over ML-KEM-512, -768, -1024, rekey-now.
    pub probs: [f32; 4],
    pub gate_reason: &'static str,
    pub action: String,
    pub outcome: String,
    /// Whether this tick changed the keys (renegotiate, rekey, recovery).
    pub keys_changed: bool,
    /// The 7-dim state the policy saw.
    pub state: [f32; 7],
    pub threat: f64,
    pub anomalous: bool,
    pub layer1_ready: bool,
    pub layer2_active: bool,
    pub layer3_active: bool,
    /// Layer 2's live inputs this tick, so a threat score can be traced.
    pub new_connections: u32,
    pub failed_connections: u32,
    pub distinct_ports: u32,
    pub retransmit_rate: f64,
    pub dns_server: Option<String>,
    /// Layer 1's / the exfiltration check's byte and packet rates this tick.
    /// Week 10 (Member 3): the evaluation needs them to count the bytes sent
    /// under each key (`evaluation/`); additive, the frontend ignores them.
    pub upload_bytes_per_sec: f64,
    pub download_bytes_per_sec: f64,
    pub packet_rate: f64,
    /// Week 10 (Member 3): threat attribution. `threat_source` names the
    /// layer that set `threat`; `layers` holds every layer's own score this
    /// tick (`null` = gated off or not yet ready, so not counted). Field
    /// names follow `contracts/anomaly_vectors.json`.
    pub threat_source: Option<&'static str>,
    pub layers: BTreeMap<&'static str, Option<f64>>,
    /// Raw probe latency in ms (`null` = unreachable). `state[2]` caps at
    /// 300 ms, which hides the jitter the MitM signature scores.
    pub latency_ms: Option<f64>,
    /// Layer 1's packet-size input.
    pub mean_packet_size: f64,
    pub session_id: String,
    pub psk_rotations: u32,
    // Week 9/10: tunnel health and the rekey countdown.
    pub tunnel_up: bool,
    /// Seconds since WireGuard's last handshake; `None` in dry-run mode.
    pub wg_handshake_age_s: Option<f64>,
    /// Whether the relay's TCP connection is open; `None` without a relay.
    pub relay_connected: Option<bool>,
    /// Seconds since the last key rotation, and the cap the policy
    /// normalizes it against (`TIME_SINCE_REKEY` = age / cap).
    pub key_age_s: f64,
    pub key_age_cap_s: f64,
    /// Ticks until the gate would accept another rekey (0 = clear).
    pub rekey_cooldown_ticks: u32,
    /// Ticks the challenger algorithm has led, out of `confirm_ticks`.
    pub challenger_streak: u32,
    pub confirm_ticks: u32,
    pub tick_seconds: u32,
    /// Whether the agent decided this tick, or the fixed timer did.
    pub rl_agent: bool,
    /// The timer's interval; `None` while the agent decides.
    pub rekey_interval_s: Option<f64>,
}

fn action_name(a: PolicyAction) -> &'static str {
    match a {
        PolicyAction::Kem(l) => l.name(),
        PolicyAction::RekeyNow => "rekey-now",
    }
}

fn describe_action(a: Action) -> String {
    match a {
        Action::Stay => "stay".into(),
        Action::Renegotiate(l) => format!("renegotiate to {}", l.name()),
        Action::Rekey(l) => format!("rekey at {}", l.name()),
    }
}

fn describe_outcome(o: &Outcome) -> String {
    match o {
        Outcome::Unchanged => "unchanged".into(),
        Outcome::Renegotiated(l) => format!("renegotiated to {}", l.name()),
        Outcome::Rekeyed(l) => format!("rekeyed at {}", l.name()),
        Outcome::Failed { error, .. } => format!("failed: {error}"),
        Outcome::Recovered(l) => format!("tunnel was dead; re-keyed from scratch at {}", l.name()),
        Outcome::RecoveryFailed { error } => format!("tunnel is dead and recovery failed: {error}"),
    }
}

impl TickView {
    fn new(
        tick: u64,
        r: &TickReport,
        session_id: [u8; 16],
        psk_rotations: u32,
        relay: Option<&RelayClient>,
        rotation: KeyRotation,
    ) -> Self {
        let tunnel = r.tunnel.as_ref();
        Self {
            tick,
            in_force: r.in_force.name(),
            raw_choice: action_name(r.step.raw_choice),
            probs: r.step.probs,
            gate_reason: r.step.decision.reason,
            action: describe_action(r.step.action),
            outcome: describe_outcome(&r.outcome),
            keys_changed: matches!(
                r.outcome,
                Outcome::Renegotiated(_) | Outcome::Rekeyed(_) | Outcome::Recovered(_)
            ),
            state: r.step.state,
            threat: r.threat.threat_score,
            anomalous: r.threat.anomalous,
            layer1_ready: r.threat.ready,
            layer2_active: r.threat.layer2_active,
            layer3_active: r.threat.layer3_active,
            new_connections: r.traffic.connection_attempts,
            failed_connections: r.traffic.failed_attempts,
            distinct_ports: r.traffic.distinct_dest_ports,
            retransmit_rate: r.traffic.retransmit_rate,
            dns_server: r.traffic.dns_server.clone(),
            upload_bytes_per_sec: r.traffic.upload_bytes_per_sec,
            download_bytes_per_sec: r.traffic.download_bytes_per_sec,
            packet_rate: r.traffic.packet_rate,
            threat_source: r.threat.layers.source(),
            layers: r.threat.layers.iter().into_iter().map(|(n, l)| (n, l.map(|l| l.threat_score))).collect(),
            latency_ms: r.latency_ms,
            mean_packet_size: r.traffic.mean_packet_size,
            session_id: hex::encode(session_id),
            psk_rotations,
            tunnel_up: tunnel.is_some_and(|t| t.up),
            wg_handshake_age_s: tunnel.and_then(|t| t.last_handshake_age).map(|d| d.as_secs_f64()),
            relay_connected: relay.map(RelayClient::is_connected),
            key_age_s: r.key_age.as_secs_f64(),
            key_age_cap_s: r.key_age_cap.as_secs_f64(),
            rekey_cooldown_ticks: r.rekey_cooldown_ticks,
            challenger_streak: r.challenger_streak,
            confirm_ticks: CONFIRM_TICKS,
            tick_seconds: TICK_SECONDS,
            rl_agent: rotation == KeyRotation::Agent,
            rekey_interval_s: match rotation {
                KeyRotation::Agent => None,
                KeyRotation::Timer(d) => Some(d.as_secs_f64()),
            },
        }
    }
}

/// Everything the background session reports.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionEvent {
    Connected {
        in_force: &'static str,
        session_id: String,
        assigned_ip: String,
        tunnel: TunnelMode,
        /// Split or full tunnel (meaningless in dry-run mode).
        routing: RouteMode,
        /// The relay server, when WireGuard goes through one.
        relay: Option<String>,
        /// This machine's WireGuard public key (base64): its peer identity.
        client_pubkey: String,
        /// Whether traffic outside the tunnel is blocked. False where there
        /// is no kill switch (macOS, Linux, split tunnel, dry run).
        kill_switch: bool,
        /// Whether local devices are exempt from that block.
        allow_lan: bool,
    },
    Tick(TickView),
    Error { message: String },
    Stopped,
}

/// A running session thread.
pub struct Running {
    stop: Arc<AtomicBool>,
    rotation: Arc<Mutex<KeyRotation>>,
    handle: JoinHandle<()>,
}

impl Running {
    /// Whether the session thread has already ended (failed or stopped).
    pub fn is_finished(&self) -> bool {
        self.handle.is_finished()
    }

    /// Switches between the agent and a fixed timer; the loop picks it up on
    /// its next tick.
    pub fn set_rotation(&self, rotation: KeyRotation) {
        *self.rotation.lock().expect("rotation mutex poisoned") = rotation;
    }

    /// Asks the loop to stop and waits for it (at most one tick's work,
    /// plus tearing the tunnel and relay down).
    pub fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.handle.join();
    }
}

/// Starts a session on a background thread. `data_dir` holds the client's
/// WireGuard identity and, while the tunnel is up, its config.
///
/// Returns an error only for bad configuration or an unreadable identity;
/// connection failures arrive as [`SessionEvent::Error`].
pub fn start(
    config: ClientConfig,
    data_dir: PathBuf,
    on_event: impl Fn(SessionEvent) + Send + 'static,
) -> Result<Running, String> {
    start_with(config, data_dir, killswitch::system(), on_event)
}

fn start_with(
    config: ClientConfig,
    data_dir: PathBuf,
    firewall: Option<Arc<dyn Firewall>>,
    on_event: impl Fn(SessionEvent) + Send + 'static,
) -> Result<Running, String> {
    let pinned = config.verifying_key()?;
    let full = config.tunnel == TunnelMode::WireGuard && config.routing == RouteMode::Full;
    let firewall = firewall.filter(|_| full);
    let blocked = firewall.as_ref().is_some_and(|f| f.engaged().unwrap_or(false));
    let config = if full { config.resolved(&data_dir, blocked, resolve_v4)? } else { config };
    let guard = match firewall {
        Some(f) => Some((f, config.firewall_rules()?)),
        None => None,
    };
    let routing = config.routing()?;
    let rotation = Arc::new(Mutex::new(key_rotation(config.rl_agent, config.rekey_interval_min)?));
    let identity = WgIdentity::load_or_create(&data_dir)
        .map_err(|e| format!("WireGuard identity in {}: {e}", data_dir.display()))?;
    let endpoint = ServerEndpoint {
        addr: config.server_addr.clone(),
        pinned_verifying_key: pinned,
        client_wg_pubkey: identity.public_key(),
        timeout: Duration::from_secs(10),
    };

    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let rotation_choice = Arc::clone(&rotation);

    let handle = std::thread::Builder::new()
        .name("vpn-session".into())
        .spawn(move || run(config, routing, guard, endpoint, identity, data_dir, stop_flag, rotation_choice, on_event))
        .map_err(|e| format!("could not start the session thread: {e}"))?;

    Ok(Running { stop, rotation, handle })
}

/// Runs the session, holding the kill switch around it: on before the first
/// packet to the server, and off again only when
/// - the user disconnected, or
/// - the first connect failed and nothing was blocked before it.
///
/// Any other ending leaves it on, so traffic stays blocked until the user
/// reconnects or chooses to restore normal internet access.
#[allow(clippy::too_many_arguments)]
fn run(
    config: ClientConfig,
    routing: Routing,
    guard: Option<(Arc<dyn Firewall>, Rules)>,
    endpoint: ServerEndpoint,
    identity: WgIdentity,
    data_dir: PathBuf,
    stop: Arc<AtomicBool>,
    rotation: Arc<Mutex<KeyRotation>>,
    on_event: impl Fn(SessionEvent),
) {
    let mut was_blocked = false;
    if let Some((firewall, rules)) = &guard {
        was_blocked = firewall.engaged().unwrap_or(false);
        // Without it we would be promising protection we can't give.
        if let Err(message) = firewall.apply(rules) {
            return on_event(SessionEvent::Error { message });
        }
    }
    let firewall = guard.as_ref().map(|(f, _)| Arc::clone(f));
    let ended = session_loop(config, routing, guard, endpoint, identity, data_dir, &stop, rotation, &on_event);

    let user_stopped = stop.load(Ordering::Relaxed);
    let mut errors = Vec::new();
    if let Some(f) = firewall.filter(|_| user_stopped || (ended.is_err() && !was_blocked)) {
        errors.extend(f.release().err());
    }
    errors.extend(ended.err());
    for message in errors {
        on_event(SessionEvent::Error { message });
    }
    on_event(SessionEvent::Stopped);
}

/// Undoes whatever an earlier run left behind: its tunnel, its config file
/// and the kill switch. Normal internet access afterwards.
pub fn restore_internet(data_dir: &std::path::Path) -> Result<(), String> {
    if cfg!(windows) {
        WgTunnel::remove_leftover(data_dir, &Tools::detect(), default_runner().as_ref());
    }
    killswitch::system().map_or(Ok(()), |f| f.release())
}

/// The session itself. `Err` means it never connected; anything that goes
/// wrong later is reported as an event.
#[allow(clippy::too_many_arguments)]
fn session_loop(
    config: ClientConfig,
    routing: Routing,
    guard: Option<(Arc<dyn Firewall>, Rules)>,
    endpoint: ServerEndpoint,
    identity: WgIdentity,
    data_dir: PathBuf,
    stop: &AtomicBool,
    rotation: Arc<Mutex<KeyRotation>>,
    on_event: &impl Fn(SessionEvent),
) -> Result<(), String> {
    let policy = Policy::from_embedded().map_err(|e| e.to_string())?;
    let (kill_switch, allow_lan) = (guard.is_some(), config.allow_lan);

    // The relay must be listening before WireGuard starts sending to it, and
    // must outlive the session (it is dropped after the tunnel comes down).
    let relay = match (config.tunnel, config.relay_addr.as_deref()) {
        (TunnelMode::WireGuard, Some(addr)) => {
            Some(RelayClient::start(addr).map_err(|e| format!("relay: {e}"))?)
        }
        _ => None,
    };

    let tunnel = match config.tunnel {
        TunnelMode::WireGuard => {
            let t = WgTunnel::new(
                data_dir,
                identity.private_base64(),
                relay.as_ref().map(RelayClient::local_addr),
                Tools::detect(),
                default_runner(),
            )
            .with_routing(routing);
            DesktopTunnel::WireGuard(match guard {
                Some((firewall, rules)) => t.with_firewall(firewall, rules),
                None => t,
            })
        }
        TunnelMode::DryRun => DesktopTunnel::DryRun(PendingTunnel::default()),
    };

    let mut session = VpnSession::connect_with(
        endpoint,
        SysinfoDeviceState::new(),
        SystemTrafficSignals::new(),
        tunnel,
        policy,
        *rotation.lock().expect("rotation mutex poisoned"),
    )
    .map_err(|e| format!("connect failed: {e}"))?;

    on_event(SessionEvent::Connected {
        in_force: session.in_force().name(),
        session_id: hex::encode(session.session_id()),
        assigned_ip: session.assigned_ip().to_string(),
        tunnel: config.tunnel,
        routing: config.routing,
        relay: relay.as_ref().map(|r| r.server().to_string()),
        client_pubkey: base64_key(identity.public_key()),
        kill_switch,
        allow_lan,
    });

    let period = Duration::from_secs(TICK_SECONDS as u64);
    let mut last = Instant::now();
    let mut tick = 0u64;

    'outer: loop {
        // Sleep in short slices so a disconnect is noticed quickly.
        while last.elapsed() < period {
            if stop.load(Ordering::Relaxed) {
                break 'outer;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let elapsed = last.elapsed();
        last = Instant::now();
        tick += 1;

        session.set_rotation(*rotation.lock().expect("rotation mutex poisoned"));
        match session.tick(elapsed) {
            Ok(report) => on_event(SessionEvent::Tick(TickView::new(
                tick,
                &report,
                session.session_id(),
                session.tunnel().rotations(),
                relay.as_ref(),
                session.rotation(),
            ))),
            Err(e) => {
                on_event(SessionEvent::Error { message: format!("tick failed: {e}") });
                break;
            }
        }
    }

    if let Err(e) = session.disconnect() {
        on_event(SessionEvent::Error { message: format!("tearing the tunnel down: {e}") });
    }
    drop(relay);
    Ok(())
}

fn base64_key(key: [u8; 32]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_carries_a_valid_pinned_key_and_uses_the_relay() {
        let c = ClientConfig::default();
        assert_eq!(c.verifying_key().unwrap().len(), VERIFYING_KEY_LEN);
        assert_eq!(c.tunnel, TunnelMode::WireGuard);
        assert_eq!(c.relay_addr.as_deref(), Some(DEFAULT_RELAY_ADDR));
    }

    #[test]
    fn routing_defaults_to_split_and_full_bypasses_server_and_relay() {
        let c = ClientConfig::default();
        assert_eq!(c.routing, RouteMode::Split);
        assert_eq!(c.routing().unwrap(), Routing::Split);

        let full = ClientConfig {
            server_addr: "168.144.73.113:51821".into(),
            relay_addr: Some("203.0.113.9:443".into()),
            routing: RouteMode::Full,
            ..ClientConfig::default()
        };
        match full.routing().unwrap() {
            Routing::Full { bypass, dns } => {
                assert_eq!(
                    bypass,
                    vec![Ipv4Addr::new(168, 144, 73, 113), Ipv4Addr::new(203, 0, 113, 9)]
                );
                assert_eq!(dns, FULL_TUNNEL_DNS.to_vec());
            }
            other => panic!("{other:?}"),
        }

        // Same host for both (the normal case): listed once.
        let same = ClientConfig { routing: RouteMode::Full, ..ClientConfig::default() };
        assert!(matches!(same.routing().unwrap(), Routing::Full { bypass, .. } if bypass.len() == 1));

        // The old config shape (no `routing`) still parses, as split.
        let old: ClientConfig = serde_json::from_str(
            r#"{"server_addr":"h:1","verifying_key_hex":"00","tunnel":"wireguard","relay_addr":null}"#,
        )
        .unwrap();
        assert_eq!(old.routing, RouteMode::Split);
    }

    /// A connect that fails gives the internet back, unless it was already
    /// blocked (an earlier session ended without the user's say-so).
    #[test]
    fn a_failed_connect_restores_the_state_it_found() {
        use crate::killswitch::tests::FakeFirewall;
        // A port nothing listens on: the handshake is refused at once.
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        for was_blocked in [false, true] {
            let dir = std::env::temp_dir().join(format!("qrypt-ks-{was_blocked}-{}", std::process::id()));
            let fw = Arc::new(FakeFirewall::default());
            if was_blocked {
                fw.apply(&Rules::default()).unwrap();
            }
            let c = ClientConfig {
                server_addr: format!("127.0.0.1:{port}"),
                relay_addr: None,
                routing: RouteMode::Full,
                ..ClientConfig::default()
            };
            let (tx, rx) = std::sync::mpsc::channel();
            let shared: Arc<dyn Firewall> = fw.clone();
            let running = start_with(c, dir.clone(), Some(shared), move |e| drop(tx.send(e))).unwrap();
            let events: Vec<_> = rx.iter().collect();
            assert!(matches!(events[0], SessionEvent::Error { .. }), "{events:?}");
            assert!(matches!(events.last(), Some(SessionEvent::Stopped)));
            assert_eq!(fw.engaged().unwrap(), was_blocked);
            assert!(fw.log.lock().unwrap().iter().any(Option::is_some), "it was on during the attempt");
            running.stop();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Reconnecting while the kill switch is on: no lookup is possible, so
    /// the address from the last connect is used, or the error says what to do.
    #[test]
    fn a_server_name_survives_reconnecting_while_blocked() {
        let dir = std::env::temp_dir().join(format!("qrypt-names-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = || ClientConfig {
            server_addr: "vpn.example:51821".into(),
            relay_addr: Some("vpn.example:443".into()),
            ..ClientConfig::default()
        };
        let never = |_: &str| -> Result<(Ipv4Addr, u16), String> { panic!("looked up while blocked") };

        let err = config().resolved(&dir, true, never).unwrap_err();
        assert!(err.contains("vpn.example") && err.contains("Restore internet"), "{err}");

        let ip = Ipv4Addr::new(203, 0, 113, 9);
        let answer = |a: &str| Ok((ip, a.rsplit_once(':').unwrap().1.parse().unwrap()));
        for c in [config().resolved(&dir, false, answer), config().resolved(&dir, true, never)] {
            let c = c.unwrap();
            assert_eq!(c.server_addr, "203.0.113.9:51821");
            assert_eq!(c.relay_addr.as_deref(), Some("203.0.113.9:443"));
        }
        // A plain address needs neither a lookup nor the file.
        let plain = ClientConfig::default().resolved(&dir, true, never).unwrap();
        assert_eq!(plain.server_addr, DEFAULT_SERVER_ADDR);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_session_allows_only_its_own_server_and_relay() {
        let c = ClientConfig { routing: RouteMode::Full, ..ClientConfig::default() };
        let ip = Ipv4Addr::new(168, 144, 73, 113);
        let r = c.firewall_rules().unwrap();
        assert_eq!(
            r.servers,
            [Allowed { ip, proto: Proto::Tcp, port: 51821 }, Allowed { ip, proto: Proto::Tcp, port: 443 }]
        );
        assert!(!r.allow_lan, "local devices are the user's choice");
    }

    #[test]
    fn only_the_listed_rekey_intervals_are_accepted() {
        assert_eq!(key_rotation(true, 60).unwrap(), KeyRotation::Agent);
        for m in REKEY_INTERVALS_MIN {
            let want = KeyRotation::Timer(Duration::from_secs(u64::from(m) * 60));
            assert_eq!(key_rotation(false, m).unwrap(), want);
        }
        for m in [0, 1, 20, 61, 120, u32::MAX] {
            assert!(key_rotation(false, m).is_err(), "{m} min");
            assert!(key_rotation(true, m).is_err(), "{m} min");
        }
    }

    #[test]
    fn bad_keys_are_rejected_before_any_network() {
        let dir = std::env::temp_dir().join(format!("qrypt-vpn-test-{}", std::process::id()));
        let short = ClientConfig { verifying_key_hex: "abcd".into(), ..ClientConfig::default() };
        assert!(start(short, dir.clone(), |_| {}).is_err());
        let not_hex = ClientConfig { verifying_key_hex: "zz".into(), ..ClientConfig::default() };
        assert!(start(not_hex, dir.clone(), |_| {}).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The frontend sends the Week 8 shape (no tunnel/relay fields) until it
    /// is updated; that must still parse, as a real WireGuard tunnel
    /// without a relay.
    #[test]
    fn the_week_8_config_shape_still_parses() {
        let c: ClientConfig =
            serde_json::from_str(r#"{"server_addr":"h:1","verifying_key_hex":"00"}"#).unwrap();
        assert_eq!(c.tunnel, TunnelMode::WireGuard);
        assert_eq!(c.relay_addr, None);
        assert!(c.rl_agent, "configs from before the switch keep the agent on");
        assert_eq!(c.rekey_interval_min, DEFAULT_REKEY_INTERVAL_MIN);
        let d: ClientConfig = serde_json::from_str(
            r#"{"server_addr":"h:1","verifying_key_hex":"00","tunnel":"dry_run","relay_addr":"h:443"}"#,
        )
        .unwrap();
        assert_eq!(d.tunnel, TunnelMode::DryRun);
        assert_eq!(d.relay_addr.as_deref(), Some("h:443"));
    }
}
