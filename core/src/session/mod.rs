//! The client control loop (Member 1, Weeks 7–8): one tick every
//! [`TICK_SECONDS`](crate::rl::gate::TICK_SECONDS) seconds.
//!
//! ```text
//!   DeviceState ──┬──► StatePipeline ──► rl::Agent ──► Action ──► protocol ──► TunnelHandle
//!                 │     (7-dim)  ▲      (policy+gate)  (Stay /     (handshake    (bring_up /
//!   TrafficSignals┴► ThreatMonitor ─┘                   Renegotiate / or rekey)  rotate_psk)
//!                  (anomaly L1+L2+L3 → THREAT)          Rekey)
//! ```
//!
//! This is where `rl/`'s output becomes `crypto/`'s algorithm selection:
//! the level in each [`Action`] is the level the next handshake runs at.
//! Since Week 8 the `THREAT` dimension comes from Member 3's anomaly layers
//! fed by live readings ([`threat`]), not from the caller.
//!
//! `VpnSession` owns no clock and no thread. The caller (the desktop app,
//! or a test) decides when to call [`VpnSession::tick`] and reports how
//! much time passed, which keeps the loop testable without waiting on wall
//! time, the same stance `StatePipeline::advance` takes.

use std::fmt;
use std::time::Duration;

pub mod threat;

use crate::anomaly::CombinedReading;
use crate::crypto::MlKemLevel;
use crate::protocol::{self, Established, ProtocolError};
use crate::rl::{Action, Agent, AgentStep, Policy, PolicyError};
use crate::state::{
    DeviceState, StatePipeline, TrafficSample, TrafficSignals, TunnelError, TunnelHandle,
    TunnelStatus,
};

pub use threat::ThreatMonitor;

/// A tunnel whose WireGuard handshake is older than this is treated as dead
/// and the PQC handshake is redone (Week 9).
///
/// A live tunnel re-handshakes about every 2 minutes (WireGuard's
/// `REKEY_AFTER_TIME`, kept alive by `PersistentKeepalive = 25`), so 180 s
/// only trips when something is really wrong. The case that motivated it:
/// after a server reboot `wg0` comes back with no peers, because the server
/// deliberately never writes derived PSKs to disk (`PROGRESS.md`, Member 2
/// Week 8), so no tunnel recovers until its client handshakes again.
pub const DEAD_TUNNEL_AFTER: Duration = Duration::from_secs(180);

/// Wait after the first failed recovery before trying again. It doubles
/// with each further failure, up to [`MAX_RECOVERY_RETRY`], so a server
/// that is down is not sent a handshake every tick, and resets once a
/// recovery succeeds.
pub const RECOVERY_RETRY: Duration = Duration::from_secs(30);

/// The longest wait between recovery attempts.
pub const MAX_RECOVERY_RETRY: Duration = Duration::from_secs(300);

/// Who decides when the key rotates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyRotation {
    /// The RL agent (with the gate's hourly cap under it).
    #[default]
    Agent,
    /// The agent is off: rotate whenever the key reaches this age.
    Timer(Duration),
}

/// Where the handshake server is and how to trust it.
#[derive(Clone)]
pub struct ServerEndpoint {
    /// `host:port` of the PQC handshake responder (TCP).
    pub addr: String,
    /// The server's 1952-byte ML-DSA-65 key, pinned in the client
    /// (`server/PROTOCOL.md` §5.2).
    pub pinned_verifying_key: Vec<u8>,
    /// This client's WireGuard public key: the server's peer identity.
    pub client_wg_pubkey: [u8; 32],
    /// Per-read/write and connect timeout for each handshake.
    pub timeout: Duration,
}

impl fmt::Debug for ServerEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerEndpoint").field("addr", &self.addr).field("timeout", &self.timeout).finish()
    }
}

impl ServerEndpoint {
    fn handshake(&self, algo: MlKemLevel) -> Result<Established, ProtocolError> {
        protocol::handshake(
            self.addr.as_str(),
            algo,
            self.client_wg_pubkey,
            &self.pinned_verifying_key,
            self.timeout,
        )
    }

    fn rekey(&self, session_id: [u8; 16], algo: MlKemLevel) -> Result<Established, ProtocolError> {
        protocol::rekey(
            self.addr.as_str(),
            session_id,
            algo,
            self.client_wg_pubkey,
            &self.pinned_verifying_key,
            self.timeout,
        )
    }
}

/// Why a session could not be started, or a tick could not run at all.
///
/// A failed handshake *during* a tick is not an error here: the session is
/// still up on its old keys, so it is reported in [`Outcome::Failed`] and
/// the loop carries on.
#[derive(Debug)]
pub enum SessionError {
    Policy(PolicyError),
    Protocol(ProtocolError),
    Tunnel(TunnelError),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionError::Policy(e) => write!(f, "policy: {e}"),
            SessionError::Protocol(e) => write!(f, "handshake: {e}"),
            SessionError::Tunnel(e) => write!(f, "tunnel: {e}"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<PolicyError> for SessionError {
    fn from(e: PolicyError) -> Self {
        SessionError::Policy(e)
    }
}
impl From<ProtocolError> for SessionError {
    fn from(e: ProtocolError) -> Self {
        SessionError::Protocol(e)
    }
}
impl From<TunnelError> for SessionError {
    fn from(e: TunnelError) -> Self {
        SessionError::Tunnel(e)
    }
}

/// What carrying out a tick's [`Action`] actually did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The action was [`Action::Stay`].
    Unchanged,
    /// A fresh handshake completed at this level.
    Renegotiated(MlKemLevel),
    /// A rekey completed at this level.
    Rekeyed(MlKemLevel),
    /// The handshake or the tunnel update failed. The session stays on its
    /// previous keys and algorithm.
    Failed { attempted: Action, error: String },
    /// The tunnel looked dead (no WireGuard handshake for
    /// [`DEAD_TUNNEL_AFTER`]); a fresh PQC handshake at this level brought
    /// it back.
    Recovered(MlKemLevel),
    /// The tunnel looked dead and the recovery handshake failed; retried
    /// after [`RECOVERY_RETRY`].
    RecoveryFailed { error: String },
}

/// One tick's full record, for the session log and the dashboard.
#[derive(Debug, Clone)]
pub struct TickReport {
    pub step: AgentStep,
    /// The anomaly layers' reading that became `THREAT` in `step.state`,
    /// including which layers the CPU gate let run.
    pub threat: CombinedReading,
    /// The raw traffic facts the anomaly layers scored this tick, so a
    /// high threat score can be traced to its inputs.
    pub traffic: TrafficSample,
    /// This tick's raw probe latency in ms, `None` when unreachable (the
    /// anomaly layers then reuse the last reachable reading, `threat.rs`). The
    /// state vector caps latency at 300 ms; this keeps the real value.
    pub latency_ms: Option<f64>,
    pub outcome: Outcome,
    /// The algorithm actually in use after this tick.
    pub in_force: MlKemLevel,
    /// The tunnel's state after this tick, if the backend could report it.
    pub tunnel: Option<TunnelStatus>,
    /// Time since the last key rotation, after this tick.
    pub key_age: Duration,
    /// The cap `key_age` is normalized against for `TIME_SINCE_REKEY`.
    pub key_age_cap: Duration,
    /// Ticks until the gate would accept a rekey again (0 = clear).
    pub rekey_cooldown_ticks: u32,
    /// Ticks the current challenger algorithm has led (0 = none).
    pub challenger_streak: u32,
}

/// A connected client session driven by the RL agent.
pub struct VpnSession<D: DeviceState, S: TrafficSignals, T: TunnelHandle> {
    endpoint: ServerEndpoint,
    pipeline: StatePipeline<D>,
    traffic: S,
    threat: ThreatMonitor,
    tunnel: T,
    agent: Agent,
    rotation: KeyRotation,
    session_id: [u8; 16],
    in_force: MlKemLevel,
    assigned_ip: std::net::Ipv4Addr,
    /// Time since the last recovery attempt; `None` if there was none.
    since_recovery: Option<Duration>,
    /// Failed recovery attempts in a row (sets the backoff).
    recovery_failures: u32,
}

impl<D: DeviceState, S: TrafficSignals, T: TunnelHandle> VpnSession<D, S, T> {
    /// Takes a first reading (device + traffic → anomaly → state vector),
    /// lets the policy pick the connect algorithm from it, runs the first
    /// handshake, and brings the tunnel up.
    pub fn connect(
        endpoint: ServerEndpoint,
        device: D,
        traffic: S,
        tunnel: T,
        policy: Policy,
    ) -> Result<Self, SessionError> {
        Self::connect_with(endpoint, device, traffic, tunnel, policy, KeyRotation::Agent)
    }

    /// [`connect`](Self::connect), choosing who decides key rotation. With
    /// [`KeyRotation::Timer`] the policy doesn't pick the connect algorithm
    /// either: it is ML-KEM-1024.
    pub fn connect_with(
        endpoint: ServerEndpoint,
        device: D,
        traffic: S,
        tunnel: T,
        policy: Policy,
        rotation: KeyRotation,
    ) -> Result<Self, SessionError> {
        let pipeline = StatePipeline::new(device);
        let mut threat = ThreatMonitor::new();
        let readings = pipeline.read();
        let reading = threat.update(&readings, &traffic.sample());
        let state = pipeline.vector(&readings, reading.threat_score as f32);
        let (agent, level) = match rotation {
            KeyRotation::Agent => Agent::for_connect(policy, &state)?,
            KeyRotation::Timer(_) => {
                (Agent::new(policy, MlKemLevel::MlKem1024), MlKemLevel::MlKem1024)
            }
        };

        let established = endpoint.handshake(level)?;
        tunnel.bring_up(&established.tunnel)?;
        // The tunnel may have set its own DNS server; that's not an attack.
        threat.rebaseline_dns();

        Ok(Self {
            endpoint,
            pipeline,
            traffic,
            threat,
            tunnel,
            agent,
            rotation,
            session_id: established.session_id,
            in_force: established.algo,
            assigned_ip: established.tunnel.assigned_ip,
            since_recovery: None,
            recovery_failures: 0,
        })
    }

    /// Switches between the agent and a fixed timer from the next tick on.
    /// The key and its age carry over, so a key already older than a new
    /// timer rotates on that tick.
    pub fn set_rotation(&mut self, rotation: KeyRotation) {
        self.rotation = rotation;
    }

    /// Who decides when the key rotates.
    pub fn rotation(&self) -> KeyRotation {
        self.rotation
    }

    /// The algorithm in use.
    pub fn in_force(&self) -> MlKemLevel {
        self.in_force
    }

    /// The server-assigned session id (changes on a renegotiation, not on a
    /// rekey).
    pub fn session_id(&self) -> [u8; 16] {
        self.session_id
    }

    /// The in-tunnel address the server assigned.
    pub fn assigned_ip(&self) -> std::net::Ipv4Addr {
        self.assigned_ip
    }

    /// Borrows the tunnel handle.
    pub fn tunnel(&self) -> &T {
        &self.tunnel
    }

    /// One control-loop tick. `elapsed` is the time since the previous
    /// tick (or since connect).
    ///
    /// Reads the device and traffic once, scores them through the anomaly
    /// layers, builds the state vector with that score as `THREAT`, runs
    /// the agent, and carries out its action.
    ///
    /// If the agent chose to stay, the tunnel's liveness is checked too: no
    /// WireGuard handshake for [`DEAD_TUNNEL_AFTER`] triggers a fresh PQC
    /// handshake at the current level ([`Outcome::Recovered`]).
    ///
    /// Only a policy failure is an `Err`: a network or tunnel failure is
    /// reported in the returned [`TickReport::outcome`].
    pub fn tick(&mut self, elapsed: Duration) -> Result<TickReport, SessionError> {
        self.pipeline.advance(elapsed);
        if let Some(t) = self.since_recovery.as_mut() {
            *t = t.saturating_add(elapsed);
        }
        let readings = self.pipeline.read();
        let traffic = self.traffic.sample();
        let threat = self.threat.update(&readings, &traffic);
        let state = self.pipeline.vector(&readings, threat.threat_score as f32);
        let step = match self.rotation {
            KeyRotation::Agent => self.agent.step(&state)?,
            KeyRotation::Timer(interval) => {
                self.agent.step_timer(&state, self.pipeline.key_age().0 >= interval)?
            }
        };
        let mut outcome = self.carry_out(step.action);

        let mut tunnel = self.tunnel.status().ok();
        // A handshake this tick already renewed the keys; only a quiet tick
        // checks whether the tunnel is still alive.
        if outcome == Outcome::Unchanged && self.recovery_due(tunnel.as_ref()) {
            let still_up = tunnel.as_ref().is_some_and(|t| t.up);
            outcome = self.recover(still_up);
            tunnel = self.tunnel.status().ok();
        }

        let (key_age, key_age_cap) = self.pipeline.key_age();
        let latency_ms = readings.latency.map(|d| d.as_secs_f64() * 1000.0);
        Ok(TickReport {
            step,
            threat,
            traffic,
            latency_ms,
            outcome,
            in_force: self.in_force,
            tunnel,
            key_age,
            key_age_cap,
            rekey_cooldown_ticks: self.agent.gate().rekey_cooldown_remaining(),
            challenger_streak: self.agent.gate().challenger_streak(),
        })
    }

    /// Whether the tunnel is dead and a recovery attempt is allowed now.
    ///
    /// Dead means: the interface is down (it was brought up at connect, so
    /// this is a failure, e.g. a reconfiguration that didn't complete), or
    /// its last WireGuard handshake is older than [`DEAD_TUNNEL_AFTER`]. A
    /// backend that cannot report handshake times (`None`) is never
    /// treated as dead while it says it is up.
    ///
    /// Live finding (Member 2's reboot test, 2026-11-30): only the second
    /// case used to count, so after one failed recovery left the interface
    /// down with no handshake age, the session never tried again.
    fn recovery_due(&self, status: Option<&TunnelStatus>) -> bool {
        let dead = match status {
            Some(s) if !s.up => true,
            Some(TunnelStatus { last_handshake_age: Some(age), .. }) => *age > DEAD_TUNNEL_AFTER,
            _ => false,
        };
        dead && self.since_recovery.is_none_or(|t| t >= self.recovery_wait())
    }

    /// How long to wait after the last failed attempt:
    /// RECOVERY_RETRY, then doubling, capped at MAX_RECOVERY_RETRY.
    fn recovery_wait(&self) -> Duration {
        if self.recovery_failures == 0 {
            return Duration::ZERO;
        }
        let doublings = (self.recovery_failures - 1).min(16);
        RECOVERY_RETRY.saturating_mul(1 << doublings).min(MAX_RECOVERY_RETRY)
    }

    /// Redoes the PQC handshake at the current level and gets the local
    /// tunnel onto the new keys.
    ///
    /// If the interface is still up and the server kept our address (the
    /// usual case: a server restart forgets the peer, not the address
    /// plan), only the PSK changes, so it is hot-swapped exactly like a
    /// rekey and the interface never goes down. Only a tunnel that is down,
    /// or a new address, gets reconfigured from scratch. (Member 2's reboot
    /// test: reinstalling the Windows tunnel service here raced the old one
    /// and left no tunnel at all.)
    fn recover(&mut self, tunnel_up: bool) -> Outcome {
        self.since_recovery = Some(Duration::ZERO);
        let established = match self.endpoint.handshake(self.in_force) {
            Ok(e) => e,
            Err(e) => {
                self.recovery_failures += 1;
                return Outcome::RecoveryFailed { error: e.to_string() };
            }
        };
        self.session_id = established.session_id;
        self.in_force = established.algo;
        self.pipeline.mark_rekey();
        if self.agent.in_force() != established.algo {
            self.agent.action_failed(established.algo);
        }
        let result = if tunnel_up && established.tunnel.assigned_ip == self.assigned_ip {
            self.tunnel.rotate_psk(&established.tunnel.psk)
        } else {
            // A reinstalled tunnel sets its DNS again (see `connect`).
            self.threat.rebaseline_dns();
            self.tunnel.bring_up(&established.tunnel)
        };
        self.assigned_ip = established.tunnel.assigned_ip;
        match result {
            Ok(()) => {
                self.recovery_failures = 0;
                Outcome::Recovered(established.algo)
            }
            Err(e) => {
                self.recovery_failures += 1;
                Outcome::RecoveryFailed {
                    error: format!("server re-keyed but the local tunnel was not updated: {e}"),
                }
            }
        }
    }

    fn carry_out(&mut self, action: Action) -> Outcome {
        let result = match action {
            Action::Stay => return Outcome::Unchanged,
            Action::Renegotiate(level) => self.endpoint.handshake(level),
            Action::Rekey(level) => self.endpoint.rekey(self.session_id, level),
        };

        let established = match result {
            Ok(e) => e,
            Err(e) => {
                // Nothing changed on either side; tell the gate.
                self.agent.action_failed(self.in_force);
                return Outcome::Failed { attempted: action, error: e.to_string() };
            }
        };

        // The server has switched to the new keys whatever happens next, so
        // record what it now holds before touching the local tunnel.
        self.session_id = established.session_id;
        self.in_force = established.algo;
        // Both a renegotiation and a rekey rotate the key material, which is
        // what TIME_SINCE_REKEY measures (`contracts/state_vector.json`:
        // "wall-clock since last key rotation").
        self.pipeline.mark_rekey();

        // Same peer, same address: hot-swap the PSK. A different address
        // (only if the server dropped and re-added the peer) needs the
        // interface reconfigured.
        let tunnel_result = if established.tunnel.assigned_ip == self.assigned_ip {
            self.tunnel.rotate_psk(&established.tunnel.psk)
        } else {
            // A reinstalled tunnel sets its DNS again (see `connect`).
            self.threat.rebaseline_dns();
            self.tunnel.bring_up(&established.tunnel)
        };
        self.assigned_ip = established.tunnel.assigned_ip;
        if let Err(e) = tunnel_result {
            return Outcome::Failed {
                attempted: action,
                error: format!("server switched keys but the local tunnel was not updated: {e}"),
            };
        }

        match action {
            Action::Renegotiate(_) => Outcome::Renegotiated(established.algo),
            Action::Rekey(_) => Outcome::Rekeyed(established.algo),
            Action::Stay => unreachable!(),
        }
    }

    /// Tears the tunnel down and ends the session.
    pub fn disconnect(self) -> Result<(), TunnelError> {
        self.tunnel.tear_down()
    }
}

#[cfg(test)]
mod tests;
