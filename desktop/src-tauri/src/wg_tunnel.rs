//! A real WireGuard tunnel behind `core::state::TunnelHandle` (Week 9,
//! Member 1): the PSK from the PQC handshake is now installed on a local
//! WireGuard interface, so the tunnel actually comes up end to end.
//!
//! The official WireGuard tools do the work; this module drives them:
//!
//! | | Windows (WireGuard for Windows) | Linux (`wireguard-tools`) | macOS (bundled `wireguard-go`) |
//! |---|---|---|---|
//! | up | `wireguard.exe /installtunnelservice <dir>\qrypt0.conf` | `wg-quick up <dir>/qrypt0.conf` | helper `up <conf>` |
//! | rekey | `wg.exe set qrypt0 peer <server> preshared-key <file>` | same, `wg` | same args, to the helper |
//! | status | `wg.exe show qrypt0 latest-handshakes` | same, `wg` | same args, to the helper |
//! | down | `wireguard.exe /uninstalltunnelservice qrypt0` | `wg-quick down <dir>/qrypt0.conf` | helper `down` |
//!
//! All of these need administrator rights (root / `CAP_NET_ADMIN` on
//! Linux). Without them every call fails with [`TunnelError::NotPermitted`],
//! and the app says so rather than pretending the tunnel is up. On macOS
//! the commands go to a root helper the app starts with one password
//! prompt (`macos_helper`), since a Mac app cannot ask to run as root.
//!
//! **What touches disk.** `wg` only takes a pre-shared key from a file, and
//! the Windows tunnel service reads its config from one. So:
//! - `qrypt0.conf` (private key + current PSK) exists while the tunnel is
//!   up, in the user's app-data directory, and is overwritten with zeros
//!   and deleted on tear-down;
//! - on a rekey the new PSK is written to `qrypt0.psk` for the one `wg set`
//!   call, then shredded the same way.
//!
//! **Routing** ([`Routing`]). By default the config routes only the tunnel
//! subnet (`AllowedIPs = 10.8.0.0/24`), the same split tunnel as
//! `server/CONNECTING.md`. [`Routing::Full`] (Week 11) sends all IPv4
//! traffic through the tunnel **except the server's own addresses**. A
//! plain `0.0.0.0/0` would also capture the relay's TCP 443 connection and
//! the PQC handshake (TCP 51821), and the tunnel would then be carried
//! inside itself; a dead tunnel could never be re-keyed. So `AllowedIPs` is
//! the complement of those addresses: about 32 prefixes, none of them `/0`.
//! That also keeps WireGuard for Windows' own kill-switch off. It only
//! engages for an exact `/0`, and it would block the relay's connection too.
//! Ours (`killswitch`) takes its place: [`WgTunnel::with_firewall`].
//! IPv6 is not tunnelled: the server's tunnel is IPv4-only.
//!
//! The command runner is a trait so the tests can check the exact commands
//! and config without WireGuard installed.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use vpn_core::state::{SessionPsk, TunnelConfig, TunnelError, TunnelHandle, TunnelStatus};
use zeroize::Zeroizing;

use crate::killswitch::{Allowed, Firewall, Proto, Rules};
use crate::wg_identity::{shred, write_private};

/// Interface (and Windows tunnel-service) name.
pub const TUNNEL_NAME: &str = "qrypt0";

/// What a command printed and whether it succeeded.
#[derive(Debug, Clone, Default)]
pub struct CmdOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Runs an external program. [`SystemRunner`] in the app, a fake in tests.
pub trait Runner: Send + Sync {
    fn run(&self, program: &Path, args: &[String]) -> io::Result<CmdOutput>;
}

/// Runs the real program, without flashing a console window on Windows.
pub struct SystemRunner;

impl Runner for SystemRunner {
    fn run(&self, program: &Path, args: &[String]) -> io::Result<CmdOutput> {
        let mut cmd = std::process::Command::new(program);
        cmd.args(args);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let out = cmd.output()?;
        Ok(CmdOutput {
            success: out.status.success(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// Which WireGuard tools to drive, and where they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tools {
    /// WireGuard for Windows: the GUI/service binary and `wg.exe`.
    Windows { wireguard: PathBuf, wg: PathBuf },
    /// `wireguard-tools`: `wg-quick` and `wg`.
    Unix { wg_quick: PathBuf, wg: PathBuf },
    /// macOS: every command goes to the root helper (`macos_helper`); the
    /// path only names it in errors and tests.
    Mac { helper: PathBuf },
}

impl Tools {
    /// The tools for this OS at their standard install locations.
    pub fn detect() -> Self {
        if cfg!(windows) {
            let base = std::env::var_os("ProgramFiles")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
                .join("WireGuard");
            Tools::Windows { wireguard: base.join("wireguard.exe"), wg: base.join("wg.exe") }
        } else if cfg!(target_os = "macos") {
            // Not `wg-quick`: a Finder-launched app's PATH is
            // /usr/bin:/bin:/usr/sbin:/sbin, and macOS's bash 3 can't run it.
            Tools::Mac { helper: PathBuf::from(crate::macos_helper::HELPER_PROGRAM) }
        } else {
            Tools::Unix { wg_quick: PathBuf::from("wg-quick"), wg: PathBuf::from("wg") }
        }
    }

    fn wg(&self) -> &Path {
        match self {
            Tools::Windows { wg, .. } | Tools::Unix { wg, .. } => wg,
            Tools::Mac { helper } => helper,
        }
    }
}

/// The command runner for this OS: on macOS the root helper, elsewhere the
/// programs themselves.
pub fn default_runner() -> Box<dyn Runner> {
    #[cfg(target_os = "macos")]
    {
        Box::new(crate::macos_helper::HelperRunner)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Box::new(SystemRunner)
    }
}

/// What the tunnel is currently configured with.
struct UpState {
    server_pub_b64: String,
    assigned_ip: Ipv4Addr,
    endpoint: SocketAddr,
    /// The server's real WireGuard endpoint (kept out of a full tunnel even
    /// when `endpoint` is the local relay).
    server_endpoint: SocketAddr,
    since: Instant,
    /// The interface identity the kill switch allows (`Firewall::interface_id`).
    allowed_id: Option<u64>,
}

/// Which traffic goes through the tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Routing {
    /// Only the tunnel subnet (`10.8.0.0/24`).
    #[default]
    Split,
    /// All IPv4 except `bypass` (the handshake server and relay addresses;
    /// the WireGuard endpoint is added automatically), with `dns` as the
    /// tunnel's resolvers so lookups don't go to the local network's DNS.
    Full { bypass: Vec<Ipv4Addr>, dns: Vec<IpAddr> },
}

/// The tunnel interface MTU (`server/PROTOCOL.md` Appendix D, Week 12).
/// WireGuard's default 1420 black-holed 1392-byte packets on a 1438-byte
/// campus path; 1358 passes, and matches the server's `wg0` (Members 2/3).
pub const TUNNEL_MTU: u16 = 1358;

/// Public resolvers for a full tunnel (Cloudflare), reached through it.
pub const FULL_TUNNEL_DNS: [IpAddr; 2] =
    [IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1))];

/// The smallest set of CIDR prefixes covering all of IPv4 except
/// `excluded` (each as a `/32`). With nothing excluded that is `0.0.0.0/0`.
pub fn ipv4_complement(excluded: &[Ipv4Addr]) -> Vec<String> {
    fn split(base: u32, len: u32, excluded: &[u32], out: &mut Vec<String>) {
        let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
        let inside: Vec<u32> = excluded.iter().copied().filter(|e| e & mask == base).collect();
        if inside.is_empty() {
            out.push(format!("{}/{len}", Ipv4Addr::from(base)));
        } else if len < 32 {
            split(base, len + 1, &inside, out);
            split(base | (1 << (31 - len)), len + 1, &inside, out);
        }
    }
    let excluded: Vec<u32> = excluded.iter().map(|ip| u32::from(*ip)).collect();
    let mut out = Vec::new();
    split(0, 0, &excluded, &mut out);
    out
}

/// A WireGuard interface configured from the PQC handshake's output.
pub struct WgTunnel {
    name: String,
    dir: PathBuf,
    private_key_b64: Zeroizing<String>,
    /// Replaces the server's UDP endpoint, e.g. the local relay client
    /// when WireGuard's UDP is blocked (`server/CONNECTING.md`).
    endpoint_override: Option<SocketAddr>,
    routing: Routing,
    tools: Tools,
    runner: Box<dyn Runner>,
    state: Mutex<Option<UpState>>,
    rotations: AtomicU32,
    firewall: Option<(Arc<dyn Firewall>, Rules)>,
}

impl WgTunnel {
    /// `dir` holds the config while the tunnel is up; `private_key_b64` is
    /// the client's persistent WireGuard key (`wg_identity`).
    pub fn new(
        dir: PathBuf,
        private_key_b64: Zeroizing<String>,
        endpoint_override: Option<SocketAddr>,
        tools: Tools,
        runner: Box<dyn Runner>,
    ) -> Self {
        Self {
            name: TUNNEL_NAME.into(),
            dir,
            private_key_b64,
            endpoint_override,
            routing: Routing::Split,
            tools,
            runner,
            state: Mutex::new(None),
            rotations: AtomicU32::new(0),
            firewall: None,
        }
    }

    /// Blocks everything outside the tunnel, before it comes up, while it is
    /// up and while it is being replaced. `rules` lists what the session
    /// itself needs; the tunnel interface is added here. Nothing in this
    /// type ever lifts the block: that is the session's decision.
    pub fn with_firewall(mut self, firewall: Arc<dyn Firewall>, rules: Rules) -> Self {
        self.firewall = Some((firewall, rules));
        self
    }

    /// Puts the kill switch in force, with or without the tunnel interface.
    fn guard(&self, s: &mut UpState, interface_up: bool) -> Result<(), TunnelError> {
        let Some((firewall, base)) = &self.firewall else { return Ok(()) };
        let mut rules = base.clone();
        // Without the relay, WireGuard's UDP goes straight to the server.
        if let (None, SocketAddr::V4(a)) = (self.endpoint_override, s.server_endpoint) {
            rules.servers.push(Allowed { ip: *a.ip(), proto: Proto::Udp, port: a.port() });
        }
        rules.tunnel = interface_up.then(|| self.name.clone());
        // Read before applying: if it changes in between, the next status
        // check sees a difference and applies again.
        s.allowed_id = if interface_up { firewall.interface_id(&self.name) } else { None };
        firewall.apply(&rules).map_err(TunnelError::Backend)
    }

    /// Applies the rules again if the interface behind the tunnel's name is
    /// no longer the one they allow. Otherwise the tunnel would look healthy
    /// (WireGuard's own packets still pass) while carrying nothing.
    fn follow_interface(&self, s: &mut UpState) {
        let now = self.firewall.as_ref().and_then(|(f, _)| f.interface_id(&self.name));
        if now.is_some() && now != s.allowed_id && self.guard(s, true).is_err() {
            s.allowed_id = None; // try again on the next check
        }
    }

    /// Sets which traffic the tunnel carries (default: [`Routing::Split`]).
    pub fn with_routing(mut self, routing: Routing) -> Self {
        self.routing = routing;
        self
    }

    /// PSK hot-swaps so far.
    pub fn rotations(&self) -> u32 {
        self.rotations.load(Ordering::Relaxed)
    }

    fn conf_path(&self) -> PathBuf {
        self.dir.join(format!("{}.conf", self.name))
    }

    fn psk_path(&self) -> PathBuf {
        self.dir.join(format!("{}.psk", self.name))
    }

    fn run(&self, program: &Path, args: &[String]) -> Result<CmdOutput, TunnelError> {
        let out = self.runner.run(program, args).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                TunnelError::InterfaceUnavailable(format!(
                    "{} not found; install WireGuard from https://www.wireguard.com/install/",
                    program.display()
                ))
            } else {
                TunnelError::Backend(format!("could not run {}: {e}", program.display()))
            }
        })?;
        if out.success { Ok(out) } else { Err(classify(program, &out)) }
    }

    fn write_conf(&self, s: &UpState, psk: &SessionPsk) -> Result<(), TunnelError> {
        std::fs::create_dir_all(&self.dir).map_err(|e| TunnelError::Backend(format!("config dir: {e}")))?;
        let text = render_config_with(
            &self.private_key_b64,
            s.assigned_ip,
            &s.server_pub_b64,
            psk,
            s.endpoint,
            &self.routing,
            s.server_endpoint,
        );
        write_private(&self.conf_path(), text.as_bytes())
            .map_err(|e| TunnelError::Backend(format!("writing {}: {e}", self.conf_path().display())))
    }

    fn arg(p: &Path) -> String {
        p.to_string_lossy().into_owned()
    }

    /// The Windows service name WireGuard gives a tunnel.
    fn service_name(&self) -> String {
        format!("WireGuardTunnel${}", self.name)
    }

    /// Whether Windows still has the tunnel service (`sc query` succeeds
    /// only for an existing service).
    fn service_exists(&self) -> bool {
        self.runner
            .run(Path::new("sc.exe"), &["query".into(), self.service_name()])
            .is_ok_and(|o| o.success)
    }

    /// `/uninstalltunnelservice`, then wait until the service is really gone.
    ///
    /// Live finding (Member 2's reboot test, 2026-11-30): the uninstall
    /// returns before Windows has stopped and deleted the service, so an
    /// install straight after it failed with "Tunnel already installed and
    /// running", and then the uninstall finished, leaving no tunnel at all.
    fn uninstall_and_wait(&self, wireguard: &Path) -> Result<(), TunnelError> {
        let result = self.run(wireguard, &["/uninstalltunnelservice".into(), self.name.clone()]).map(|_| ());
        for _ in 0..60 {
            if !self.service_exists() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        result.and(Err(TunnelError::Backend(format!(
            "the {} service was still present 15 s after uninstalling it",
            self.service_name()
        ))))
    }

    /// Whether a tunnel that just appeared is still there 1.5 s later.
    /// Live finding (Week 13): the first service installed after one was
    /// killed can appear and then stop, and was reported as recovered.
    fn stays_up(&self, wg: &Path) -> bool {
        (0..6).all(|_| {
            std::thread::sleep(Duration::from_millis(250));
            self.runner.run(wg, &["show".into(), self.name.clone()]).is_ok_and(|o| o.success)
        })
    }

    /// `replacing`: a tunnel of ours was there just before.
    fn interface_up(&self, replacing: bool) -> Result<(), TunnelError> {
        let conf = Self::arg(&self.conf_path());
        match &self.tools {
            Tools::Windows { wireguard, wg } => {
                // A tunnel service left over from a crash, or from the
                // session we're replacing, would block the install.
                let leftover = self.service_exists();
                if leftover {
                    let _ = self.uninstall_and_wait(wireguard);
                }
                let unproven = replacing || leftover;
                let mut reinstalls = 0;
                let install = || self.run(wireguard, &["/installtunnelservice".into(), conf.clone()]);
                if let Err(e) = install() {
                    // Still racing a service that is on its way out: wait
                    // for it to go, then try once more.
                    if !e.to_string().to_lowercase().contains("already installed") {
                        return Err(e);
                    }
                    let _ = self.uninstall_and_wait(wireguard);
                    install()?;
                }
                // The service starts asynchronously; `wg set` fails until
                // the interface exists, so wait for it.
                let mut last = String::new();
                for _ in 0..80 {
                    match self.runner.run(wg, &["show".into(), self.name.clone()]) {
                        Ok(o) if o.success => {
                            if unproven && !self.stays_up(wg) {
                                last = "the interface appeared, then went away".into();
                                reinstalls += 1;
                                if reinstalls > 2 {
                                    break;
                                }
                                let _ = self.uninstall_and_wait(wireguard);
                                install()?;
                                continue;
                            }
                            // WireGuard installs the service to start with
                            // Windows. Without the app there is no relay for
                            // it, so after a restart it would only cut the
                            // computer off.
                            let args = ["config".into(), self.service_name(), "start=".into(), "demand".into()];
                            let _ = self.runner.run(Path::new("sc.exe"), &args);
                            return Ok(());
                        }
                        Ok(o) => last = format!("{} {}", o.stderr.trim(), o.stdout.trim()).trim().to_string(),
                        Err(e) => last = e.to_string(),
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
                // Don't leave a service behind that points at a config we
                // are about to delete.
                let _ = self.uninstall_and_wait(wireguard);
                Err(TunnelError::InterfaceUnavailable(format!(
                    "the {} tunnel service was installed but the interface did not appear within 20 s \
                     (last `wg show`: {last}); the WireGuard app's Log tab says why the service stopped",
                    self.name
                )))
            }
            Tools::Unix { wg_quick, .. } => {
                let _ = self.runner.run(wg_quick, &["down".into(), conf.clone()]);
                self.run(wg_quick, &["up".into(), conf]).map(|_| ())
            }
            // The helper replaces any interface it already has.
            Tools::Mac { helper } => self.run(helper, &["up".into(), conf]).map(|_| ()),
        }
    }

    /// Removes a tunnel (and its key files) that an earlier run left in
    /// `dir`. Best effort: there is usually nothing to remove.
    pub fn remove_leftover(dir: &Path, tools: &Tools, runner: &dyn Runner) {
        if let Tools::Windows { wireguard, .. } = tools {
            let service: String = format!("WireGuardTunnel${TUNNEL_NAME}");
            let exists = || runner.run(Path::new("sc.exe"), &["query".into(), service.clone()]).is_ok_and(|o| o.success);
            if exists() {
                let _ = runner.run(wireguard, &["/uninstalltunnelservice".into(), TUNNEL_NAME.into()]);
                for _ in 0..60 {
                    if !exists() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        }
        shred(&dir.join(format!("{TUNNEL_NAME}.conf")));
        shred(&dir.join(format!("{TUNNEL_NAME}.psk")));
    }

    fn interface_down(&self) -> Result<(), TunnelError> {
        match &self.tools {
            // Wait for the service to be gone, so a reconnect right after
            // a disconnect doesn't collide with it.
            Tools::Windows { wireguard, .. } => self.uninstall_and_wait(wireguard),
            Tools::Unix { wg_quick, .. } => {
                self.run(wg_quick, &["down".into(), Self::arg(&self.conf_path())]).map(|_| ())
            }
            Tools::Mac { helper } => self.run(helper, &["down".into()]).map(|_| ()),
        }
    }
}

impl TunnelHandle for WgTunnel {
    fn bring_up(&self, config: &TunnelConfig) -> Result<(), TunnelError> {
        let mut state = self.state.lock().unwrap();
        let mut up = UpState {
            server_pub_b64: B64.encode(config.server_wg_pubkey),
            assigned_ip: config.assigned_ip,
            endpoint: self.endpoint_override.unwrap_or(config.server_endpoint),
            server_endpoint: config.server_endpoint,
            since: Instant::now(),
            allowed_id: None,
        };
        // Before the old interface goes, so replacing it opens no gap.
        self.guard(&mut up, false)?;
        // Reconfiguring (a recovery, or a new address): start clean.
        let replacing = state.take().is_some();
        if replacing {
            let _ = self.interface_down();
        }
        self.write_conf(&up, &config.psk)?;
        if let Err(e) = self.interface_up(replacing) {
            shred(&self.conf_path());
            return Err(e);
        }
        if let Err(e) = self.guard(&mut up, true) {
            let _ = self.interface_down();
            shred(&self.conf_path());
            return Err(e);
        }
        *state = Some(up);
        Ok(())
    }

    fn rotate_psk(&self, psk: &SessionPsk) -> Result<(), TunnelError> {
        let state = self.state.lock().unwrap();
        let Some(s) = state.as_ref() else {
            return Err(TunnelError::InterfaceUnavailable("rotate_psk before bring_up".into()));
        };
        let encoded = Zeroizing::new(format!("{}\n", B64.encode(psk.as_slice())));
        write_private(&self.psk_path(), encoded.as_bytes())
            .map_err(|e| TunnelError::Backend(format!("writing the PSK file: {e}")))?;
        let result = self.run(
            self.tools.wg(),
            &[
                "set".into(),
                self.name.clone(),
                "peer".into(),
                s.server_pub_b64.clone(),
                "preshared-key".into(),
                Self::arg(&self.psk_path()),
            ],
        );
        shred(&self.psk_path());
        result?;
        // Keep the config in step, in case the tunnel service restarts.
        self.write_conf(s, psk)?;
        self.rotations.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn tear_down(&self) -> Result<(), TunnelError> {
        let mut state = self.state.lock().unwrap();
        let result = if state.take().is_some() { self.interface_down() } else { Ok(()) };
        shred(&self.conf_path());
        shred(&self.psk_path());
        result
    }

    fn status(&self) -> Result<TunnelStatus, TunnelError> {
        let mut state = self.state.lock().unwrap();
        let Some(s) = state.as_mut() else {
            return Ok(TunnelStatus { up: false, assigned_ip: None, last_handshake_age: None });
        };
        let out = match self.run(self.tools.wg(), &["show".into(), self.name.clone(), "latest-handshakes".into()]) {
            Ok(out) => out,
            // The interface we brought up is gone (its service stopped or
            // died). That is a tunnel that is down, not an unknown one: the
            // session brings it back only if it is told so. Not on macOS
            // yet, where it would mean a new password prompt.
            Err(TunnelError::InterfaceUnavailable(_)) if !matches!(self.tools, Tools::Mac { .. }) => {
                return Ok(TunnelStatus { up: false, assigned_ip: Some(s.assigned_ip), last_handshake_age: None });
            }
            Err(e) => return Err(e),
        };
        self.follow_interface(s);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let age = match latest_handshake(&out.stdout, &s.server_pub_b64) {
            Some(at) => now.saturating_sub(at),
            // No handshake yet: count from bring-up, so a tunnel that never
            // completes one is eventually treated as dead and re-keyed.
            None => s.since.elapsed(),
        };
        Ok(TunnelStatus { up: true, assigned_ip: Some(s.assigned_ip), last_handshake_age: Some(age) })
    }
}

impl Drop for WgTunnel {
    /// Never leave a configured interface (and its key file) behind.
    fn drop(&mut self) {
        let _ = self.tear_down();
    }
}

/// The wg-quick config, in the same shape `test-client --out` writes
/// (`server/CONNECTING.md`): `/24` address, split tunnel, 25 s keepalive.
pub fn render_config(
    private_key_b64: &str,
    assigned_ip: Ipv4Addr,
    server_pub_b64: &str,
    psk: &SessionPsk,
    endpoint: SocketAddr,
) -> Zeroizing<String> {
    render_config_with(private_key_b64, assigned_ip, server_pub_b64, psk, endpoint, &Routing::Split, endpoint)
}

/// [`render_config`] with a choice of [`Routing`]. `server_endpoint` is the
/// server's real WireGuard address, which a full tunnel must not capture
/// (`endpoint` may be the local relay instead).
pub fn render_config_with(
    private_key_b64: &str,
    assigned_ip: Ipv4Addr,
    server_pub_b64: &str,
    psk: &SessionPsk,
    endpoint: SocketAddr,
    routing: &Routing,
    server_endpoint: SocketAddr,
) -> Zeroizing<String> {
    let [a, b, c, _] = assigned_ip.octets();
    let (allowed_ips, dns_line) = match routing {
        Routing::Split => (format!("{a}.{b}.{c}.0/24"), String::new()),
        Routing::Full { bypass, dns } => {
            let mut excluded = bypass.clone();
            for ip in [server_endpoint.ip(), endpoint.ip()] {
                if let IpAddr::V4(v4) = ip {
                    if !v4.is_loopback() && !excluded.contains(&v4) {
                        excluded.push(v4);
                    }
                }
            }
            let dns_line = if dns.is_empty() {
                String::new()
            } else {
                let list: Vec<String> = dns.iter().map(IpAddr::to_string).collect();
                format!("DNS = {}\n", list.join(", "))
            };
            (ipv4_complement(&excluded).join(", "), dns_line)
        }
    };
    Zeroizing::new(format!(
        "[Interface]\n\
         PrivateKey = {private_key_b64}\n\
         Address = {assigned_ip}/24\n\
         MTU = {TUNNEL_MTU}\n\
         {dns_line}\
         \n\
         [Peer]\n\
         PublicKey = {server_pub_b64}\n\
         PresharedKey = {psk}\n\
         Endpoint = {endpoint}\n\
         AllowedIPs = {allowed_ips}\n\
         PersistentKeepalive = 25\n",
        psk = B64.encode(psk.as_slice()),
    ))
}

/// The server peer's last handshake as time since the Unix epoch, from
/// `wg show <if> latest-handshakes` (`<pubkey>\t<unix seconds>` per peer;
/// 0 means never).
pub fn latest_handshake(output: &str, peer_b64: &str) -> Option<Duration> {
    output.lines().find_map(|line| {
        let (key, ts) = line.trim().split_once(char::is_whitespace)?;
        if key != peer_b64 {
            return None;
        }
        match ts.trim().parse::<u64>().ok()? {
            0 => None,
            s => Some(Duration::from_secs(s)),
        }
    })
}

/// Turns a failed command into the right [`TunnelError`]: missing rights
/// are worth telling apart, since the fix ("run as administrator") is not
/// obvious from a raw tool error.
fn classify(program: &Path, out: &CmdOutput) -> TunnelError {
    let text = format!("{} {}", out.stderr.trim(), out.stdout.trim());
    let lower = text.to_lowercase();
    let what = program.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if ["access is denied", "operation not permitted", "permission denied", "must be run as root", "elevat", "administrator"]
        .iter()
        .any(|p| lower.contains(p))
    {
        TunnelError::NotPermitted(format!(
            "{what}: {} (run the app as administrator, with sudo on Linux, or accept the password prompt on macOS)",
            text.trim()
        ))
    } else if lower.contains("no such device") || lower.contains("unable to access interface") {
        TunnelError::InterfaceUnavailable(format!("{what}: {}", text.trim()))
    } else {
        TunnelError::Backend(format!("{what} failed: {}", text.trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Records every command, answers from a script, and snapshots the
    /// config / PSK file each command could see.
    /// Also models the Windows service manager: after an uninstall the
    /// service lingers for `linger` more `sc query` calls, and an install
    /// while it exists fails the way WireGuard does.
    #[derive(Clone, Default)]
    struct FakeRunner {
        calls: Arc<Mutex<Vec<(String, Vec<String>)>>>,
        seen_files: Arc<Mutex<Vec<String>>>,
        deny: bool,
        handshake_line: Arc<Mutex<String>>,
        linger: u32,
        service: Arc<Mutex<(bool, u32)>>,
    }

    impl FakeRunner {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().iter().map(|(p, a)| format!("{p} {}", a.join(" "))).collect()
        }
    }

    impl Runner for FakeRunner {
        fn run(&self, program: &Path, args: &[String]) -> io::Result<CmdOutput> {
            let prog = program.file_name().unwrap().to_string_lossy().into_owned();
            self.calls.lock().unwrap().push((prog, args.to_vec()));
            for a in args {
                if let Ok(text) = std::fs::read_to_string(a) {
                    self.seen_files.lock().unwrap().push(text);
                }
            }
            if self.deny {
                return Ok(CmdOutput { success: false, stdout: String::new(), stderr: "Access is denied.".into() });
            }
            let fail = |msg: &str| Ok(CmdOutput { success: false, stdout: String::new(), stderr: msg.into() });
            {
                let mut svc = self.service.lock().unwrap();
                match args.first().map(String::as_str) {
                    Some("/installtunnelservice") if svc.0 || svc.1 > 0 => {
                        return fail("Error: Tunnel already installed and running");
                    }
                    Some("/installtunnelservice") => svc.0 = true,
                    Some("/uninstalltunnelservice") if svc.0 => *svc = (false, self.linger),
                    Some("query") if svc.0 => {}
                    Some("query") if svc.1 > 0 => svc.1 -= 1,
                    Some("query") => return fail("The specified service does not exist as an installed service."),
                    _ => {}
                }
            }
            let stdout = if args.last().is_some_and(|a| a == "latest-handshakes") {
                self.handshake_line.lock().unwrap().clone()
            } else {
                String::new()
            };
            Ok(CmdOutput { success: true, stdout, stderr: String::new() })
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("qrypt-wg-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn windows_tools() -> Tools {
        Tools::Windows { wireguard: PathBuf::from("wireguard.exe"), wg: PathBuf::from("wg.exe") }
    }

    fn config(psk_byte: u8) -> TunnelConfig {
        TunnelConfig {
            assigned_ip: Ipv4Addr::new(10, 8, 0, 7),
            server_wg_pubkey: [0x5a; 32],
            server_endpoint: "168.144.73.113:51820".parse().unwrap(),
            psk: Zeroizing::new([psk_byte; 32]),
        }
    }

    fn tunnel(dir: &Path, tools: Tools, runner: &FakeRunner, relay: Option<SocketAddr>) -> WgTunnel {
        WgTunnel::new(dir.to_path_buf(), Zeroizing::new("PRIVATEKEY=".into()), relay, tools, Box::new(runner.clone()))
    }

    #[test]
    fn the_config_matches_connecting_md() {
        let cfg = config(1);
        let text = render_config("PRIV", cfg.assigned_ip, "SERVERPUB", &cfg.psk, cfg.server_endpoint);
        assert_eq!(
            text.as_str(),
            "[Interface]\nPrivateKey = PRIV\nAddress = 10.8.0.7/24\nMTU = 1358\n\n[Peer]\nPublicKey = SERVERPUB\n\
             PresharedKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nEndpoint = 168.144.73.113:51820\n\
             AllowedIPs = 10.8.0.0/24\nPersistentKeepalive = 25\n"
        );
    }

    /// Which prefixes of an `AllowedIPs` list contain `ip`.
    fn covering(allowed: &[String], ip: Ipv4Addr) -> usize {
        allowed
            .iter()
            .filter(|p| {
                let (base, len) = p.split_once('/').unwrap();
                let (base, len): (Ipv4Addr, u32) = (base.parse().unwrap(), len.parse().unwrap());
                let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
                u32::from(ip) & mask == u32::from(base)
            })
            .count()
    }

    #[test]
    fn the_complement_covers_everything_but_the_excluded_addresses_once() {
        assert_eq!(ipv4_complement(&[]), vec!["0.0.0.0/0"]);

        let server = Ipv4Addr::new(168, 144, 73, 113);
        let relay = Ipv4Addr::new(203, 0, 113, 9);
        let allowed = ipv4_complement(&[server, relay]);
        assert!(allowed.iter().all(|p| !p.ends_with("/0")), "an exact /0 would turn on WireGuard's kill-switch");
        assert!(allowed.len() <= 64, "{} prefixes", allowed.len());
        assert_eq!(covering(&allowed, server), 0);
        assert_eq!(covering(&allowed, relay), 0);
        for ip in [
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(10, 8, 0, 1),
            Ipv4Addr::new(168, 144, 73, 112),
            Ipv4Addr::new(168, 144, 73, 114),
            Ipv4Addr::new(203, 0, 113, 8),
            Ipv4Addr::new(255, 255, 255, 255),
        ] {
            assert_eq!(covering(&allowed, ip), 1, "{ip}");
        }
    }

    #[test]
    fn a_full_tunnel_keeps_the_server_and_relay_outside_it() {
        let cfg = config(1);
        let relay_local: SocketAddr = "127.0.0.1:50123".parse().unwrap();
        let routing = Routing::Full { bypass: vec![Ipv4Addr::new(168, 144, 73, 113)], dns: FULL_TUNNEL_DNS.to_vec() };
        let text = render_config_with(
            "PRIV",
            cfg.assigned_ip,
            "SERVERPUB",
            &cfg.psk,
            relay_local,
            &routing,
            cfg.server_endpoint,
        );
        assert!(text.contains("Address = 10.8.0.7/24\nMTU = 1358\nDNS = 1.1.1.1, 1.0.0.1\n"), "{}", text.as_str());
        assert!(text.contains("Endpoint = 127.0.0.1:50123"));
        let allowed: Vec<String> = text
            .lines()
            .find_map(|l| l.strip_prefix("AllowedIPs = "))
            .unwrap()
            .split(", ")
            .map(String::from)
            .collect();
        assert_eq!(covering(&allowed, Ipv4Addr::new(168, 144, 73, 113)), 0, "server/relay must bypass");
        assert_eq!(covering(&allowed, Ipv4Addr::new(10, 8, 0, 1)), 1, "the tunnel subnet still goes in");
        assert_eq!(covering(&allowed, Ipv4Addr::new(8, 8, 8, 8)), 1, "and so does everything else");
        assert_eq!(covering(&allowed, Ipv4Addr::new(127, 0, 0, 1)), 1, "the relay's loopback is not excluded");
    }

    #[test]
    fn a_full_tunnel_without_a_relay_still_excludes_the_wireguard_endpoint() {
        // No bypass list given: the WireGuard endpoint itself is still kept
        // out, or WireGuard's own UDP would be routed into the tunnel.
        let cfg = config(1);
        let routing = Routing::Full { bypass: vec![], dns: vec![] };
        let text = render_config_with(
            "PRIV",
            cfg.assigned_ip,
            "SERVERPUB",
            &cfg.psk,
            cfg.server_endpoint,
            &routing,
            cfg.server_endpoint,
        );
        assert!(!text.contains("DNS ="));
        let line = text.lines().find_map(|l| l.strip_prefix("AllowedIPs = ")).unwrap();
        let allowed: Vec<String> = line.split(", ").map(String::from).collect();
        assert_eq!(covering(&allowed, Ipv4Addr::new(168, 144, 73, 113)), 0);
    }

    #[test]
    fn with_routing_is_used_for_the_written_config() {
        let dir = temp_dir("full");
        let runner = FakeRunner::default();
        let t = tunnel(&dir, windows_tools(), &runner, None)
            .with_routing(Routing::Full { bypass: vec![], dns: FULL_TUNNEL_DNS.to_vec() });
        t.bring_up(&config(3)).unwrap();
        let text = std::fs::read_to_string(dir.join("qrypt0.conf")).unwrap();
        assert!(text.contains("DNS = 1.1.1.1"));
        assert!(!text.contains("AllowedIPs = 10.8.0.0/24"));
        t.tear_down().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_lifecycle_runs_the_right_commands_and_cleans_up() {
        let dir = temp_dir("win");
        let runner = FakeRunner::default();
        let relay: SocketAddr = "127.0.0.1:50123".parse().unwrap();
        let t = tunnel(&dir, windows_tools(), &runner, Some(relay));

        t.bring_up(&config(1)).unwrap();
        let conf = dir.join("qrypt0.conf");
        let text = std::fs::read_to_string(&conf).unwrap();
        assert!(text.contains("Endpoint = 127.0.0.1:50123"), "the relay replaces the UDP endpoint");

        t.rotate_psk(&Zeroizing::new([2u8; 32])).unwrap();
        assert_eq!(t.rotations(), 1);
        assert!(!dir.join("qrypt0.psk").exists(), "the PSK file is shredded after `wg set`");
        let psk2 = B64.encode([2u8; 32]);
        assert!(runner.seen_files.lock().unwrap().iter().any(|f| f.trim() == psk2), "wg set saw the new PSK");
        assert!(std::fs::read_to_string(&conf).unwrap().contains(&psk2), "the config follows the rekey");

        t.tear_down().unwrap();
        assert!(!conf.exists(), "no key material left on disk");

        let calls = runner.calls();
        let server = B64.encode([0x5a; 32]);
        let conf_s = conf.to_string_lossy();
        assert_eq!(calls[0], "sc.exe query WireGuardTunnel$qrypt0", "nothing left over, so no uninstall");
        assert_eq!(calls[1], format!("wireguard.exe /installtunnelservice {conf_s}"));
        assert_eq!(calls[2], "wg.exe show qrypt0");
        assert_eq!(calls[3], "sc.exe config WireGuardTunnel$qrypt0 start= demand", "not after a restart");
        assert!(calls[4].starts_with(&format!("wg.exe set qrypt0 peer {server} preshared-key ")));
        assert_eq!(calls[5], "wireguard.exe /uninstalltunnelservice qrypt0");
        assert_eq!(calls[6], "sc.exe query WireGuardTunnel$qrypt0", "teardown waits for the service to go");
        assert_eq!(calls.len(), 7);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Member 2's reboot test (2026-11-30): reinstalling right after an
    /// uninstall hit "Tunnel already installed and running", because the
    /// old service was still being removed. Reconfiguring must wait for it
    /// and end with the tunnel installed.
    #[test]
    fn reconfiguring_waits_for_the_old_service_to_go() {
        let dir = temp_dir("race");
        let runner = FakeRunner { linger: 3, ..FakeRunner::default() };
        let t = tunnel(&dir, windows_tools(), &runner, None);
        t.bring_up(&config(1)).unwrap();
        t.bring_up(&config(2)).expect("second bring_up survives the lingering service");
        assert!(runner.service.lock().unwrap().0, "the tunnel service is installed at the end");
        assert!(t.status().unwrap().up);
        let installs = runner.calls().iter().filter(|c| c.contains("/installtunnelservice")).count();
        assert_eq!(installs, 2, "no failed install attempt in between");

        // A stray service from a crash that is still being removed: the
        // first bring_up waits it out instead of failing.
        let dir2 = temp_dir("race2");
        let stray = FakeRunner { linger: 2, ..FakeRunner::default() };
        *stray.service.lock().unwrap() = (false, 2);
        let t2 = tunnel(&dir2, windows_tools(), &stray, None);
        t2.bring_up(&config(1)).expect("installs once the stray service is gone");
        assert!(stray.service.lock().unwrap().0);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn unix_uses_wg_quick() {
        let dir = temp_dir("unix");
        let runner = FakeRunner::default();
        let tools = Tools::Unix { wg_quick: PathBuf::from("wg-quick"), wg: PathBuf::from("wg") };
        let t = tunnel(&dir, tools, &runner, None);
        t.bring_up(&config(1)).unwrap();
        assert!(std::fs::read_to_string(dir.join("qrypt0.conf")).unwrap().contains("Endpoint = 168.144.73.113:51820"));
        t.tear_down().unwrap();
        let conf_s = dir.join("qrypt0.conf").to_string_lossy().into_owned();
        assert_eq!(
            runner.calls(),
            [format!("wg-quick down {conf_s}"), format!("wg-quick up {conf_s}"), format!("wg-quick down {conf_s}")]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// macOS (Week 12): the same four operations, as helper requests, with
    /// the config and PSK files in place while the helper reads them.
    #[test]
    fn mac_sends_up_set_show_down_to_the_helper() {
        let dir = temp_dir("mac");
        let runner = FakeRunner::default();
        let tools = Tools::Mac { helper: PathBuf::from("qrypt-helper") };
        let t = tunnel(&dir, tools, &runner, Some("127.0.0.1:50123".parse().unwrap()));
        t.bring_up(&config(1)).unwrap();
        t.rotate_psk(&Zeroizing::new([2u8; 32])).unwrap();
        assert!(t.status().unwrap().up);
        t.tear_down().unwrap();

        let conf_s = dir.join("qrypt0.conf").to_string_lossy().into_owned();
        let calls = runner.calls();
        let server = B64.encode([0x5a; 32]);
        assert_eq!(calls[0], format!("qrypt-helper up {conf_s}"));
        assert!(calls[1].starts_with(&format!("qrypt-helper set qrypt0 peer {server} preshared-key ")));
        assert_eq!(calls[2], "qrypt-helper show qrypt0 latest-handshakes");
        assert_eq!(calls[3], "qrypt-helper down");
        assert_eq!(calls.len(), 4);
        let seen = runner.seen_files.lock().unwrap().clone();
        assert!(seen[0].contains("Endpoint = 127.0.0.1:50123"), "the helper got the config");
        assert_eq!(seen[1].trim(), B64.encode([2u8; 32]), "and the new PSK");
        assert!(!dir.join("qrypt0.conf").exists() && !dir.join("qrypt0.psk").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_rights_are_reported_as_not_permitted_and_leave_nothing_behind() {
        let dir = temp_dir("deny");
        let runner = FakeRunner { deny: true, ..FakeRunner::default() };
        let t = tunnel(&dir, windows_tools(), &runner, None);
        let err = t.bring_up(&config(1)).unwrap_err();
        assert!(matches!(err, TunnelError::NotPermitted(_)), "{err}");
        assert!(err.to_string().contains("administrator"));
        assert!(!dir.join("qrypt0.conf").exists());
        assert!(!t.status().unwrap().up);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Live finding (2026-11-30): the service installed but the interface
    /// never appeared. The error must carry what `wg show` said, and the
    /// half-installed service must be removed.
    #[test]
    fn an_interface_that_never_appears_is_uninstalled() {
        #[derive(Clone, Default)]
        struct NoInterface(Arc<Mutex<Vec<String>>>);
        impl Runner for NoInterface {
            fn run(&self, _: &Path, args: &[String]) -> io::Result<CmdOutput> {
                self.0.lock().unwrap().push(args.join(" "));
                // No interface ever appears, and `sc query` finds no service.
                let missing = args.first().is_some_and(|a| a == "show" || a == "query");
                Ok(CmdOutput {
                    success: !missing,
                    stdout: String::new(),
                    stderr: if missing { "Unable to access interface: not found".into() } else { String::new() },
                })
            }
        }
        let dir = temp_dir("noif");
        let runner = NoInterface::default();
        let t = WgTunnel::new(dir.clone(), Zeroizing::new("K".into()), None, windows_tools(), Box::new(runner.clone()));
        let err = t.bring_up(&config(1)).unwrap_err().to_string();
        assert!(err.contains("Unable to access interface"), "{err}");
        let calls = runner.0.lock().unwrap().clone();
        let last_show = calls.iter().rposition(|c| c.starts_with("show")).unwrap();
        assert!(
            calls[last_show..].iter().any(|c| c == "/uninstalltunnelservice qrypt0"),
            "the half-installed service is removed: {calls:?}"
        );
        assert!(!dir.join("qrypt0.conf").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_wireguard_install_says_where_to_get_it() {
        struct Missing;
        impl Runner for Missing {
            fn run(&self, _: &Path, _: &[String]) -> io::Result<CmdOutput> {
                Err(io::Error::from(io::ErrorKind::NotFound))
            }
        }
        let dir = temp_dir("missing");
        let t = WgTunnel::new(dir.clone(), Zeroizing::new("K".into()), None, windows_tools(), Box::new(Missing));
        let err = t.bring_up(&config(1)).unwrap_err();
        assert!(matches!(err, TunnelError::InterfaceUnavailable(_)));
        assert!(err.to_string().contains("wireguard.com/install"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_reports_the_handshake_age() {
        let dir = temp_dir("status");
        let runner = FakeRunner::default();
        let t = tunnel(&dir, windows_tools(), &runner, None);
        assert!(!t.status().unwrap().up);

        t.bring_up(&config(1)).unwrap();
        let server = B64.encode([0x5a; 32]);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        *runner.handshake_line.lock().unwrap() = format!("{server}\t{}\n", now - 90);
        let s = t.status().unwrap();
        assert!(s.up);
        assert_eq!(s.assigned_ip, Some(Ipv4Addr::new(10, 8, 0, 7)));
        let age = s.last_handshake_age.unwrap().as_secs();
        assert!((89..=92).contains(&age), "age {age}");

        // Never handshaked: the age counts from bring-up.
        *runner.handshake_line.lock().unwrap() = format!("{server}\t0\n");
        assert!(t.status().unwrap().last_handshake_age.unwrap() < Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The block is in force before the old interface is touched, and the
    /// tunnel is allowed only once it exists. Tear-down never lifts it.
    #[test]
    fn the_kill_switch_brackets_every_interface_change() {
        struct Shared(Arc<Mutex<Vec<String>>>);
        impl Firewall for Shared {
            fn apply(&self, r: &Rules) -> Result<(), String> {
                self.0.lock().unwrap().push(format!("block tunnel={:?} servers={}", r.tunnel, r.servers.len()));
                Ok(())
            }
            fn release(&self) -> Result<(), String> {
                self.0.lock().unwrap().push("release".into());
                Ok(())
            }
            fn engaged(&self) -> Result<bool, String> {
                Ok(true)
            }
        }
        struct Logged(FakeRunner, Arc<Mutex<Vec<String>>>);
        impl Runner for Logged {
            fn run(&self, program: &Path, args: &[String]) -> io::Result<CmdOutput> {
                if args[0].starts_with('/') {
                    self.1.lock().unwrap().push(args[0].clone());
                }
                self.0.run(program, args)
            }
        }
        let dir = temp_dir("guard");
        let log = Arc::new(Mutex::new(Vec::new()));
        let runner = Box::new(Logged(FakeRunner::default(), log.clone()));
        let t = WgTunnel::new(dir.clone(), Zeroizing::new("K".into()), None, windows_tools(), runner)
            .with_firewall(Arc::new(Shared(log.clone())), Rules::default());
        t.bring_up(&config(1)).unwrap();
        t.bring_up(&config(2)).unwrap();
        t.tear_down().unwrap();
        let (off, on) = ("block tunnel=None servers=1", "block tunnel=Some(\"qrypt0\") servers=1");
        assert_eq!(
            *log.lock().unwrap(),
            [
                off, "/installtunnelservice", on,
                off, "/uninstalltunnelservice", "/installtunnelservice", on,
                "/uninstalltunnelservice",
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Windows gave the interface a new identity behind the same name: the
    /// next status check allows the new one, and only then.
    #[test]
    fn the_kill_switch_follows_a_recreated_interface() {
        struct Ids(Arc<Mutex<(u64, u32)>>);
        impl Firewall for Ids {
            fn apply(&self, r: &Rules) -> Result<(), String> {
                self.0.lock().unwrap().1 += u32::from(r.tunnel.is_some());
                Ok(())
            }
            fn release(&self) -> Result<(), String> {
                Ok(())
            }
            fn engaged(&self) -> Result<bool, String> {
                Ok(true)
            }
            fn interface_id(&self, _: &str) -> Option<u64> {
                Some(self.0.lock().unwrap().0)
            }
        }
        let dir = temp_dir("ids");
        let seen = Arc::new(Mutex::new((7, 0)));
        let t = tunnel(&dir, windows_tools(), &FakeRunner::default(), None)
            .with_firewall(Arc::new(Ids(seen.clone())), Rules::default());
        t.bring_up(&config(1)).unwrap();
        t.status().unwrap();
        assert_eq!(seen.lock().unwrap().1, 1, "nothing changed, nothing reapplied");
        seen.lock().unwrap().0 = 8;
        t.status().unwrap();
        t.status().unwrap();
        assert_eq!(seen.lock().unwrap().1, 2, "reapplied once for the new interface");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The tunnel service died under us: the session must see a tunnel that
    /// is down, or it never recovers.
    #[test]
    fn a_vanished_interface_reads_as_down() {
        #[derive(Clone, Default)]
        struct Vanishing(FakeRunner, Arc<Mutex<bool>>);
        impl Runner for Vanishing {
            fn run(&self, program: &Path, args: &[String]) -> io::Result<CmdOutput> {
                if *self.1.lock().unwrap() && args[0] == "show" {
                    let stderr = "Unable to access interface: No such file or directory".into();
                    return Ok(CmdOutput { success: false, stdout: String::new(), stderr });
                }
                self.0.run(program, args)
            }
        }
        let dir = temp_dir("vanish");
        let runner = Vanishing::default();
        let t = WgTunnel::new(dir.clone(), Zeroizing::new("K".into()), None, windows_tools(), Box::new(runner.clone()));
        t.bring_up(&config(1)).unwrap();
        assert!(t.status().unwrap().up);
        *runner.1.lock().unwrap() = true;
        assert!(!t.status().unwrap().up);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A replacement that appears and then stops is installed again, rather
    /// than reported as a working tunnel.
    #[test]
    fn a_replacement_that_dies_at_once_is_installed_again() {
        #[derive(Clone, Default)]
        struct Flaky(FakeRunner, Arc<Mutex<(u32, u32)>>);
        impl Runner for Flaky {
            fn run(&self, program: &Path, args: &[String]) -> io::Result<CmdOutput> {
                let mut n = self.1.lock().unwrap();
                match args[0].as_str() {
                    "/installtunnelservice" => *n = (n.0 + 1, 0),
                    "show" => n.1 += 1,
                    _ => {}
                }
                // The second install answers twice, then is gone.
                if args[0] == "show" && n.0 == 2 && n.1 > 2 {
                    let stderr = "Unable to access interface: No such file or directory".into();
                    return Ok(CmdOutput { success: false, stdout: String::new(), stderr });
                }
                drop(n);
                self.0.run(program, args)
            }
        }
        let dir = temp_dir("flaky");
        let runner = Flaky::default();
        let t = WgTunnel::new(dir.clone(), Zeroizing::new("K".into()), None, windows_tools(), Box::new(runner.clone()));
        t.bring_up(&config(1)).unwrap();
        t.bring_up(&config(2)).unwrap();
        assert_eq!(runner.1.lock().unwrap().0, 3);
        assert!(t.status().unwrap().up);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn latest_handshake_parsing() {
        assert_eq!(latest_handshake("AAA=\t1700000000\nBBB=\t5\n", "BBB="), Some(Duration::from_secs(5)));
        assert_eq!(latest_handshake("AAA=\t0\n", "AAA="), None);
        assert_eq!(latest_handshake("", "AAA="), None);
        assert_eq!(latest_handshake("garbage", "AAA="), None);
    }
}
