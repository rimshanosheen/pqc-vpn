//! Desktop's real `vpn_core::state::DeviceState` — plan Week 5, the Rust
//! equivalent of `client/rl_agent/state_observer.py`.
//!
//! Reads live CPU, RAM, and network numbers via the `sysinfo` crate, and
//! latency via a single ICMP `ping` (the same technique
//! `state_observer.py::_latency` uses — sysinfo doesn't do reachability
//! probes, and a raw-socket ping needs elevated privileges on both Windows
//! and Linux, which a plain `ping` invocation does not).
//!
//! This is the only place in the `desktop` crate allowed to touch `sysinfo`
//! or shell out to `ping` — `core` never does, by the trait boundary
//! `core/README.md` documents.

use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sysinfo::{Networks, System};
use vpn_core::state::{ConnectionType, DeviceState};

/// Host pinged for the latency reading. Same default as
/// `state_observer.py::StateObserver.__init__`.
const DEFAULT_PING_TARGET: &str = "1.1.1.1";

/// `sysinfo::System`/`Networks` need `&mut self` to refresh, but
/// [`DeviceState`] hands out `&self` — real device access can be called
/// from any Tauri command thread. The `Mutex`es make that legal without
/// pushing interior mutability into `core`.
pub struct SysinfoDeviceState {
    system: Mutex<System>,
    networks: Mutex<Networks>,
    last_network_sample: Mutex<Instant>,
    ping_target: String,
}

impl SysinfoDeviceState {
    /// Creates a device state reader that pings [`DEFAULT_PING_TARGET`].
    pub fn new() -> Self {
        Self::with_ping_target(DEFAULT_PING_TARGET.to_string())
    }

    /// Creates a device state reader pinging a specific host — used by
    /// tests so they don't depend on real internet access.
    pub fn with_ping_target(ping_target: String) -> Self {
        Self {
            system: Mutex::new(System::new()),
            networks: Mutex::new(Networks::new_with_refreshed_list()),
            last_network_sample: Mutex::new(Instant::now()),
            ping_target,
        }
    }
}

impl Default for SysinfoDeviceState {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceState for SysinfoDeviceState {
    fn cpu_load(&self) -> f32 {
        let mut system = self.system.lock().expect("sysinfo System mutex poisoned");

        // sysinfo needs two refreshes at least MINIMUM_CPU_UPDATE_INTERVAL
        // apart to report a real (non-zero) usage figure - mirrors
        // `psutil.cpu_percent(interval=0.1)`'s blocking sample window.
        system.refresh_cpu_usage();
        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
        system.refresh_cpu_usage();

        (system.global_cpu_usage() / 100.0).clamp(0.0, 1.0)
    }

    fn ram_available_fraction(&self) -> f32 {
        let mut system = self.system.lock().expect("sysinfo System mutex poisoned");

        system.refresh_memory();

        let total = system.total_memory();

        if total == 0 {
            // No reading possible - degrade to the conservative "no RAM
            // free" reading rather than dividing by zero, matching
            // state_observer.py's "never raise, degrade instead" rule.
            return 0.0;
        }

        (system.available_memory() as f32 / total as f32).clamp(0.0, 1.0)
    }

    fn latency(&self) -> Option<Duration> {
        ping_once(&self.ping_target)
    }

    fn upload_rate_bytes_per_sec(&self) -> f64 {
        let mut networks = self
            .networks
            .lock()
            .expect("sysinfo Networks mutex poisoned");
        let mut last_sample = self
            .last_network_sample
            .lock()
            .expect("last-sample mutex poisoned");

        networks.refresh(true);

        // `transmitted()` is bytes sent since the *previous* refresh, so the
        // elapsed time to divide by is the time since we last called this
        // function - not something sysinfo tracks for us.
        let elapsed = last_sample.elapsed().as_secs_f64().max(1e-6);
        *last_sample = Instant::now();

        let bytes_sent: u64 = networks.values().map(|data| data.transmitted()).sum();

        bytes_sent as f64 / elapsed
    }

    fn connection_type(&self) -> ConnectionType {
        let networks = self
            .networks
            .lock()
            .expect("sysinfo Networks mutex poisoned");

        let interfaces: Vec<(&str, u64)> = networks
            .iter()
            .map(|(name, data)| {
                (name.as_str(), data.total_received() + data.total_transmitted())
            })
            .collect();

        classify_connection_type(&interfaces)
    }
}

/// Runs a single ICMP ping against `target`, `None` if unreachable or the
/// `ping` binary itself is unavailable — mirrors
/// `state_observer.py::_latency`'s fallback exactly. Kept OS-specific only
/// in its argument list; Windows support is explicitly out of scope beyond
/// this (`RL-PQC-VPN_3-Month-Delivery-Plan.pdf` §8), but this crate builds
/// and is developed on Windows, so both branches exist.
fn ping_once(target: &str) -> Option<Duration> {
    let start = Instant::now();

    let output = if cfg!(target_os = "windows") {
        Command::new("ping")
            .args(["-n", "1", "-w", "1000", target])
            .output()
    } else {
        Command::new("ping")
            .args(["-c", "1", "-W", "1", target])
            .output()
    };

    match output {
        Ok(result) if result.status.success() => Some(start.elapsed()),
        _ => None,
    }
}

/// Best-effort classification from `(interface name, total bytes)` pairs,
/// adapted to the collapsed `ConnectionType` (core treats Wi-Fi and
/// "unknown" as the same score, so both map to
/// [`ConnectionType::WifiOrUnknown`]).
///
/// The name patterns follow `state_observer.py::_connection_type`, with
/// two fixes for Windows found in Member 2's live runs:
/// - Names are compared with punctuation and spaces removed, so Windows'
///   `Wi-Fi` matches `wifi` (before, it matched nothing and only fell
///   through to the default).
/// - Instead of "any interface name matches", the **busiest** recognised,
///   non-virtual interface decides. `sysinfo` has no "is up" flag, and
///   Windows lists idle adapters such as VirtualBox's host-only
///   `Ethernet 2` or WSL's `vEthernet (WSL)`. Under the old rule those made
///   a Wi-Fi laptop "wired".
///
/// When traffic ties (for example, no traffic yet), the Python check order
/// decides: Wi-Fi, then wired, then cellular. With nothing recognised the
/// answer is `WifiOrUnknown`, as before.
fn classify_connection_type(interfaces: &[(&str, u64)]) -> ConnectionType {
    interfaces
        .iter()
        .filter(|(name, _)| !is_virtual_interface(name))
        .filter_map(|(name, bytes)| interface_kind(name).map(|kind| (kind, *bytes)))
        .max_by_key(|&(kind, bytes)| (bytes, tie_priority(kind)))
        .map_or(ConnectionType::WifiOrUnknown, |(kind, _)| kind)
}

fn tie_priority(kind: ConnectionType) -> u8 {
    match kind {
        ConnectionType::WifiOrUnknown => 2,
        ConnectionType::Wired => 1,
        ConnectionType::Cellular => 0,
    }
}

/// The physical medium a name suggests, or `None` if it doesn't say.
fn interface_kind(name: &str) -> Option<ConnectionType> {
    let n: String = name
        .to_lowercase()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();

    if n.starts_with("wl") || n.contains("wifi") || n.contains("wlan") || n.contains("wireless") {
        Some(ConnectionType::WifiOrUnknown)
    } else if n.contains("cellular") || n.contains("wwan") || n.contains("mobilebroadband") {
        Some(ConnectionType::Cellular)
    } else if n.starts_with("en") || n.starts_with("eth") {
        Some(ConnectionType::Wired)
    } else {
        None
    }
}

/// Adapters that never carry the uplink: hypervisor/container bridges,
/// loopback, Bluetooth PAN, VPN tunnels (including our own `qrypt0`), and
/// Windows' WAN miniports and transition pseudo-interfaces.
fn is_virtual_interface(name: &str) -> bool {
    const CONTAINS: &[&str] = &[
        "vethernet", "virtualbox", "vbox", "vmware", "vmnet", "hyper-v", "wsl", "docker",
        "virbr", "loopback", "bluetooth", "tailscale", "zerotier", "wireguard", "qrypt",
        "kernel debug", "miniport", "teredo", "isatap", "6to4", "pseudo",
    ];
    const STARTS: &[&str] = &["veth", "br-", "tun", "tap", "utun", "local area connection*"];

    let n = name.to_lowercase();
    // `lo`, `lo0`, ... (Linux/macOS loopback), but not e.g. `local ...`
    let loopback = n.strip_prefix("lo").is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit()));
    loopback
        || CONTAINS.iter().any(|p| n.contains(p))
        || STARTS.iter().any(|p| n.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::{classify_connection_type, ping_once};

    use super::{interface_kind, is_virtual_interface, ConnectionType};

    /// Names only, no traffic: the tie-break order decides.
    fn idle(names: &[&'static str]) -> Vec<(&'static str, u64)> {
        names.iter().map(|n| (*n, 0)).collect()
    }

    #[test]
    fn wifi_interface_name_is_detected() {
        for name in ["wlan0", "wlp2s0", "Wi-Fi", "Wi-Fi 2", "WiFi", "Wireless Network Connection"] {
            assert_eq!(interface_kind(name), Some(ConnectionType::WifiOrUnknown), "{name}");
        }
        assert_eq!(classify_connection_type(&idle(&["Wi-Fi"])), ConnectionType::WifiOrUnknown);
    }

    #[test]
    fn wired_interface_name_is_detected() {
        for name in ["eth0", "enp0s31f6", "en0", "Ethernet", "Ethernet 2"] {
            assert_eq!(interface_kind(name), Some(ConnectionType::Wired), "{name}");
        }
        assert_eq!(classify_connection_type(&idle(&["Ethernet"])), ConnectionType::Wired);
    }

    #[test]
    fn cellular_interface_name_is_detected() {
        assert_eq!(classify_connection_type(&idle(&["wwan0"])), ConnectionType::Cellular);
        assert_eq!(
            classify_connection_type(&idle(&["Cellular"])),
            ConnectionType::Cellular
        );
    }

    #[test]
    fn wifi_takes_priority_over_wired_when_traffic_ties() {
        // Matches state_observer.py's check order: Wi-Fi is checked first.
        assert_eq!(
            classify_connection_type(&idle(&["eth0", "wlan0"])),
            ConnectionType::WifiOrUnknown
        );
    }

    #[test]
    fn a_wifi_laptop_with_hypervisor_adapters_is_not_wired() {
        // Member 2's report: VirtualBox/WSL adapters named "...Ethernet..."
        // made every such Windows laptop read CONN_TYPE = 0.00 on Wi-Fi.
        let laptop = [
            ("Wi-Fi", 900_000_000),
            ("Ethernet 2", 40_000), // VirtualBox host-only, by its default name
            ("vEthernet (WSL)", 2_000_000),
            ("VirtualBox Host-Only Network", 30_000),
            ("Ethernet (Kernel Debugger)", 0),
            ("Bluetooth Network Connection", 0),
            ("Local Area Connection* 1", 0),
            ("qrypt0", 5_000_000),
        ];
        assert_eq!(classify_connection_type(&laptop), ConnectionType::WifiOrUnknown);
    }

    #[test]
    fn the_busiest_real_interface_decides() {
        // A docked laptop: Wi-Fi associated but idle, the cable carries traffic.
        assert_eq!(
            classify_connection_type(&[("Wi-Fi", 3_000), ("Ethernet", 800_000_000)]),
            ConnectionType::Wired
        );
        assert_eq!(
            classify_connection_type(&[("eth0", 10), ("wwan0", 50_000)]),
            ConnectionType::Cellular
        );
    }

    #[test]
    fn virtual_and_tunnel_adapters_are_ignored() {
        for name in [
            "lo", "lo0", "docker0", "veth12ab", "br-3f2a", "virbr0", "vEthernet (WSL)",
            "vEthernet (Default Switch)", "VMware Network Adapter VMnet8", "tun0", "utun3",
            "qrypt0", "Teredo Tunneling Pseudo-Interface", "Local Area Connection* 8",
        ] {
            assert!(is_virtual_interface(name), "{name}");
        }
        for name in ["Wi-Fi", "Ethernet", "eth0", "wlan0", "Local Area Connection"] {
            assert!(!is_virtual_interface(name), "{name}");
        }
    }

    #[test]
    fn unrecognized_or_empty_interface_list_defaults_to_wifi_or_unknown() {
        assert_eq!(
            classify_connection_type(&idle(&["lo", "docker0"])),
            ConnectionType::WifiOrUnknown
        );
        assert_eq!(classify_connection_type(&[]), ConnectionType::WifiOrUnknown);
        // Only virtual "Ethernet"s present: still not wired.
        assert_eq!(
            classify_connection_type(&[("vEthernet (WSL)", 1_000_000)]),
            ConnectionType::WifiOrUnknown
        );
    }

    #[test]
    fn unreachable_host_returns_none_not_an_error() {
        // A reserved, non-routable TEST-NET-1 address (RFC 5737) - always
        // unreachable, no real network dependency, no flakiness from an
        // actual host being temporarily down.
        assert_eq!(ping_once("192.0.2.1"), None);
    }
}
