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

        let counted = counted_interfaces(networks.keys().map(String::as_str));
        let bytes_sent: u64 = networks
            .iter()
            .filter(|(name, _)| counted.contains(*name))
            .map(|(_, data)| data.transmitted())
            .sum();

        bytes_sent as f64 / elapsed
    }

    fn connection_type(&self) -> ConnectionType {
        let networks = self
            .networks
            .lock()
            .expect("sysinfo Networks mutex poisoned");

        let mut os = adapter_info();
        let interfaces: Vec<Iface> = networks
            .iter()
            .map(|(name, data)| Iface {
                name: name.clone(),
                bytes: data.total_received() + data.total_transmitted(),
                os: os.remove(name),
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
        let mut cmd = Command::new("ping");
        cmd.args(["-n", "1", "-w", "1000", target]);
        // The installed app has no console, so each probe would flash a
        // ping.exe window every 5 s (Member 2, Week 12). Same flag as
        // wg_tunnel::SystemRunner.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        cmd.output()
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

/// One network interface as the classifier sees it.
#[derive(Debug, Clone, Default)]
struct Iface {
    /// `sysinfo`'s name; on Windows, the adapter's friendly name (`Wi-Fi`).
    name: String,
    /// Total bytes received + sent; the busiest real interface decides.
    bytes: u64,
    /// What the OS says about the adapter, where it says anything
    /// (Windows only; `None` elsewhere).
    os: Option<AdapterInfo>,
}

/// From Windows' `GetAdaptersAddresses`.
#[derive(Debug, Clone, Default)]
struct AdapterInfo {
    /// The driver's description, e.g. `VirtualBox Host-Only Ethernet Adapter`.
    description: String,
    /// IANA ifType: 6 Ethernet, 71 IEEE 802.11, 243/244 WWAN, 24 loopback,
    /// 131 tunnel.
    if_type: u32,
    up: bool,
}

const IF_TYPE_ETHERNET: u32 = 6;
const IF_TYPE_IEEE80211: u32 = 71;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_TYPE_TUNNEL: u32 = 131;
const IF_TYPE_WWANPP: u32 = 243;
const IF_TYPE_WWANPP2: u32 = 244;

/// Best-effort classification, adapted to the collapsed `ConnectionType`
/// (core treats Wi-Fi and "unknown" as the same score, so both map to
/// [`ConnectionType::WifiOrUnknown`]).
///
/// The name patterns follow `state_observer.py::_connection_type`, with
/// fixes for Windows found in Member 2's live runs:
/// - Names are compared with punctuation and spaces removed, so Windows'
///   `Wi-Fi` matches `wifi` (before, it matched nothing and only fell
///   through to the default).
/// - Instead of "any interface name matches", the **busiest** recognised,
///   non-virtual interface decides. Under the old rule, idle adapters such
///   as VirtualBox's host-only `Ethernet 2` or WSL's `vEthernet (WSL)` made
///   a Wi-Fi laptop "wired".
/// - Where Windows says more than the name, that wins. A down adapter is
///   skipped. An adapter is virtual if its *description* says so (a
///   VirtualBox adapter can be named plain `Ethernet`), and its type comes
///   from the interface type (802.11 = Wi-Fi, WWAN = cellular) before the
///   name.
///
/// When traffic ties (for example, no traffic yet), the Python check order
/// decides: Wi-Fi, then wired, then cellular. With nothing recognised the
/// answer is `WifiOrUnknown`, as before.
fn classify_connection_type(interfaces: &[Iface]) -> ConnectionType {
    interfaces
        .iter()
        .filter(|i| i.os.as_ref().is_none_or(|os| os.up))
        .filter(|i| !is_virtual(i))
        .filter_map(|i| kind_of(i).map(|kind| (kind, i.bytes)))
        .max_by_key(|&(kind, bytes)| (bytes, tie_priority(kind)))
        .map_or(ConnectionType::WifiOrUnknown, |(kind, _)| kind)
}

/// The interfaces whose byte counters add up to what this machine really
/// sent and received: the physical ones. With the tunnel up, one byte also
/// crosses the WireGuard adapter and, through the relay, loopback. Windows
/// was already right: `sysinfo` skips adapters with no hardware address
/// there (measured on a full tunnel, Week 13). macOS and Linux list both.
///
/// If nothing looks physical (an unusual VM), every interface except
/// loopback and the tunnel counts, rather than reading zero.
pub(crate) fn counted_interfaces<'a>(names: impl Iterator<Item = &'a str>) -> std::collections::HashSet<String> {
    let mut os = adapter_info();
    let all: Vec<Iface> =
        names.map(|n| Iface { name: n.to_string(), bytes: 0, os: os.remove(n) }).collect();
    pick_counted(&all)
}

fn pick_counted(all: &[Iface]) -> std::collections::HashSet<String> {
    let physical: std::collections::HashSet<String> =
        all.iter().filter(|i| !is_virtual(i)).map(|i| i.name.clone()).collect();
    if !physical.is_empty() {
        return physical;
    }
    all.iter()
        .filter(|i| {
            let n = i.name.to_lowercase();
            let loopback = n == "lo" || n == "lo0" || n.contains("loopback");
            let tunnel = n == crate::wg_tunnel::TUNNEL_NAME || n.starts_with("utun") || n.starts_with("wg");
            !loopback && !tunnel
        })
        .map(|i| i.name.clone())
        .collect()
}

fn is_virtual(i: &Iface) -> bool {
    is_virtual_interface(&i.name)
        || i.os.as_ref().is_some_and(|os| {
            matches!(os.if_type, IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL)
                || is_virtual_description(&os.description)
        })
}

fn kind_of(i: &Iface) -> Option<ConnectionType> {
    let by_type = i.os.as_ref().and_then(|os| match os.if_type {
        IF_TYPE_IEEE80211 => Some(ConnectionType::WifiOrUnknown),
        IF_TYPE_WWANPP | IF_TYPE_WWANPP2 => Some(ConnectionType::Cellular),
        _ => None,
    });
    by_type.or_else(|| interface_kind(&i.name)).or_else(|| {
        let os = i.os.as_ref()?;
        interface_kind(&os.description)
            .or((os.if_type == IF_TYPE_ETHERNET).then_some(ConnectionType::Wired))
    })
}

/// Adapter descriptions of virtual NICs. Physical adapters' descriptions
/// name the chip ("Intel(R) Wi-Fi 6 AX201", "Realtek PCIe GbE Family
/// Controller"); virtual ones say what they are.
fn is_virtual_description(description: &str) -> bool {
    const CONTAINS: &[&str] =
        &["virtual", "host-only", "tap-windows", "wintun", "npcap", "loopback", "vpn"];
    let d = description.to_lowercase();
    is_virtual_interface(description) || CONTAINS.iter().any(|p| d.contains(p))
}

/// Friendly name → adapter facts, from `GetAdaptersAddresses`.
#[cfg(windows)]
fn adapter_info() -> std::collections::HashMap<String, AdapterInfo> {
    use std::collections::HashMap;
    use windows_sys::core::PWSTR;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    /// SAFETY: `p` is null or a NUL-terminated UTF-16 string that outlives
    /// the call (it points into the adapter buffer).
    unsafe fn wide(p: PWSTR) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut len = 0;
        while unsafe { *p.add(len) } != 0 {
            len += 1;
        }
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
    }

    let flags = GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 16 * 1024;
    for _ in 0..3 {
        // u64-aligned, as the list is read as C structs.
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let first = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `first` points to `size` writable bytes.
        let rc = unsafe {
            GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, std::ptr::null(), first, &mut size)
        };
        if rc == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if rc != NO_ERROR {
            return HashMap::new();
        }
        let mut out = HashMap::new();
        let mut p = first;
        while !p.is_null() {
            // SAFETY: a linked list inside `buf`, which is still alive.
            let a = unsafe { &*p };
            let info = AdapterInfo {
                description: unsafe { wide(a.Description) },
                if_type: a.IfType,
                up: a.OperStatus == IfOperStatusUp,
            };
            out.insert(unsafe { wide(a.FriendlyName) }, info);
            p = a.Next;
        }
        return out;
    }
    HashMap::new()
}

/// Device name → adapter facts on macOS, from `networksetup
/// -listallhardwareports`.
///
/// A Mac's Wi-Fi is `en0`, which the name rule alone reads as wired (`en*`),
/// so every Mac on Wi-Fi reported CONN_TYPE = 0.0 (wired). The hardware
/// port names the medium ("Wi-Fi",
/// "Thunderbolt Ethernet", "iPhone USB"). The list only changes when an
/// adapter is added, and an adapter added later still falls back to the name
/// rule, so it is read once per process rather than every 5 s tick.
#[cfg(target_os = "macos")]
fn adapter_info() -> std::collections::HashMap<String, AdapterInfo> {
    use std::collections::HashMap;
    use std::sync::OnceLock;

    static PORTS: OnceLock<HashMap<String, AdapterInfo>> = OnceLock::new();
    PORTS
        .get_or_init(|| {
            Command::new("networksetup")
                .arg("-listallhardwareports")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| parse_hardware_ports(&String::from_utf8_lossy(&o.stdout)))
                .unwrap_or_default()
        })
        .clone()
}

#[cfg(not(any(windows, target_os = "macos")))]
fn adapter_info() -> std::collections::HashMap<String, AdapterInfo> {
    std::collections::HashMap::new()
}

/// Parses `networksetup -listallhardwareports` output: blocks of
/// `Hardware Port: Wi-Fi` / `Device: en0` / `Ethernet Address: ...`.
/// `up` is not in the listing; the busiest interface decides anyway.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_hardware_ports(text: &str) -> std::collections::HashMap<String, AdapterInfo> {
    let mut out = std::collections::HashMap::new();
    let mut port: Option<String> = None;
    for line in text.lines() {
        if let Some(p) = line.strip_prefix("Hardware Port:") {
            port = Some(p.trim().to_string());
        } else if let Some(d) = line.strip_prefix("Device:") {
            let device = d.trim();
            if let (Some(p), false) = (port.take(), device.is_empty()) {
                out.insert(
                    device.to_string(),
                    AdapterInfo { if_type: mac_port_type(&p), description: p, up: true },
                );
            }
        }
    }
    out
}

/// The IANA ifType a macOS hardware port name implies (0 = says nothing,
/// e.g. "Thunderbolt Bridge").
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn mac_port_type(port: &str) -> u32 {
    let p = port.to_lowercase();
    if p.contains("wi-fi") || p.contains("wifi") || p.contains("airport") {
        IF_TYPE_IEEE80211
    } else if ["iphone", "ipad", "cellular", "wwan"].iter().any(|k| p.contains(k)) {
        IF_TYPE_WWANPP
    } else if ["ethernet", "lan", "thunderbolt"].iter().any(|k| p.contains(k)) && !p.contains("bridge") {
        IF_TYPE_ETHERNET
    } else {
        0
    }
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
    const STARTS: &[&str] = &["veth", "br-", "bridge", "vmenet", "tun", "tap", "utun", "local area connection*"];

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

    use super::{
        interface_kind, is_virtual_interface, AdapterInfo, ConnectionType, Iface, IF_TYPE_ETHERNET,
        IF_TYPE_IEEE80211, IF_TYPE_WWANPP,
    };

    /// `(name, bytes)` pairs with nothing known from the OS (as on Linux).
    fn ifs(list: &[(&str, u64)]) -> Vec<Iface> {
        list.iter()
            .map(|(name, bytes)| Iface { name: (*name).into(), bytes: *bytes, os: None })
            .collect()
    }

    fn counted(list: &[Iface]) -> Vec<String> {
        let mut v: Vec<String> = super::pick_counted(list).into_iter().collect();
        v.sort();
        v
    }

    /// A byte sent through the tunnel crosses three interfaces; only the
    /// physical one may be counted.
    #[test]
    fn the_tunnel_and_loopback_are_not_counted_as_traffic() {
        assert_eq!(counted(&idle(&["lo", "eth0", "qrypt0"])), ["eth0"]);
        assert_eq!(counted(&idle(&["lo0", "en0", "utun4", "bridge100", "vmenet0"])), ["en0"]);
        let windows = [
            win("Wi-Fi", 0, "Intel(R) Wi-Fi 6 AX201 160MHz", IF_TYPE_IEEE80211, true),
            win("qrypt0", 0, "WireGuard Tunnel", 53, true),
            win("Ethernet 3", 0, "VirtualBox Host-Only Ethernet Adapter", IF_TYPE_ETHERNET, true),
        ];
        assert_eq!(counted(&windows), ["Wi-Fi"]);
    }

    #[test]
    fn with_no_physical_interface_the_tunnel_is_still_left_out() {
        assert_eq!(counted(&idle(&["lo", "vethabc", "qrypt0"])), ["vethabc"]);
    }

    /// Names only, no traffic: the tie-break order decides.
    fn idle(names: &[&str]) -> Vec<Iface> {
        ifs(&names.iter().map(|n| (*n, 0)).collect::<Vec<_>>())
    }

    /// An adapter as Windows describes it.
    fn win(name: &str, bytes: u64, description: &str, if_type: u32, up: bool) -> Iface {
        Iface {
            name: name.into(),
            bytes,
            os: Some(AdapterInfo { description: description.into(), if_type, up }),
        }
    }

    #[test]
    fn a_virtualbox_adapter_named_plain_ethernet_is_skipped_by_its_description() {
        // Member 2's laptop: VirtualBox's host-only adapter is named just
        // "Ethernet". Even when it has carried more bytes than the Wi-Fi,
        // the laptop is not wired.
        let laptop = [
            win("Wi-Fi", 50_000_000, "Intel(R) Wi-Fi 6 AX201 160MHz", IF_TYPE_IEEE80211, true),
            win("Ethernet", 900_000_000, "VirtualBox Host-Only Ethernet Adapter", IF_TYPE_ETHERNET, true),
            win("vEthernet (WSL)", 70_000_000, "Hyper-V Virtual Ethernet Adapter", IF_TYPE_ETHERNET, true),
        ];
        assert_eq!(classify_connection_type(&laptop), ConnectionType::WifiOrUnknown);
    }

    #[test]
    fn windows_interface_type_and_status_beat_the_name() {
        // A renamed Wi-Fi adapter is still Wi-Fi (802.11), and a real NIC
        // with an unhelpful name is wired (Ethernet type, physical chip).
        assert_eq!(
            classify_connection_type(&[win("Home", 10, "Intel(R) Wi-Fi 6E AX211", IF_TYPE_IEEE80211, true)]),
            ConnectionType::WifiOrUnknown
        );
        assert_eq!(
            classify_connection_type(&[
                win("Wi-Fi", 10, "Intel(R) Wi-Fi 6 AX201", IF_TYPE_IEEE80211, true),
                win("Dock", 9_000, "Realtek USB GbE Family Controller", IF_TYPE_ETHERNET, true),
            ]),
            ConnectionType::Wired
        );
        assert_eq!(
            classify_connection_type(&[win("Mobile", 10, "Generic Mobile Broadband Adapter", IF_TYPE_WWANPP, true)]),
            ConnectionType::Cellular
        );
        // A real Ethernet port that is unplugged (down) doesn't count.
        assert_eq!(
            classify_connection_type(&[
                win("Wi-Fi", 10, "Intel(R) Wi-Fi 6 AX201", IF_TYPE_IEEE80211, true),
                win("Ethernet", 9_000_000, "Realtek PCIe GbE Family Controller", IF_TYPE_ETHERNET, false),
            ]),
            ConnectionType::WifiOrUnknown
        );
    }

    /// `networksetup -listallhardwareports` on a MacBook (Week 12).
    const MAC_PORTS: &str = "\nHardware Port: Ethernet Adapter (en3)\nDevice: en3\nEthernet Address: de:5e:c2:21:23:8f\n\n\
        Hardware Port: Thunderbolt Bridge\nDevice: bridge0\nEthernet Address: 36:94:e4:22:9d:c0\n\n\
        Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: cc:08:fa:b0:d2:49\n\n\
        Hardware Port: Thunderbolt 1\nDevice: en1\nEthernet Address: 36:94:e4:22:9d:c0\n\n\
        Hardware Port: iPhone USB\nDevice: en7\nEthernet Address: 02:11:22:33:44:55\n\n\
        VLAN Configurations\n===================\n";

    fn mac(name: &str, bytes: u64) -> Iface {
        Iface { name: name.into(), bytes, os: super::parse_hardware_ports(MAC_PORTS).remove(name) }
    }

    #[test]
    fn macos_hardware_ports_are_parsed() {
        let ports = super::parse_hardware_ports(MAC_PORTS);
        assert_eq!(ports["en0"].if_type, IF_TYPE_IEEE80211);
        assert_eq!(ports["en0"].description, "Wi-Fi");
        assert_eq!(ports["en3"].if_type, IF_TYPE_ETHERNET);
        assert_eq!(ports["en7"].if_type, IF_TYPE_WWANPP);
        assert_eq!(ports["bridge0"].if_type, 0);
        assert_eq!(ports.len(), 5);
    }

    #[test]
    fn a_macbook_on_wifi_is_not_wired() {
        // en0 is a Mac's Wi-Fi; by name alone (`en*`) it read as wired, so
        // a Mac on Wi-Fi reported CONN_TYPE = 0.0.
        let macbook = [
            mac("en0", 900_000_000),
            mac("en1", 0),
            mac("bridge0", 0),
            mac("utun3", 5_000_000),
            mac("awdl0", 20_000),
            mac("llw0", 0),
            mac("lo0", 80_000_000),
        ];
        assert_eq!(classify_connection_type(&macbook), ConnectionType::WifiOrUnknown);
        // Docked: the Ethernet adapter carries the traffic.
        assert_eq!(
            classify_connection_type(&[mac("en0", 3_000), mac("en3", 800_000_000)]),
            ConnectionType::Wired
        );
        // USB tethering to a phone is a cellular link.
        assert_eq!(
            classify_connection_type(&[mac("en0", 3_000), mac("en7", 50_000_000)]),
            ConnectionType::Cellular
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn this_mac_reports_its_wifi_port() {
        // Smoke test against the real command: a Mac lists at least one
        // hardware port, and a Wi-Fi one if it has Wi-Fi.
        let map = super::adapter_info();
        assert!(!map.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn this_machine_reports_adapters_with_descriptions() {
        // Smoke test against the real API: at least one adapter, and every
        // entry has a non-empty friendly name.
        let map = super::adapter_info();
        assert!(!map.is_empty());
        assert!(map.keys().all(|k| !k.is_empty()));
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
        assert_eq!(classify_connection_type(&ifs(&laptop)), ConnectionType::WifiOrUnknown);
    }

    #[test]
    fn the_busiest_real_interface_decides() {
        // A docked laptop: Wi-Fi associated but idle, the cable carries traffic.
        assert_eq!(
            classify_connection_type(&ifs(&[("Wi-Fi", 3_000), ("Ethernet", 800_000_000)])),
            ConnectionType::Wired
        );
        assert_eq!(
            classify_connection_type(&ifs(&[("eth0", 10), ("wwan0", 50_000)])),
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
            classify_connection_type(&ifs(&[("vEthernet (WSL)", 1_000_000)])),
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
