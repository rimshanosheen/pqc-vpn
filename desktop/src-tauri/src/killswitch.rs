//! The kill switch: while a full tunnel is wanted, nothing leaves this
//! computer except through it.
//!
//! [`plan`] turns [`Rules`] into an ordered list of filters, as plain data,
//! so the tests can check it packet by packet on any OS. On Windows `wfp`
//! installs that list in the Windows Filtering Platform.
//!
//! | Weight | Filter |
//! |---|---|
//! | 15 | allow loopback (the local relay socket is there) |
//! | 15 | allow the tunnel interface (IPv4) |
//! | 15 | allow the VPN server's own addresses, protocols and ports |
//! | 15 | allow DHCP and IPv6 neighbour discovery, so Wi-Fi keeps working |
//! | 14 | block DNS (port 53) |
//! | 13 | allow private and multicast IPv4, only if the user chose it |
//! | 0 | block everything else, IPv4 and IPv6 |
//!
//! **Lifetime.** The filters belong to Windows, not to this process: they
//! stay when the app or the tunnel service dies. They are deliberately not
//! *persistent* (in WFP's sense), so a restart of the computer clears them.
//! That, [`Firewall::release`], the app's "Restore internet" button and
//! `--restore-internet` are the ways back online.
//!
//! **Not covered:** traffic forwarded for virtual machines or a shared
//! hotspot, which does not pass the layers used here. macOS and Linux have
//! no kill switch yet: [`system`] returns `None` there and the app says so.

use std::net::Ipv4Addr;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

/// One address the VPN itself needs outside the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allowed {
    pub ip: Ipv4Addr,
    pub proto: Proto,
    pub port: u16,
}

/// What may pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rules {
    pub servers: Vec<Allowed>,
    /// The tunnel interface's name, once it is up.
    pub tunnel: Option<String>,
    /// Printers, file shares and other devices on the local network.
    pub allow_lan: bool,
}

/// Where the rules are installed. A fake in tests.
pub trait Firewall: Send + Sync {
    /// Replaces whatever is in force with `rules`, with no gap in between.
    fn apply(&self, rules: &Rules) -> Result<(), String>;
    /// Removes every rule: normal internet access.
    fn release(&self) -> Result<(), String>;
    /// Whether rules are in force, including ones an earlier run left.
    fn engaged(&self) -> Result<bool, String>;
    /// The identity `apply` would allow for this interface right now, if it
    /// exists. A re-created interface can get a new one under the same name.
    fn interface_id(&self, _name: &str) -> Option<u64> {
        None
    }
}

/// This OS's kill switch, or `None` where there is none yet.
pub fn system() -> Option<Arc<dyn Firewall>> {
    #[cfg(windows)]
    {
        Some(Arc::new(wfp::Wfp))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Whether an earlier run left traffic blocked (or a session is blocking it).
pub fn engaged() -> bool {
    system().is_some_and(|f| f.engaged().unwrap_or(false))
}

// ------------------------------------------------------------------- plan

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
enum Family {
    V4,
    V6,
}

/// All conditions of a filter must hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
enum Cond {
    Loopback,
    /// The interface's LUID.
    Interface(u64),
    Protocol(u8),
    RemoteNet(Ipv4Addr, u8),
    RemotePort(u16),
    LocalPort(u16),
    IcmpType(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
struct Filter {
    name: &'static str,
    family: Family,
    weight: u8,
    permit: bool,
    conds: Vec<Cond>,
}

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;

/// Private, link-local, multicast and broadcast IPv4.
const LAN: [(Ipv4Addr, u8); 6] = [
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(255, 255, 255, 255), 32),
];

/// The filters for `rules`. `tunnel` is the tunnel interface's LUID.
/// Among matching filters the highest weight decides; no two filters of the
/// same weight disagree.
#[cfg_attr(not(windows), allow(dead_code))]
fn plan(rules: &Rules, tunnel: Option<u64>) -> Vec<Filter> {
    use Family::{V4, V6};
    let mut out = Vec::new();
    let mut add = |name, family, weight, permit, conds: &[Cond]| {
        out.push(Filter { name, family, weight, permit, conds: conds.to_vec() });
    };

    for f in [V4, V6] {
        add("QryptVPN: allow loopback", f, 15, true, &[Cond::Loopback]);
    }
    if let Some(luid) = tunnel {
        add("QryptVPN: allow the tunnel", V4, 15, true, &[Cond::Interface(luid)]);
    }
    for s in &rules.servers {
        let proto = match s.proto {
            Proto::Tcp => TCP,
            Proto::Udp => UDP,
        };
        add(
            "QryptVPN: allow the VPN server",
            V4,
            15,
            true,
            &[Cond::Protocol(proto), Cond::RemoteNet(s.ip, 32), Cond::RemotePort(s.port)],
        );
    }
    for (f, local, remote) in [(V4, 68, 67), (V6, 546, 547)] {
        add(
            "QryptVPN: allow DHCP",
            f,
            15,
            true,
            &[Cond::Protocol(UDP), Cond::LocalPort(local), Cond::RemotePort(remote)],
        );
    }
    // Router and neighbour solicitation and advertisement.
    for t in 133..=136 {
        add("QryptVPN: allow neighbour discovery", V6, 15, true, &[Cond::Protocol(ICMPV6), Cond::IcmpType(t)]);
    }
    for f in [V4, V6] {
        for p in [UDP, TCP] {
            add("QryptVPN: block DNS outside the tunnel", f, 14, false, &[Cond::Protocol(p), Cond::RemotePort(53)]);
        }
    }
    if rules.allow_lan {
        for (ip, len) in LAN {
            add("QryptVPN: allow the local network", V4, 13, true, &[Cond::RemoteNet(ip, len)]);
        }
    }
    for f in [V4, V6] {
        add("QryptVPN: block everything else", f, 0, false, &[]);
    }
    out
}

// ---------------------------------------------------------------- Windows

#[cfg(windows)]
mod wfp {
    use std::ptr::{null, null_mut};

    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

    use super::*;

    const SUBLAYER: GUID = GUID::from_u128(0x8c3f1d52_6a0e_4b7e_9d41_51c2a7e0b900);
    /// Filter keys are this with the index added to `data1`, so any run can
    /// remove an earlier run's filters.
    const FILTER: GUID = GUID::from_u128(0x3e5a7000_2b9d_4f16_8a63_0f4dc97be210);
    /// More than `plan` can produce across both layers of each family.
    const MAX_FILTERS: u32 = 256;

    const RPC_C_AUTHN_DEFAULT: u32 = u32::MAX;
    const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
    const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
    const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

    pub struct Wfp;

    fn check(rc: u32, ok: &[u32], what: &str) -> Result<(), String> {
        if rc == ERROR_SUCCESS || ok.contains(&rc) {
            Ok(())
        } else if rc == 5 {
            Err(format!("kill switch: {what}: access denied (run the app as administrator)"))
        } else {
            Err(format!("kill switch: {what} failed (0x{rc:08x})"))
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn filter_key(i: u32) -> GUID {
        GUID { data1: FILTER.data1 + i, ..FILTER }
    }

    struct Engine(HANDLE);

    impl Engine {
        fn open() -> Result<Self, String> {
            let mut h: HANDLE = null_mut();
            // SAFETY: documented nulls. No session struct means a
            // non-dynamic session: what it adds outlives it.
            let rc = unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_DEFAULT, null(), null(), &mut h) };
            check(rc, &[], "opening the Windows Filtering Platform")?;
            Ok(Self(h))
        }

        /// Runs `body` as one transaction: all of it takes effect at once,
        /// or none of it.
        fn transaction(&self, body: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
            // SAFETY: `self.0` is an open engine in these three calls.
            check(unsafe { FwpmTransactionBegin0(self.0, 0) }, &[], "starting a change")?;
            let result =
                body().and_then(|()| check(unsafe { FwpmTransactionCommit0(self.0) }, &[], "committing a change"));
            if result.is_err() {
                unsafe { FwpmTransactionAbort0(self.0) };
            }
            result
        }

        fn delete_filters(&self) -> Result<(), String> {
            for i in 0..MAX_FILTERS {
                // SAFETY: the key outlives the call.
                let rc = unsafe { FwpmFilterDeleteByKey0(self.0, &filter_key(i)) };
                check(rc, &[FWP_E_FILTER_NOT_FOUND], "removing a filter")?;
            }
            Ok(())
        }

        fn add_sublayer(&self) -> Result<(), String> {
            let mut name = wide("QryptVPN kill switch");
            // SAFETY: plain C structs for which all-zero is valid; `name`
            // outlives the call.
            let rc = unsafe {
                let mut s: FWPM_SUBLAYER0 = std::mem::zeroed();
                s.subLayerKey = SUBLAYER;
                s.displayData.name = name.as_mut_ptr();
                s.weight = u16::MAX;
                FwpmSubLayerAdd0(self.0, &s, null_mut())
            };
            check(rc, &[FWP_E_ALREADY_EXISTS], "adding its sublayer")
        }

        fn add_filter(&self, index: u32, layer: GUID, f: &Filter) -> Result<(), String> {
            let mut name = wide(f.name);
            // Values WFP reads through pointers; sized up front so the
            // pointers below stay valid.
            let mut luids: Vec<u64> = f.conds.iter().map(|c| if let Cond::Interface(l) = c { *l } else { 0 }).collect();
            let mut nets: Vec<FWP_V4_ADDR_AND_MASK> = f
                .conds
                .iter()
                .map(|c| match c {
                    Cond::RemoteNet(ip, len) => {
                        FWP_V4_ADDR_AND_MASK { addr: u32::from(*ip), mask: u32::MAX << (32 - u32::from(*len)) }
                    }
                    _ => FWP_V4_ADDR_AND_MASK { addr: 0, mask: 0 },
                })
                .collect();
            let u16_value = |v| (FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: v });
            let mut conds: Vec<FWPM_FILTER_CONDITION0> = f
                .conds
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    let (field, matching, (kind, value)) = match *c {
                        Cond::Loopback => (
                            FWPM_CONDITION_FLAGS,
                            FWP_MATCH_FLAGS_ALL_SET,
                            (FWP_UINT32, FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK }),
                        ),
                        Cond::Interface(_) => (
                            FWPM_CONDITION_IP_LOCAL_INTERFACE,
                            FWP_MATCH_EQUAL,
                            (FWP_UINT64, FWP_CONDITION_VALUE0_0 { uint64: &mut luids[i] }),
                        ),
                        Cond::Protocol(p) => (
                            FWPM_CONDITION_IP_PROTOCOL,
                            FWP_MATCH_EQUAL,
                            (FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: p }),
                        ),
                        Cond::RemoteNet(..) => (
                            FWPM_CONDITION_IP_REMOTE_ADDRESS,
                            FWP_MATCH_EQUAL,
                            (FWP_V4_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v4AddrMask: &mut nets[i] }),
                        ),
                        Cond::RemotePort(p) => (FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, u16_value(p)),
                        // WFP carries the ICMP type in the local port field.
                        Cond::LocalPort(p) | Cond::IcmpType(p) => {
                            (FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_EQUAL, u16_value(p))
                        }
                    };
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: field,
                        matchType: matching,
                        conditionValue: FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value },
                    }
                })
                .collect();
            // SAFETY: as in `add_sublayer`; every pointer is to a local that
            // outlives the call, and WFP copies the filter.
            let rc = unsafe {
                let mut x: FWPM_FILTER0 = std::mem::zeroed();
                x.filterKey = filter_key(index);
                x.displayData.name = name.as_mut_ptr();
                x.layerKey = layer;
                x.subLayerKey = SUBLAYER;
                x.weight.r#type = FWP_UINT8;
                x.weight.Anonymous.uint8 = f.weight;
                x.numFilterConditions = conds.len() as u32;
                x.filterCondition = if conds.is_empty() { null_mut() } else { conds.as_mut_ptr() };
                x.action.r#type = if f.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
                FwpmFilterAdd0(self.0, &x, null_mut(), null_mut())
            };
            check(rc, &[], f.name)
        }
    }

    impl Drop for Engine {
        fn drop(&mut self) {
            // SAFETY: opened in `open`, closed once.
            unsafe { FwpmEngineClose0(self.0) };
        }
    }

    fn luid_of(alias: &str) -> Result<u64, String> {
        let name = wide(alias);
        // SAFETY: a NUL-terminated name and a plain out-parameter.
        unsafe {
            let mut luid: NET_LUID_LH = std::mem::zeroed();
            match ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) {
                ERROR_SUCCESS => Ok(luid.Value),
                rc => Err(format!("kill switch: no network interface called {alias} (error {rc})")),
            }
        }
    }

    impl Firewall for Wfp {
        fn apply(&self, rules: &Rules) -> Result<(), String> {
            let luid = rules.tunnel.as_deref().map(luid_of).transpose()?;
            let filters = plan(rules, luid);
            let engine = Engine::open()?;
            engine.transaction(|| {
                engine.add_sublayer()?;
                engine.delete_filters()?;
                let mut index = 0;
                for f in &filters {
                    let layers = match f.family {
                        Family::V4 => [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4],
                        Family::V6 => [FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6],
                    };
                    for layer in layers {
                        if index >= MAX_FILTERS {
                            return Err("kill switch: too many rules".into());
                        }
                        engine.add_filter(index, layer, f)?;
                        index += 1;
                    }
                }
                Ok(())
            })
        }

        fn release(&self) -> Result<(), String> {
            let engine = Engine::open()?;
            engine.transaction(|| {
                engine.delete_filters()?;
                // SAFETY: the key outlives the call.
                let rc = unsafe { FwpmSubLayerDeleteByKey0(engine.0, &SUBLAYER) };
                check(rc, &[FWP_E_SUBLAYER_NOT_FOUND], "removing its sublayer")
            })
        }

        fn engaged(&self) -> Result<bool, String> {
            let engine = Engine::open()?;
            let mut found: *mut FWPM_SUBLAYER0 = null_mut();
            // SAFETY: on success WFP allocates `found`, freed right after.
            let rc = unsafe { FwpmSubLayerGetByKey0(engine.0, &SUBLAYER, &mut found) };
            if rc == FWP_E_SUBLAYER_NOT_FOUND {
                return Ok(false);
            }
            check(rc, &[], "reading its state")?;
            unsafe { FwpmFreeMemory0((&raw mut found).cast()) };
            Ok(true)
        }

        fn interface_id(&self, name: &str) -> Option<u64> {
            luid_of(name).ok()
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Records what a session asked of the firewall.
    #[derive(Default)]
    pub struct FakeFirewall {
        pub log: Mutex<Vec<Option<Rules>>>,
    }

    impl Firewall for FakeFirewall {
        fn apply(&self, rules: &Rules) -> Result<(), String> {
            self.log.lock().unwrap().push(Some(rules.clone()));
            Ok(())
        }
        fn release(&self) -> Result<(), String> {
            self.log.lock().unwrap().push(None);
            Ok(())
        }
        fn engaged(&self) -> Result<bool, String> {
            Ok(self.log.lock().unwrap().last().is_some_and(Option::is_some))
        }
    }

    const TUNNEL: u64 = 77;
    const WIFI: u64 = 5;

    #[derive(Clone, Copy)]
    struct Packet {
        family: Family,
        interface: u64,
        loopback: bool,
        proto: u8,
        remote: [u8; 4],
        local_port: u16,
        remote_port: u16,
    }

    fn udp(remote: [u8; 4], port: u16) -> Packet {
        Packet {
            family: Family::V4,
            interface: WIFI,
            loopback: false,
            proto: UDP,
            remote,
            local_port: 50_000,
            remote_port: port,
        }
    }

    fn matches(c: &Cond, p: &Packet) -> bool {
        match *c {
            Cond::Loopback => p.loopback,
            Cond::Interface(l) => p.interface == l,
            Cond::Protocol(n) => p.proto == n,
            Cond::RemoteNet(ip, len) => {
                let mask = u32::MAX << (32 - u32::from(len));
                u32::from(Ipv4Addr::from(p.remote)) & mask == u32::from(ip)
            }
            Cond::RemotePort(n) => p.remote_port == n,
            Cond::LocalPort(n) | Cond::IcmpType(n) => p.local_port == n,
        }
    }

    /// What the installed filters would do with `p`; panics if two filters
    /// of equal weight disagree, which Windows would resolve arbitrarily.
    fn passes(rules: &Rules, tunnel: Option<u64>, p: Packet) -> bool {
        let hits: Vec<Filter> = plan(rules, tunnel)
            .into_iter()
            .filter(|f| f.family == p.family && f.conds.iter().all(|c| matches(c, &p)))
            .collect();
        let top = hits.iter().map(|f| f.weight).max().expect("a catch-all always matches");
        let verdicts: Vec<bool> = hits.iter().filter(|f| f.weight == top).map(|f| f.permit).collect();
        assert!(verdicts.iter().all(|v| *v == verdicts[0]), "ambiguous: {hits:?}");
        verdicts[0]
    }

    const SERVER: [u8; 4] = [168, 144, 73, 113];

    fn rules(allow_lan: bool) -> Rules {
        let ip = Ipv4Addr::from(SERVER);
        Rules {
            servers: vec![
                Allowed { ip, proto: Proto::Tcp, port: 51821 },
                Allowed { ip, proto: Proto::Tcp, port: 443 },
            ],
            tunnel: None,
            allow_lan,
        }
    }

    #[test]
    fn only_the_tunnel_carries_ordinary_traffic() {
        for lan in [false, true] {
            let r = rules(lan);
            for port in [53, 443, 40404] {
                let p = udp([1, 1, 1, 1], port);
                assert!(!passes(&r, None, p), "no tunnel yet, port {port}");
                assert!(!passes(&r, Some(TUNNEL), p), "outside the tunnel, port {port}");
                assert!(passes(&r, Some(TUNNEL), Packet { interface: TUNNEL, ..p }), "in the tunnel, port {port}");
            }
        }
    }

    #[test]
    fn ipv6_is_blocked_apart_from_what_the_link_itself_needs() {
        let r = rules(true);
        let v6 = Packet { family: Family::V6, ..udp([0; 4], 443) };
        assert!(!passes(&r, Some(TUNNEL), v6));
        assert!(!passes(&r, Some(TUNNEL), Packet { remote_port: 53, ..v6 }));
        assert!(!passes(&r, Some(TUNNEL), Packet { interface: TUNNEL, ..v6 }), "the tunnel is IPv4-only");
        assert!(passes(&r, None, Packet { loopback: true, ..v6 }));
        assert!(passes(&r, None, Packet { local_port: 546, remote_port: 547, ..v6 }), "DHCPv6");
        let icmp = |t| Packet { proto: ICMPV6, local_port: t, remote_port: 0, ..v6 };
        assert!(passes(&r, None, icmp(135)), "neighbour solicitation");
        assert!(!passes(&r, None, icmp(128)), "ping");
    }

    #[test]
    fn the_server_is_reachable_only_on_the_vpns_own_ports() {
        let r = rules(false);
        let tcp = |ip, port| Packet { proto: TCP, ..udp(ip, port) };
        assert!(passes(&r, None, tcp(SERVER, 51821)));
        assert!(passes(&r, None, tcp(SERVER, 443)));
        assert!(!passes(&r, None, tcp(SERVER, 22)));
        assert!(!passes(&r, None, udp(SERVER, 443)), "only over TCP");
        assert!(!passes(&r, None, tcp([168, 144, 73, 114], 443)), "its neighbour");
    }

    #[test]
    fn wifi_can_renew_its_address_and_the_relay_can_use_loopback() {
        let r = rules(false);
        assert!(passes(&r, None, Packet { local_port: 68, remote_port: 67, ..udp([255; 4], 67) }));
        assert!(!passes(&r, None, udp([10, 0, 0, 1], 67)), "not from any other port");
        assert!(passes(&r, None, Packet { loopback: true, ..udp([127, 0, 0, 1], 50123) }));
    }

    #[test]
    fn the_local_network_is_the_users_choice_but_never_for_dns() {
        for ip in [[10, 7, 172, 1], [172, 20, 0, 9], [192, 168, 1, 20], [224, 0, 0, 251]] {
            assert!(!passes(&rules(false), Some(TUNNEL), udp(ip, 9100)), "{ip:?} off");
            assert!(passes(&rules(true), Some(TUNNEL), udp(ip, 9100)), "{ip:?} on");
            assert!(!passes(&rules(true), Some(TUNNEL), udp(ip, 53)), "{ip:?} DNS");
        }
        assert!(!passes(&rules(true), None, udp([172, 32, 0, 1], 9100)), "just outside 172.16/12");
    }
}
