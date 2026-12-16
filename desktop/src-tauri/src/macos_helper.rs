//! macOS tunnel plumbing (Week 12, Member 3): the root half of the
//! WireGuard tunnel, in a helper process the app starts on demand.
//!
//! Windows has WireGuard for Windows' tunnel service and a UAC manifest;
//! Linux has `wg-quick` under sudo. macOS has neither out of the box: a GUI
//! app cannot ask to start as root, and `wg-quick` is a bash-4 script
//! (macOS ships bash 3.2) that a Finder-launched app would not find on its
//! `PATH` anyway. So on macOS:
//!
//! - The app bundles `wireguard-go` (userspace WireGuard, MIT) next to its
//!   own binary in `Contents/MacOS` (`scripts/build-macos-dmg.sh`).
//! - The first `up` asks for an administrator password once
//!   (`osascript … with administrator privileges`) and starts **the app's
//!   own binary** as root with [`HELPER_FLAG`]. The helper connects back to
//!   a Unix socket the app listens on in its per-user temp directory.
//! - The helper lives as long as that connection. Disconnect sends `down`
//!   and keeps it (no second prompt on reconnect). Quitting, crashing or
//!   killing the app closes the socket; the helper then tears the tunnel
//!   down and exits.
//! - It takes the four requests `wg_tunnel` sends on every platform:
//!   `up <conf>`, `set … preshared-key <file>`, `show … latest-handshakes`,
//!   `down`. File arguments travel as their contents, so root never opens a
//!   path the app chose. `up` does what `wg-quick` does on macOS: starts
//!   `wireguard-go utun`, configures it over WireGuard's UAPI socket (no
//!   `wg` binary needed), sets the address and MTU, adds one route per
//!   `AllowedIPs` prefix on the utun, and for a full tunnel points every
//!   network service's DNS at the tunnel's resolvers.
//! - Routes live on the utun, so they disappear with it. DNS settings do
//!   not: the previous servers are saved to [`root::DNS_BACKUP`] before
//!   they change and restored on `down`. A helper killed before it could
//!   restore them restores them the next time one starts.
//!
//! **Why not a launchd daemon (`SMAppService`)?** No password after the
//! first approval, but registering one reliably needs a Developer
//! ID-signed app, and it leaves a system daemon installed. We have no
//! Developer ID. This way costs one password prompt per app run and leaves
//! nothing installed.
//!
//! **Trust.** Root executes only the binary it was started from and the
//! `wireguard-go` beside it, and acts only on a config it parsed itself
//! (every address and key is validated before it reaches a command line).
//! Anyone who can rewrite the `.app` could swap either binary before the
//! prompt, which is true of every app that elevates this way. Install it
//! in `/Applications`, which needs an administrator to modify.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};

/// `argv[1]` that turns the app binary into the root helper.
pub const HELPER_FLAG: &str = "--qrypt-root-helper";
/// The program name `wg_tunnel::Tools::Mac` uses; the runner ignores it.
pub const HELPER_PROGRAM: &str = "qrypt-helper";
/// The helper's log (root-owned; readable by admins).
pub const HELPER_LOG: &str = "/Library/Logs/QryptVPN-helper.log";

/// One request: the same argument list `wg_tunnel` would give a command,
/// plus the contents of every file argument.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub args: Vec<String>,
    #[serde(default)]
    pub files: BTreeMap<String, String>,
}

/// The helper's answer, shaped like a finished command.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    pub success: bool,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
}

impl Reply {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self { success: true, stdout: stdout.into(), stderr: String::new() }
    }

    pub fn err(stderr: impl Into<String>) -> Self {
        Self { success: false, stdout: String::new(), stderr: stderr.into() }
    }
}

/// The arguments of a request that name files whose contents must travel
/// with it: the config of `up`, the key file of `set … preshared-key`.
pub fn file_args(args: &[String]) -> Vec<&str> {
    match args.first().map(String::as_str) {
        Some("up") => args.get(1).map(String::as_str).into_iter().collect(),
        Some("set") => args.windows(2).filter(|w| w[0] == "preshared-key").map(|w| w[1].as_str()).collect(),
        _ => Vec::new(),
    }
}

/// Builds the request for `args`, reading the files it names.
pub fn build_request(args: &[String]) -> io::Result<Request> {
    let mut files = BTreeMap::new();
    for path in file_args(args) {
        files.insert(path.to_string(), std::fs::read_to_string(path)?);
    }
    Ok(Request { args: args.to_vec(), files })
}

/// The parts of a `wg_tunnel` config the helper acts on, all validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacConf {
    pub private_key: [u8; 32],
    pub address: Ipv4Addr,
    pub prefix_len: u8,
    pub mtu: u16,
    pub dns: Vec<IpAddr>,
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: SocketAddr,
    pub allowed_ips: Vec<(Ipv4Addr, u8)>,
    pub keepalive: u16,
}

/// A base64 WireGuard key.
pub fn key32(b64: &str) -> Result<[u8; 32], String> {
    let bytes = B64.decode(b64.trim()).map_err(|e| format!("bad key: {e}"))?;
    bytes.try_into().map_err(|_| "a WireGuard key is 32 bytes".to_string())
}

fn cidr(s: &str) -> Result<(Ipv4Addr, u8), String> {
    let (ip, len) = s.trim().split_once('/').ok_or_else(|| format!("not a prefix: {s:?}"))?;
    let ip: Ipv4Addr = ip.parse().map_err(|_| format!("not an IPv4 address: {ip:?}"))?;
    let len: u8 = len.parse().map_err(|_| format!("bad prefix length: {len:?}"))?;
    if len > 32 {
        return Err(format!("bad prefix length: {len}"));
    }
    Ok((ip, len))
}

/// Parses the config `wg_tunnel::render_config_with` writes. Anything else
/// (another section, an unknown key, a second peer) is refused: this text
/// comes from an unprivileged process and is acted on as root.
pub fn parse_conf(text: &str) -> Result<MacConf, String> {
    let mut section = "";
    let mut peers = 0;
    let (mut private_key, mut address, mut mtu) = (None, None, None);
    let (mut peer_public_key, mut preshared_key, mut endpoint) = (None, None, None);
    let (mut dns, mut allowed_ips, mut keepalive) = (Vec::new(), Vec::new(), 0u16);
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = match line {
                "[Interface]" => "interface",
                "[Peer]" => {
                    peers += 1;
                    "peer"
                }
                other => return Err(format!("unsupported section {other}")),
            };
            if peers > 1 {
                return Err("only one peer is supported".into());
            }
            continue;
        }
        let (key, value) = line.split_once('=').ok_or_else(|| format!("not key = value: {line:?}"))?;
        let value = value.trim();
        match (section, key.trim()) {
            ("interface", "PrivateKey") => private_key = Some(key32(value)?),
            ("interface", "Address") => address = Some(cidr(value)?),
            ("interface", "MTU") => {
                let m: u16 = value.parse().map_err(|_| format!("bad MTU {value:?}"))?;
                if !(576..=9000).contains(&m) {
                    return Err(format!("MTU {m} out of range"));
                }
                mtu = Some(m);
            }
            ("interface", "DNS") => {
                for d in value.split(',') {
                    dns.push(d.trim().parse::<IpAddr>().map_err(|_| format!("bad DNS server {d:?}"))?);
                }
            }
            ("peer", "PublicKey") => peer_public_key = Some(key32(value)?),
            ("peer", "PresharedKey") => preshared_key = Some(key32(value)?),
            ("peer", "Endpoint") => {
                endpoint = Some(value.parse::<SocketAddr>().map_err(|_| format!("bad endpoint {value:?}"))?)
            }
            ("peer", "AllowedIPs") => {
                for c in value.split(',') {
                    allowed_ips.push(cidr(c)?);
                }
            }
            ("peer", "PersistentKeepalive") => {
                keepalive = value.parse().map_err(|_| format!("bad keepalive {value:?}"))?
            }
            (s, k) => return Err(format!("unsupported setting {k:?} in [{s}]")),
        }
    }
    let (address, prefix_len) = address.ok_or("no Address")?;
    Ok(MacConf {
        private_key: private_key.ok_or("no PrivateKey")?,
        address,
        prefix_len,
        mtu: mtu.unwrap_or(crate::wg_tunnel::TUNNEL_MTU),
        dns,
        peer_public_key: peer_public_key.ok_or("no peer PublicKey")?,
        preshared_key,
        endpoint: endpoint.ok_or("no peer Endpoint")?,
        allowed_ips,
        keepalive,
    })
}

/// The UAPI `set` that configures the interface from scratch
/// (<https://www.wireguard.com/xplatform/>): keys are hex there.
pub fn uapi_set_body(c: &MacConf) -> String {
    let mut s = String::from("set=1\n");
    s += &format!("private_key={}\nreplace_peers=true\n", hex::encode(c.private_key));
    s += &format!("public_key={}\n", hex::encode(c.peer_public_key));
    if let Some(psk) = c.preshared_key {
        s += &format!("preshared_key={}\n", hex::encode(psk));
    }
    s += &format!("endpoint={}\n", c.endpoint);
    s += &format!("persistent_keepalive_interval={}\n", c.keepalive);
    s += "replace_allowed_ips=true\n";
    for (ip, len) in &c.allowed_ips {
        s += &format!("allowed_ip={ip}/{len}\n");
    }
    s.push('\n');
    s
}

/// The UAPI `set` for a PSK hot-swap on an existing peer.
pub fn uapi_psk_body(peer: &[u8; 32], psk: &[u8; 32]) -> String {
    format!(
        "set=1\npublic_key={}\nupdate_only=true\npreshared_key={}\n\n",
        hex::encode(peer),
        hex::encode(psk)
    )
}

/// A UAPI response's `errno` (0 is success).
pub fn uapi_errno(response: &str) -> Result<(), String> {
    match response.lines().find_map(|l| l.strip_prefix("errno=")) {
        Some("0") => Ok(()),
        Some(n) => Err(format!("wireguard-go refused the request (errno={n})")),
        None => Err("no errno in wireguard-go's reply".into()),
    }
}

/// UAPI `get` output as `wg show <if> latest-handshakes` prints it
/// (`<base64 key>\t<unix seconds>` per peer), so `wg_tunnel` parses both
/// the same way.
pub fn handshakes_from_uapi(get: &str) -> String {
    let mut out = String::new();
    let mut peer: Option<String> = None;
    for line in get.lines() {
        if let Some(hex_key) = line.strip_prefix("public_key=") {
            peer = hex::decode(hex_key).ok().map(|k| B64.encode(k));
        } else if let Some(secs) = line.strip_prefix("last_handshake_time_sec=") {
            if let Some(p) = &peer {
                out += &format!("{p}\t{secs}\n");
            }
        }
    }
    out
}

/// `networksetup -listallnetworkservices`, minus its header line and the
/// disabled services (marked `*`).
pub fn parse_network_services(out: &str) -> Vec<String> {
    out.lines()
        .map(str::trim_end)
        .filter(|l| !l.is_empty() && !l.starts_with('*') && !l.starts_with("An asterisk"))
        .map(String::from)
        .collect()
}

/// `networksetup -getdnsservers <service>`: the addresses, or none when it
/// says "There aren't any DNS Servers set".
pub fn parse_dns_servers(out: &str) -> Vec<String> {
    out.lines().map(str::trim).filter(|l| l.parse::<IpAddr>().is_ok()).map(String::from).collect()
}

/// Whether `name` is a kernel-assigned utun name (`utun` + digits).
pub fn is_utun_name(name: &str) -> bool {
    name.strip_prefix("utun").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(target_os = "macos")]
pub use client::HelperRunner;

/// If this process was started as the root helper, runs it and returns its
/// exit code; otherwise `None` and the app starts normally.
#[cfg(target_os = "macos")]
pub fn run_if_requested() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) != Some(HELPER_FLAG) {
        return None;
    }
    Some(root::main(args.get(2).map(std::path::PathBuf::from)))
}

/// The app's side: forwards `wg_tunnel`'s commands to the helper.
#[cfg(target_os = "macos")]
mod client {
    use super::*;
    use crate::wg_tunnel::{CmdOutput, Runner};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::process::Command;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    struct Conn {
        reader: BufReader<UnixStream>,
        writer: UnixStream,
    }

    /// One helper per app process, shared by every session, so a reconnect
    /// doesn't ask for the password again.
    static CONN: Mutex<Option<Conn>> = Mutex::new(None);

    /// Starts the helper. The admin prompt runs a shell that puts the helper
    /// in the background and returns, so `osascript` finishes as soon as
    /// the password is accepted (or the prompt cancelled).
    const LAUNCH_SCRIPT: &str = r#"on run argv
  set helperCmd to (quoted form of item 1 of argv) & " --qrypt-root-helper " & (quoted form of item 2 of argv) & " >>" & (quoted form of item 3 of argv) & " 2>&1 </dev/null &"
  do shell script helperCmd with prompt "QryptVPN needs an administrator password to create its VPN interface." with administrator privileges
end run"#;

    fn failed(msg: impl Into<String>) -> CmdOutput {
        CmdOutput { success: false, stdout: String::new(), stderr: msg.into() }
    }

    /// Runs each `wg_tunnel` command as a helper request.
    pub struct HelperRunner;

    impl Runner for HelperRunner {
        fn run(&self, _program: &Path, args: &[String]) -> io::Result<CmdOutput> {
            let req = build_request(args)?;
            let first = req.args.first().map(String::as_str).unwrap_or("");
            let mut slot = CONN.lock().unwrap_or_else(|p| p.into_inner());
            // A helper that died since the last request (killed, or the
            // machine slept through a crash) is relaunched for `up` only.
            for attempt in 0..2 {
                if slot.is_none() {
                    match first {
                        "up" => match launch() {
                            Ok(conn) => *slot = Some(conn),
                            Err(out) => return Ok(out),
                        },
                        // No helper means no tunnel: it tore it down as it exited.
                        "down" => return Ok(CmdOutput { success: true, ..CmdOutput::default() }),
                        _ => return Ok(failed("Unable to access interface: the QryptVPN root helper is not running")),
                    }
                }
                let conn = slot.as_mut().expect("set above");
                match exchange(conn, &req) {
                    Ok(reply) => {
                        return Ok(CmdOutput { success: reply.success, stdout: reply.stdout, stderr: reply.stderr })
                    }
                    Err(e) => {
                        *slot = None;
                        if first != "up" || attempt == 1 {
                            return Ok(failed(format!("lost the QryptVPN root helper: {e}")));
                        }
                    }
                }
            }
            unreachable!("the loop returns on its second pass")
        }
    }

    fn exchange(conn: &mut Conn, req: &Request) -> io::Result<Reply> {
        let line = serde_json::to_string(req).map_err(io::Error::other)?;
        conn.writer.write_all(line.as_bytes())?;
        conn.writer.write_all(b"\n")?;
        let mut answer = String::new();
        if conn.reader.read_line(&mut answer)? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the helper closed the connection"));
        }
        serde_json::from_str(&answer).map_err(io::Error::other)
    }

    fn launch() -> Result<Conn, CmdOutput> {
        // $TMPDIR on macOS is per-user (/var/folders/…/T, mode 0700).
        let sock = std::env::temp_dir().join(format!("qrypt-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener =
            UnixListener::bind(&sock).map_err(|e| failed(format!("helper socket {}: {e}", sock.display())))?;
        let _ = std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600));
        let result = launch_and_accept(&listener, &sock);
        let _ = std::fs::remove_file(&sock);
        result
    }

    fn launch_and_accept(listener: &UnixListener, sock: &Path) -> Result<Conn, CmdOutput> {
        let exe = std::env::current_exe().map_err(|e| failed(format!("own path: {e}")))?;
        let out = Command::new("/usr/bin/osascript")
            .args(["-e", LAUNCH_SCRIPT])
            .arg(&exe)
            .arg(sock)
            .arg(HELPER_LOG)
            .output()
            .map_err(|e| failed(format!("could not run osascript: {e}")))?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(failed(if msg.contains("-128") {
                "administrator rights were not granted: the password prompt was cancelled".to_string()
            } else {
                format!("could not start the root helper with administrator rights: {msg}")
            }));
        }
        listener.set_nonblocking(true).map_err(|e| failed(e.to_string()))?;
        let deadline = Instant::now() + Duration::from_secs(15);
        let stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50))
                }
                Err(e) => {
                    return Err(failed(format!(
                        "the root helper did not connect within 15 s ({e}); see {HELPER_LOG}"
                    )))
                }
            }
        };
        let setup = || -> io::Result<Conn> {
            stream.set_nonblocking(false)?;
            // `up` waits for wireguard-go and runs ~40 route commands.
            stream.set_read_timeout(Some(Duration::from_secs(60)))?;
            Ok(Conn { reader: BufReader::new(stream.try_clone()?), writer: stream })
        };
        setup().map_err(|e| failed(format!("helper connection: {e}")))
    }
}

/// The helper's side, running as root.
#[cfg(target_os = "macos")]
pub(crate) mod root {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    const NAME_FILE: &str = "/var/run/wireguard/qrypt0.name";
    const PID_FILE: &str = "/var/run/qryptvpn-wireguard-go.pid";
    const STATE_DIR: &str = "/Library/Application Support/QryptVPN";
    pub const DNS_BACKUP: &str = "/Library/Application Support/QryptVPN/dns-backup.json";
    const IFCONFIG: &str = "/sbin/ifconfig";
    const ROUTE: &str = "/sbin/route";
    const NETWORKSETUP: &str = "/usr/sbin/networksetup";

    fn log(msg: &str) {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        eprintln!("[{} pid {}] {msg}", now.as_secs(), std::process::id());
    }

    pub fn main(sock: Option<PathBuf>) -> i32 {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("{HELPER_FLAG} must run as root");
            return 1;
        }
        let Some(sock) = sock else {
            eprintln!("usage: {HELPER_FLAG} <socket>");
            return 2;
        };
        // Only ever talk to a socket an ordinary user created.
        match std::fs::symlink_metadata(&sock) {
            Ok(m) if m.file_type().is_socket() => {}
            _ => {
                log(&format!("{} is not a socket", sock.display()));
                return 2;
            }
        }
        let stream = match UnixStream::connect(&sock) {
            Ok(s) => s,
            Err(e) => {
                log(&format!("connect {}: {e}", sock.display()));
                return 1;
            }
        };
        log("started");
        let mut helper = Helper::default();
        helper.recover();
        let Ok(read_half) = stream.try_clone() else { return 1 };
        let mut writer = stream;
        for line in BufReader::new(read_half).lines() {
            let Ok(line) = line else { break };
            let reply = match serde_json::from_str::<Request>(&line) {
                Ok(req) => helper.handle(&req),
                Err(e) => Reply::err(format!("bad request: {e}")),
            };
            let Ok(text) = serde_json::to_string(&reply) else { break };
            if writeln!(writer, "{text}").is_err() {
                break;
            }
        }
        // The app disconnected: it quit, crashed, or was killed.
        helper.down();
        log("app gone; tunnel down, exiting");
        0
    }

    #[derive(Default)]
    struct Helper {
        child: Option<Child>,
        utun: Option<String>,
    }

    impl Helper {
        fn handle(&mut self, req: &Request) -> Reply {
            let args: Vec<&str> = req.args.iter().map(String::as_str).collect();
            match args.as_slice() {
                ["up", conf] => match req.files.get(*conf) {
                    Some(text) => self.up(text),
                    None => Reply::err("up: the config was not sent"),
                },
                ["down"] => {
                    self.down();
                    Reply::ok("")
                }
                ["set", _, "peer", peer, "preshared-key", file] => match req.files.get(*file) {
                    Some(psk) => self.set_psk(peer, psk),
                    None => Reply::err("set: the key was not sent"),
                },
                ["show", _, "latest-handshakes"] => self.show(),
                _ => Reply::err(format!("unsupported request {:?}", req.args)),
            }
        }

        fn up(&mut self, text: &str) -> Reply {
            let conf = match parse_conf(text) {
                Ok(c) => c,
                Err(e) => return Reply::err(format!("config: {e}")),
            };
            self.down();
            match self.try_up(&conf) {
                Ok(()) => {
                    log(&format!("up on {}", self.utun.as_deref().unwrap_or("?")));
                    Reply::ok("")
                }
                Err(e) => {
                    log(&format!("up failed: {e}"));
                    self.down();
                    Reply::err(e)
                }
            }
        }

        fn try_up(&mut self, c: &MacConf) -> Result<(), String> {
            let wireguard_go = wireguard_go_path()?;
            let _ = std::fs::create_dir_all("/var/run/wireguard");
            let _ = std::fs::remove_file(NAME_FILE);
            // Foreground (-f), so it is our child and stops when we stop it.
            // Its stderr goes to the helper's log.
            let child = Command::new(&wireguard_go)
                .args(["-f", "utun"])
                .env("WG_TUN_NAME_FILE", NAME_FILE)
                .env("LOG_LEVEL", "error")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .map_err(|e| format!("starting {}: {e}", wireguard_go.display()))?;
            let _ = std::fs::write(PID_FILE, child.id().to_string());
            self.child = Some(child);

            let deadline = Instant::now() + Duration::from_secs(5);
            let utun = loop {
                if let Ok(name) = std::fs::read_to_string(NAME_FILE) {
                    let name = name.trim().to_string();
                    if is_utun_name(&name) && Path::new(&uapi_path(&name)).exists() {
                        break name;
                    }
                }
                if let Some(status) = self.child.as_mut().and_then(|c| c.try_wait().ok().flatten()) {
                    return Err(format!("wireguard-go exited ({status}); see {HELPER_LOG}"));
                }
                if Instant::now() > deadline {
                    return Err("wireguard-go did not create its utun interface within 5 s".into());
                }
                std::thread::sleep(Duration::from_millis(50));
            };
            self.utun = Some(utun.clone());

            uapi(&utun, &uapi_set_body(c))?;
            let addr = c.address.to_string();
            run(IFCONFIG, &[&utun, "inet", &format!("{addr}/{}", c.prefix_len), &addr, "alias"])?;
            run(IFCONFIG, &[&utun, "mtu", &c.mtu.to_string()])?;
            run(IFCONFIG, &[&utun, "up"])?;
            for (ip, len) in &c.allowed_ips {
                let prefix = format!("{ip}/{len}");
                if let Err(e) = run(ROUTE, &["-q", "-n", "add", "-inet", &prefix, "-interface", &utun]) {
                    if !e.contains("File exists") {
                        return Err(e);
                    }
                }
            }
            if !c.dns.is_empty() {
                set_dns(&c.dns)?;
            }
            Ok(())
        }

        fn set_psk(&mut self, peer_b64: &str, psk_b64: &str) -> Reply {
            let Some(utun) = self.utun.clone() else {
                return Reply::err("Unable to access interface: the tunnel is down");
            };
            let result = key32(peer_b64)
                .and_then(|peer| Ok((peer, key32(psk_b64)?)))
                .and_then(|(peer, psk)| uapi(&utun, &uapi_psk_body(&peer, &psk)));
            match result {
                Ok(_) => Reply::ok(""),
                Err(e) => Reply::err(e),
            }
        }

        fn show(&self) -> Reply {
            let Some(utun) = self.utun.as_deref() else {
                return Reply::err("Unable to access interface: the tunnel is down");
            };
            match uapi(utun, "get=1\n\n") {
                Ok(text) => Reply::ok(handshakes_from_uapi(&text)),
                Err(e) => Reply::err(e),
            }
        }

        /// Restores DNS and stops wireguard-go; its utun, and every route
        /// on it, go with it. Safe to call when nothing is up.
        fn down(&mut self) {
            restore_dns();
            if let Some(mut child) = self.child.take() {
                stop(&mut child);
            } else {
                kill_stale();
            }
            if let Some(utun) = self.utun.take() {
                let _ = std::fs::remove_file(uapi_path(&utun));
                log(&format!("down: {utun} removed"));
            }
            let _ = std::fs::remove_file(NAME_FILE);
            let _ = std::fs::remove_file(PID_FILE);
        }

        /// Undoes whatever a helper that was killed outright left behind.
        fn recover(&mut self) {
            restore_dns();
            kill_stale();
            let _ = std::fs::remove_file(NAME_FILE);
        }
    }

    /// SIGTERM (wireguard-go removes its socket and closes the utun), then
    /// SIGKILL if it hasn't gone within 3 s.
    fn stop(child: &mut Child) {
        // SAFETY: kill(2) with our own child's pid.
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if child.try_wait().ok().flatten().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    /// A wireguard-go from a helper that was killed (its pid file is left).
    fn kill_stale() {
        let Some(pid) = std::fs::read_to_string(PID_FILE).ok().and_then(|s| s.trim().parse::<i32>().ok()) else {
            return;
        };
        // Only if that pid is still a wireguard-go, not a reused pid.
        let comm = Command::new("/bin/ps").args(["-p", &pid.to_string(), "-o", "comm="]).output();
        if comm.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim().ends_with("wireguard-go")) {
            log(&format!("stopping a stale wireguard-go (pid {pid})"));
            // SAFETY: kill(2); the pid was checked to be wireguard-go.
            unsafe { libc::kill(pid, libc::SIGTERM) };
            std::thread::sleep(Duration::from_millis(500));
        }
        let _ = std::fs::remove_file(PID_FILE);
    }

    fn uapi_path(utun: &str) -> String {
        format!("/var/run/wireguard/{utun}.sock")
    }

    fn wireguard_go_path() -> Result<PathBuf, String> {
        let exe = std::env::current_exe().map_err(|e| format!("own path: {e}"))?;
        let mut candidates = vec![exe.with_file_name("wireguard-go")];
        // `cargo run` / `tauri dev`: the binary scripts/build-macos-dmg.sh stages.
        if cfg!(debug_assertions) {
            candidates.push(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("macos-bin/wireguard-go-aarch64-apple-darwin"),
            );
        }
        candidates.iter().find(|p| p.is_file()).cloned().ok_or_else(|| {
            format!("wireguard-go is not bundled with the app (looked for {})", candidates[0].display())
        })
    }

    /// One UAPI operation on the interface's control socket.
    fn uapi(utun: &str, body: &str) -> Result<String, String> {
        let path = uapi_path(utun);
        let mut stream = UnixStream::connect(&path).map_err(|e| format!("Unable to access interface {path}: {e}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
        stream.write_all(body.as_bytes()).map_err(|e| format!("UAPI write: {e}"))?;
        let mut reader = BufReader::new(stream);
        let mut out = String::new();
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) if line == "\n" => break,
                Ok(_) => out.push_str(&line),
                Err(e) => return Err(format!("UAPI read: {e}")),
            }
        }
        uapi_errno(&out)?;
        Ok(out)
    }

    fn run(program: &str, args: &[&str]) -> Result<String, String> {
        let out = Command::new(program).args(args).output().map_err(|e| format!("{program}: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(format!(
                "{program} {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }

    /// Saves each service's DNS servers (unless an older backup is still
    /// waiting to be restored), then points every service at `dns`.
    fn set_dns(dns: &[IpAddr]) -> Result<(), String> {
        let services = parse_network_services(&run(NETWORKSETUP, &["-listallnetworkservices"])?);
        if !Path::new(DNS_BACKUP).exists() {
            let backup: Vec<(String, Vec<String>)> = services
                .iter()
                .map(|s| {
                    let current = run(NETWORKSETUP, &["-getdnsservers", s]).unwrap_or_default();
                    (s.clone(), parse_dns_servers(&current))
                })
                .collect();
            std::fs::create_dir_all(STATE_DIR).map_err(|e| format!("{STATE_DIR}: {e}"))?;
            let text = serde_json::to_string_pretty(&backup).map_err(|e| e.to_string())?;
            std::fs::write(DNS_BACKUP, text).map_err(|e| format!("{DNS_BACKUP}: {e}"))?;
        }
        let servers: Vec<String> = dns.iter().map(IpAddr::to_string).collect();
        for s in &services {
            let mut args = vec!["-setdnsservers", s.as_str()];
            args.extend(servers.iter().map(String::as_str));
            run(NETWORKSETUP, &args)?;
        }
        flush_dns_cache();
        Ok(())
    }

    fn restore_dns() {
        let Ok(text) = std::fs::read_to_string(DNS_BACKUP) else { return };
        match serde_json::from_str::<Vec<(String, Vec<String>)>>(&text) {
            Ok(backup) => {
                for (service, servers) in &backup {
                    let mut args = vec!["-setdnsservers", service.as_str()];
                    if servers.is_empty() {
                        args.push("Empty");
                    } else {
                        args.extend(servers.iter().map(String::as_str));
                    }
                    if let Err(e) = run(NETWORKSETUP, &args) {
                        log(&format!("restoring DNS: {e}"));
                    }
                }
                log("DNS restored");
            }
            Err(e) => log(&format!("unreadable DNS backup ({e}); left in place")),
        }
        flush_dns_cache();
        let _ = std::fs::remove_file(DNS_BACKUP);
    }

    fn flush_dns_cache() {
        let _ = Command::new("/usr/bin/dscacheutil").arg("-flushcache").status();
        let _ = Command::new("/usr/bin/killall").args(["-HUP", "mDNSResponder"]).status();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wg_tunnel::{render_config_with, Routing, FULL_TUNNEL_DNS};
    use zeroize::Zeroizing;

    fn rendered(routing: &Routing, endpoint: &str) -> Zeroizing<String> {
        render_config_with(
            &B64.encode([7u8; 32]),
            Ipv4Addr::new(10, 8, 0, 7),
            &B64.encode([0x5a; 32]),
            &Zeroizing::new([1u8; 32]),
            endpoint.parse().unwrap(),
            routing,
            "168.144.73.113:51820".parse().unwrap(),
        )
    }

    #[test]
    fn parses_what_wg_tunnel_writes() {
        let full = Routing::Full { bypass: vec![Ipv4Addr::new(168, 144, 73, 113)], dns: FULL_TUNNEL_DNS.to_vec() };
        let c = parse_conf(&rendered(&full, "127.0.0.1:50123")).unwrap();
        assert_eq!(c.private_key, [7u8; 32]);
        assert_eq!((c.address, c.prefix_len, c.mtu), (Ipv4Addr::new(10, 8, 0, 7), 24, 1358));
        assert_eq!(c.dns, FULL_TUNNEL_DNS.to_vec());
        assert_eq!(c.peer_public_key, [0x5a; 32]);
        assert_eq!(c.preshared_key, Some([1u8; 32]));
        assert_eq!(c.endpoint, "127.0.0.1:50123".parse().unwrap());
        assert_eq!(c.keepalive, 25);
        assert!(c.allowed_ips.len() > 20 && c.allowed_ips.iter().all(|(_, l)| *l > 0));

        let split = parse_conf(&rendered(&Routing::Split, "168.144.73.113:51820")).unwrap();
        assert_eq!(split.allowed_ips, vec![(Ipv4Addr::new(10, 8, 0, 0), 24)]);
        assert!(split.dns.is_empty());
    }

    #[test]
    fn refuses_anything_it_would_not_write() {
        let good = rendered(&Routing::Split, "168.144.73.113:51820").to_string();
        for bad in [
            good.replace("MTU = 1358", "PostUp = touch /tmp/pwned"),
            good.replace("AllowedIPs = 10.8.0.0/24", "AllowedIPs = 10.8.0.0/24; rm -rf /"),
            good.replace("Endpoint = 168.144.73.113:51820", "Endpoint = evil host:1"),
            good.replace("MTU = 1358", "MTU = 1"),
            format!("{good}\n[Peer]\nPublicKey = {}\n", B64.encode([1u8; 32])),
            good.replace("[Interface]", "[Nope]"),
        ] {
            assert!(parse_conf(&bad).is_err(), "accepted:\n{bad}");
        }
    }

    #[test]
    fn the_uapi_set_has_every_field_in_hex() {
        let c = parse_conf(&rendered(&Routing::Split, "168.144.73.113:51820")).unwrap();
        let body = uapi_set_body(&c);
        assert!(body.starts_with("set=1\nprivate_key=0707"));
        assert!(body.contains(&format!("public_key={}\n", "5a".repeat(32))));
        assert!(body.contains(&format!("preshared_key={}\n", "01".repeat(32))));
        assert!(body.contains("endpoint=168.144.73.113:51820\npersistent_keepalive_interval=25\n"));
        assert!(body.ends_with("replace_allowed_ips=true\nallowed_ip=10.8.0.0/24\n\n"));
        assert_eq!(
            uapi_psk_body(&[0x5a; 32], &[2; 32]),
            format!("set=1\npublic_key={}\nupdate_only=true\npreshared_key={}\n\n", "5a".repeat(32), "02".repeat(32))
        );
    }

    #[test]
    fn uapi_get_reads_like_wg_show_latest_handshakes() {
        let get = format!(
            "private_key={}\nlisten_port=51000\npublic_key={}\npreshared_key={}\nendpoint=127.0.0.1:50123\n\
             last_handshake_time_sec=1765200000\nlast_handshake_time_nsec=5\nallowed_ip=10.8.0.0/24\nerrno=0\n",
            "07".repeat(32),
            "5a".repeat(32),
            "01".repeat(32)
        );
        assert!(uapi_errno(&get).is_ok());
        let shown = handshakes_from_uapi(&get);
        assert_eq!(shown, format!("{}\t1765200000\n", B64.encode([0x5a; 32])));
        let age = crate::wg_tunnel::latest_handshake(&shown, &B64.encode([0x5a; 32]));
        assert_eq!(age, Some(std::time::Duration::from_secs(1765200000)));
        assert!(uapi_errno("errno=22\n").is_err());
        assert!(uapi_errno("").is_err());
    }

    #[test]
    fn networksetup_output() {
        let list = "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Thunderbolt Bridge\nUSB 10/100/1000 LAN\n";
        assert_eq!(parse_network_services(list), vec!["Wi-Fi", "USB 10/100/1000 LAN"]);
        assert!(parse_dns_servers("There aren't any DNS Servers set on Wi-Fi.\n").is_empty());
        assert_eq!(parse_dns_servers("192.168.1.1\n2001:db8::1\n"), vec!["192.168.1.1", "2001:db8::1"]);
    }

    #[test]
    fn only_file_arguments_travel_as_contents() {
        let args = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
        assert_eq!(file_args(&args("up /a/qrypt0.conf")), vec!["/a/qrypt0.conf"]);
        assert_eq!(file_args(&args("set qrypt0 peer KEY= preshared-key /a/qrypt0.psk")), vec!["/a/qrypt0.psk"]);
        assert!(file_args(&args("show qrypt0 latest-handshakes")).is_empty());
        assert!(file_args(&args("down")).is_empty());
        assert!(is_utun_name("utun4") && !is_utun_name("utun") && !is_utun_name("utun4; x") && !is_utun_name("en0"));
    }
}
