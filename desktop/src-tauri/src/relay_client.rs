//! Member 2's WireGuard-over-TCP relay, run inside the app (Week 9).
//!
//! WireGuard's UDP is blocked on the networks the team uses (eduroam, a
//! mobile hotspot: `PROGRESS.md`, Member 2 Week 8), so the tunnel's
//! `Endpoint` points at this local relay client, which carries each
//! datagram over an obfuscated TCP connection to the server's port 443.
//! Until now the relay was a second terminal (`server/CONNECTING.md` step
//! 3); here it starts with the session and stops with it.
//!
//! It binds an ephemeral loopback port rather than 51820, so it can't clash
//! with a relay someone still has running by hand.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use handshake_server::relay;

/// A running relay client.
pub struct RelayClient {
    local: SocketAddr,
    server: String,
    stop: Arc<AtomicBool>,
    connected: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RelayClient {
    /// Binds a loopback UDP port and starts relaying to `server`
    /// (`host:443`). Connecting happens in the background, with retries.
    pub fn start(server: &str) -> io::Result<Self> {
        let udp = UdpSocket::bind("127.0.0.1:0")?;
        let local = udp.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let connected = Arc::new(AtomicBool::new(false));
        let (s, c, srv) = (Arc::clone(&stop), Arc::clone(&connected), server.to_string());
        let handle = std::thread::Builder::new()
            .name("wg-relay".into())
            .spawn(move || relay::run_client_on(udp, &srv, Duration::from_secs(2), &s, &c))?;
        Ok(Self { local, server: server.to_string(), stop, connected, handle: Some(handle) })
    }

    /// What the WireGuard config's `Endpoint` should be.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The relay server this client talks to.
    pub fn server(&self) -> &str {
        &self.server
    }

    /// Whether a TCP connection to the relay server is open right now.
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }
}

impl Drop for RelayClient {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}
