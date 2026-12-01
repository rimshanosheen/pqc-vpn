//! Listening sockets with a clamped TCP MSS (Week 12).
//!
//! **Why.** Member 3's Week 11 step 0a measured a campus path whose MTU is
//! 1438 B and which returns no ICMP "fragmentation needed": a TCP path-MTU
//! *black hole*. Full-size 1448 B segments vanish there and the connection
//! stalls until the sender's black-hole detection steps down (a median 1.98 s
//! on macOS, never on a client without detection).
//! - ML-KEM-1024's `ClientHello` and the server's `ServerHello` (ML-DSA-65
//!   signature, 3309 B) are the first messages large enough to be split into
//!   full-size segments, so 1024 stalled and 512/768 did not.
//! - In emulation, an MSS clamp of 1200 on the server socket removed every
//!   handshake black hole, in both directions, at every level (360/360).
//!
//! Setting `TCP_MAXSEG` on the *listening* socket makes the kernel advertise
//! that MSS in every SYN-ACK and use it for every accepted connection's own
//! segments, so both directions shrink: the client must send ≤ 1200 B segments
//! to us, and we never send more than 1200 B to it. The cost is ~5 % more
//! packets for the handshake bytes, nothing else.
//!
//! The relay (`wg-relay`, port 443) gets the same clamp: it carries the whole
//! WireGuard data plane in one TCP stream, so a black hole there would stall
//! every tunnel packet, not just a handshake.
//!
//! `TCP_MAXSEG` is a Unix socket option; on Windows (dev builds only) the
//! clamp is skipped and reported.

use std::io;
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};

use socket2::{Domain, Protocol, Socket, Type};

/// The server's default MSS clamp (bytes of TCP payload per segment).
/// 1200 leaves room for IPv6 + TCP options under a 1280 B IPv6 minimum MTU,
/// and is what step 0a validated.
pub const DEFAULT_MSS: u32 = 1200;

/// Listen backlog. `std` uses 128; the host is tuned for `somaxconn` 4096
/// (`server/deploy/host-tuning.sh`) and the Week 10 load test bursts.
const BACKLOG: i32 = 1024;

/// What [`bind_listener`] did about the MSS, for the startup banner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MssClamp {
    /// Clamped to this many bytes.
    Clamped(u32),
    /// `--mss 0`: left to the kernel.
    Off,
    /// The platform cannot set `TCP_MAXSEG` on a listener (Windows).
    Unsupported,
}

impl std::fmt::Display for MssClamp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MssClamp::Clamped(m) => write!(f, "{m} B"),
            MssClamp::Off => write!(f, "off (kernel default)"),
            MssClamp::Unsupported => write!(f, "not supported on this platform (Linux server only)"),
        }
    }
}

/// Bind and listen on `addr` with `SO_REUSEADDR` (as `std` does on Unix) and,
/// when `mss` is non-zero and the platform allows it, `TCP_MAXSEG = mss`.
pub fn bind_listener(addr: &str, mss: u32) -> io::Result<(TcpListener, MssClamp)> {
    let sa: SocketAddr = addr
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("{addr}: no address")))?;
    let socket = Socket::new(Domain::for_address(sa), Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    let clamp = set_mss(&socket, mss)?;
    socket.bind(&sa.into())?;
    socket.listen(BACKLOG)?;
    Ok((socket.into(), clamp))
}

#[cfg(unix)]
fn set_mss(socket: &Socket, mss: u32) -> io::Result<MssClamp> {
    if mss == 0 {
        return Ok(MssClamp::Off);
    }
    socket.set_tcp_mss(mss)?;
    Ok(MssClamp::Clamped(mss))
}

#[cfg(not(unix))]
fn set_mss(_socket: &Socket, mss: u32) -> io::Result<MssClamp> {
    Ok(if mss == 0 { MssClamp::Off } else { MssClamp::Unsupported })
}

/// The MSS the kernel will use for `listener` (Unix), for tests and the banner.
#[cfg(unix)]
pub fn listener_mss(listener: &TcpListener) -> io::Result<u32> {
    socket2::SockRef::from(listener).tcp_mss()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_and_accepts() {
        let (l, clamp) = bind_listener("127.0.0.1:0", DEFAULT_MSS).unwrap();
        let addr = l.local_addr().unwrap();
        let _c = std::net::TcpStream::connect(addr).unwrap();
        let (_s, _) = l.accept().unwrap();
        if cfg!(unix) {
            assert_eq!(clamp, MssClamp::Clamped(DEFAULT_MSS));
        } else {
            assert_eq!(clamp, MssClamp::Unsupported);
        }
    }

    #[test]
    fn mss_zero_leaves_the_kernel_default() {
        let (_l, clamp) = bind_listener("127.0.0.1:0", 0).unwrap();
        assert_eq!(clamp, MssClamp::Off);
    }

    /// The clamp is really on the socket, and accepted connections inherit it.
    #[cfg(unix)]
    #[test]
    fn the_clamp_is_set_and_inherited() {
        let (l, _) = bind_listener("127.0.0.1:0", DEFAULT_MSS).unwrap();
        assert!(listener_mss(&l).unwrap() <= DEFAULT_MSS);
        let addr = l.local_addr().unwrap();
        let _c = std::net::TcpStream::connect(addr).unwrap();
        let (s, _) = l.accept().unwrap();
        assert!(socket2::SockRef::from(&s).tcp_mss().unwrap() <= DEFAULT_MSS);
    }

    #[test]
    fn a_bad_address_is_an_error() {
        assert!(bind_listener("not an address", DEFAULT_MSS).is_err());
    }
}
