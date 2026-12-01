//! PQC-VPN server-side handshake responder — reference implementation of
//! `server/PROTOCOL.md` v1.
//!
//! Layering:
//! - [`wire`]            — message framing and encode/decode (`PROTOCOL.md` §3–4)
//! - [`transcript`]      — the byte string the server signs (`PROTOCOL.md` §5.1)
//! - [`kdf`]             — `hybrid_secret` → `{psk, confirm_key}` and the finish MACs (§5.3)
//! - [`identity`]        — the server's long-term ML-DSA-65 key, persisted to disk (§5.2)
//! - [`handshake`]       — server side: `ClientHello` → `ServerHello`
//! - [`client_handshake`]— client side, for the test client and vector emitter
//! - [`registry`]        — multi-peer registry (session ↔ wg peer ↔ address), persisted
//! - [`relay`]           — UDP-over-TCP transport for WireGuard on networks that block it (Week 8)
//! - [`events`]          — session event log (JSON Lines) + tunnel liveness (Week 9)
//! - [`loadgen`]         — load / soak generator with expected outcomes (`load-test` binary, Week 10)
//! - [`report`]          — summaries of the session log (`session-report` binary)
//! - [`status`]          — read-only status page on the tunnel address (Week 11)
//! - [`net`]             — listeners with a clamped TCP MSS against path-MTU black holes (Week 12)
//! - [`guard`]           — replay cache + per-IP rate limit + connection cap (§7, Week 7)
//!
//! The cryptographic primitives are all `vpn_core::crypto` (Member 1's port).
//! This crate adds only the wire protocol around them.

pub mod client_handshake;
pub mod error;
pub mod events;
pub mod guard;
pub mod handshake;
pub mod identity;
pub mod kdf;
pub mod loadgen;
pub mod net;
pub mod registry;
pub mod relay;
pub mod report;
pub mod server;
pub mod status;
pub mod transcript;
pub mod tunnel;
pub mod wire;

pub use error::{HandshakeError, WireError};
