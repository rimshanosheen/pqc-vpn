# PQC-VPN Handshake Wire Protocol — v1.1 (wire `VER` 0x01, FROZEN)

> **Document version 1.1** (Week 11, 2026-11-30). Versioning rule: the
> **major** number is the wire version: v1.x ⇔ `VER = 0x01`, and every v1.x
> document describes byte-identical handshake messages. A **minor** bump adds
> documentation or a companion interface that does not change the handshake
> bytes: v1.1 adds Appendices A–D (the `wg-relay` transport, the session-log
> schema, the status page, and a checklist for an independent client such as
> a mobile app). An incompatible handshake change is v2.0 with `VER = 0x02`.
> Each appendix carries its own version tag, which can move independently.

**Status:** FROZEN v1 — drafted by Member 2 for the end-of-Week-1 sync
(`TEAM_TIMELINE_PROPOSAL.md` §2 item 1), signed off by the team at the Week 4
checkpoint. All §8 questions are resolved. Any incompatible change from here
bumps `VER` (§9).
**Owner:** Member 2 (server). **Reviewers:** Member 1 (Rust client in `core/protocol/`), Member 3.

This document defines the bytes exchanged between a VPN **client** and the
**PQC handshake server** to establish (or rotate) the quantum-safe secret that
is then installed as a WireGuard Pre-Shared Key. It is deliberately independent
of client platform — the server makes no assumption about whether the peer is
desktop, mobile, or a test script. That property is what makes "mobile-ready
server" checkable rather than aspirational.

Source of truth for the crypto this protocol carries:
`core/src/crypto/hybrid_kem.rs`, `core/src/crypto/auth.rs`,
`contracts/algo_registry.json`.

## Change log (for the Week 4 protocol-stability sync with Member 1)

Everything below has been stable and implemented in `server/handshake-server/`
since Week 2. `VER` is still `0x01`; no incompatible change has been made.

| When | Change | Compatibility |
|---|---|---|
| Week 1 | Initial v1 draft: framing, 6 messages, transcript, key schedule, rekey rule | — |
| Week 2 | Transcript definition pinned to include `client_nonce ‖ server_nonce` (§5.1) — this is the still-open ask to fold back into `core::build_handshake_transcript` (§8 Q1) | additive to `core`'s current function; wire format unchanged |
| Week 3 | `ServerFinish` gained `server_wg_pubkey (32)`, `assigned_ip (4)`, `wg_port (2)` (§4.5) so the client needs no out-of-band tunnel config | **append-only** to one message; a `ServerFinish` reader written to the Week 2 layout would need updating, but no client existed yet |
| Week 4 | No protocol change (containerisation only). This section added. | — |
| Week 5 | New `Error` code `0x09 CAPACITY` (§4.7). Rekey lookup clarified: by `(client_wg_pubkey, session_id)` pair, not `session_id` alone (§4.6). `allowed-ips` always sent on `wg set` (§4.5). | additive error code; no wire-format change |
| Week 7 | §7 replay cache and rate limiting now **enforced** (server-local). A reused `client_nonce` gets `Error(0x06 AUTH_FAILED)`; rate/connection limits get `Error(0x07 RATE_LIMITED)`, which may arrive as the *first* frame before the client sends anything. | no wire-format change, no new codes; a conforming client with random nonces never sees `0x06` from this |
| Week 8 | `wg-relay` (WireGuard over obfuscated TCP, port 443) for networks that block WireGuard's UDP. A separate transport for the WireGuard data plane, not part of this handshake. Specified in Appendix A. | no handshake change |
| Week 9 | Server session log (JSON Lines). Appendix B. | no handshake change |
| Week 11 | Document v1.1: versioning rule above, Appendices A–D, relay test vector (A.5, pinned by `relay::tests::keystream_matches_the_spec_vector`), read-only status page (Appendix C). | no handshake change; `handshake-vectors.json` unchanged |
| Week 12 | Server listeners (51821, relay 443) clamp TCP MSS to 1200; `wg0` MTU 1358 (Appendix D step 4). Fixes ML-KEM-1024 handshakes stalling on a campus path-MTU black hole (Member 3, Week 11 step 0a). | no wire-format change; transport tuning only |
| Week 4 checkpoint sign-off | Status DRAFT → **FROZEN v1**. §8 resolved: nonces and HKDF now live in `vpn_core` and the server uses them (Q1/Q2), identity seed persistence in `vpn_core` (Q7), `REKEY_ESCALATES` approved (Q6), so §4.6 / §6 accept an equal-or-stronger rekey `algo`. | no wire-format change; every frame, transcript, KDF and MAC value in `handshake-vectors.json` unchanged (only its `protocol` status string updated) |

**For Member 1:** build the client side of `core/protocol/` against this document
and verify it against `server/handshake-vectors.json`. The transcript
(`vpn_core::crypto::hybrid_kem::build_handshake_transcript{,_from_bytes}`) and the
key schedule (`vpn_core::crypto::derive_session_keys`) are already shared with
the server, so only framing and the finish MACs need writing client-side.

---

## 1. Relationship to WireGuard

WireGuard is unchanged and does its own Noise handshake on `51820/udp`. This
protocol runs **beside** it as a separate service and only produces the 32-byte
value that both ends load with:

```
wg set <iface> peer <client-wg-pubkey> preshared-key <file>
```

```
          this protocol (51821/tcp)                     WireGuard (51820/udp)
client ───────── ClientHello ─────────▶ server
client ◀──────── ServerHello ───────── server
client ───────── ClientFinish ───────▶ server
                                        both install PSK ──▶ WG tunnel comes up
```

The PSK mixes into WireGuard's handshake, so a quantum adversary who breaks
X25519 (WireGuard's key exchange) still cannot derive the session keys without
also breaking ML-KEM. This is the Mullvad / Tailscale / PQ-WireGuard model.

---

## 2. Transport

| | |
|---|---|
| Protocol | **TCP** |
| Port | **51821/tcp** (proposed; WireGuard keeps 51820/udp) |
| TLS | none — this protocol is self-authenticating (§5). No CA, no cert. |
| Framing | length-prefixed messages, §3 |
| Timeouts | client abandons a handshake after 10 s; server drops a connection idle > 10 s or after `ServerFinish` |
| Connection lifetime | one handshake (or one rekey) per TCP connection, then close |

TCP rather than UDP because `ServerHello` carries a 3309-byte ML-DSA-65
signature plus an ML-KEM ciphertext (768–1568 B) — 4–5 KB total, past a safe
single-datagram size, and the exchange is a strict request/response that gains
nothing from UDP.

---

## 3. Message framing

Every message on the wire:

```
 0        1        2        3        4                         4+len
 +--------+--------+--------+--------+--------------------------+
 | VER    | TYPE   | LENGTH (u16, big-endian)                  | PAYLOAD (LENGTH bytes)
 +--------+--------+--------+--------+--------------------------+
```

| Field | Size | Notes |
|---|---|---|
| `VER` | 1 | protocol version. `0x01` for this document. Receiver rejects any other value with `Error(UNSUPPORTED_VERSION)`. |
| `TYPE` | 1 | message type, §4 |
| `LENGTH` | 2 | payload length in bytes, big-endian, ≤ 8192 |
| `PAYLOAD` | `LENGTH` | type-specific, §4 |

Payload fields that vary in size (public keys, ciphertext, signature) are each
written as `u16 length ‖ bytes`. Fixed-size fields (nonces, session id, the
1-byte algorithm code) are written raw. All integers big-endian.

`TYPE` values:

| Value | Message | Direction |
|---|---|---|
| `0x01` | `ClientHello` | client → server |
| `0x02` | `ServerHello` | server → client |
| `0x03` | `ClientFinish` | client → server |
| `0x04` | `ServerFinish` | server → client |
| `0x05` | `RekeyRequest` | client → server |
| `0xEE` | `Error` | either |

---

## 4. Messages

### 4.1 Algorithm codes

One byte, matching `contracts/algo_registry.json` `action_index`:

| Code | Algorithm |
|---|---|
| `0x00` | ML-KEM-512 |
| `0x01` | ML-KEM-768 |
| `0x02` | ML-KEM-1024 |

`action_index 3` (`rekey-now`) is **not** an on-wire algorithm — a rekey re-runs
the handshake at the algorithm already in force or a stronger one, never a
weaker one (§6). HQC-256 is reserved for a
future `0x03` if `algo_registry` enables it.

### 4.2 `ClientHello` (0x01)

| Field | Size | Meaning |
|---|---|---|
| `algo` | 1 | requested algorithm code (§4.1) |
| `client_nonce` | 32 | fresh random, this handshake only |
| `client_wg_pubkey` | 32 | the peer's WireGuard public key — tells the server which peer this secret is for |
| `client_x25519_pub` | `u16 ‖ 32` | classical half |
| `client_mlkem_pub` | `u16 ‖ N` | ML-KEM encapsulation key (`N` = 800 / 1184 / 1568 by `algo`) |

### 4.3 `ServerHello` (0x02)

| Field | Size | Meaning |
|---|---|---|
| `algo` | 1 | algorithm the server accepted — MUST equal the requested `algo` or the message is an `Error` instead (no silent downgrade) |
| `session_id` | 16 | server-assigned, used to correlate a later `RekeyRequest` |
| `server_nonce` | 32 | fresh random |
| `server_x25519_pub` | `u16 ‖ 32` | server's ephemeral classical half |
| `mlkem_ciphertext` | `u16 ‖ N` | ML-KEM encapsulation to `client_mlkem_pub` (`N` = 768 / 1088 / 1568) |
| `signature` | `u16 ‖ 3309` | ML-DSA-65 signature over the transcript (§5) |

### 4.4 `ClientFinish` (0x03)

| Field | Size | Meaning |
|---|---|---|
| `session_id` | 16 | echoed from `ServerHello` |
| `client_tag` | 32 | `HMAC-SHA256(confirm_key, "client finished" ‖ transcript)` — proves the client derived the same hybrid secret |

On a valid `client_tag` the server installs the PSK for `client_wg_pubkey` and
replies `ServerFinish`.

### 4.5 `ServerFinish` (0x04)

| Field | Size | Meaning |
|---|---|---|
| `session_id` | 16 | |
| `server_tag` | 32 | `HMAC-SHA256(confirm_key, "server finished" ‖ transcript)` |
| `server_wg_pubkey` | 32 | the server's WireGuard public key (raw, not base64) |
| `assigned_ip` | 4 | IPv4 address the server assigned this peer inside the tunnel |
| `wg_port` | 2 | UDP port the server's WireGuard listens on (big-endian) |

Only after `server_tag` verifies does the client trust the tunnel parameters.
It then brings its WireGuard interface up with `Address = assigned_ip`,
`Peer.PublicKey = server_wg_pubkey`, `Peer.PresharedKey = psk` (§5.3),
`Peer.Endpoint = <handshake host>:wg_port`. The PSK is **never** on the wire —
both sides derived it. Both sides close the TCP connection.

The server installs the peer on its side before sending `ServerFinish`
(`wg set <iface> peer <client_wg_pubkey> preshared-key … allowed-ips
assigned_ip/32`, where `client_wg_pubkey` came from `ClientHello` §4.2). The
`allowed-ips` argument is always sent — on a rekey it re-sets the same value, a
no-op.

**Server-side peer/session tracking (Week 5).** The server keeps a registry
keyed by `client_wg_pubkey`: one `Peer` = `{assigned_ip, session_id, algo,
timestamps, rekey count}`. A fresh `ClientHello` from a **known** pubkey
*replaces* that peer's session (new `session_id`, new PSK, same `assigned_ip`) —
this is how an algorithm change §6 is done. The registry is persisted (no PSKs)
and, on startup, reconciled against the live interface: `wg` peers the registry
does not know are removed.

### 4.6 `RekeyRequest` (0x05)

Identical body to `ClientHello`, plus a leading `session_id` (16). The server
looks the peer up by **`client_wg_pubkey`** and checks the supplied `session_id`
matches that peer's current session; if the pubkey is unknown or the
`session_id` is stale → `Error(UNKNOWN_SESSION)`. It then responds with
`ServerHello` / expects `ClientFinish` as normal, and swaps the peer's PSK
**without** removing the peer, so the tunnel does not drop (§6).

`algo` rule (`REKEY_ESCALATES`, approved — §8 Q6):
- **downgrade is always rejected** — `algo` weaker than the session's in-force
  algorithm → `Error(ALGO_MISMATCH)`. A step down in strength is a full new
  handshake (`ClientHello`), never a rekey.
- `algo` **equal to** in-force: allowed.
- `algo` **stronger than** in-force: allowed. The handshake runs at the
  requested level and the session's in-force algorithm is raised to it.

### 4.7 `Error` (0xEE)

| Field | Size | Meaning |
|---|---|---|
| `code` | 1 | see below |
| `message` | `u16 ‖ ≤256` | UTF-8, human-readable, non-authoritative |

| Code | Meaning |
|---|---|
| `0x01` | `UNSUPPORTED_VERSION` |
| `0x02` | `MALFORMED` |
| `0x03` | `ALGO_REJECTED` (server policy will not do the requested level) |
| `0x04` | `UNKNOWN_SESSION` (rekey for a session the server has no record of) |
| `0x05` | `ALGO_MISMATCH` (rekey `algo` ≠ in-force algo) |
| `0x06` | `AUTH_FAILED` (client tag did not verify) |
| `0x07` | `RATE_LIMITED` |
| `0x08` | `INTERNAL` |
| `0x09` | `CAPACITY` (server at `--max-peers`; new peer refused — Week 5) |

---

## 5. Authentication & key schedule

### 5.1 Transcript

Byte string both sides compute identically, via the one shared function
`vpn_core::crypto::hybrid_kem::build_handshake_transcript_from_bytes` (the typed
client-side `build_handshake_transcript` delegates to it):

```
transcript =
    "PQC-VPN-HANDSHAKE-v1"            (20 bytes, ASCII, no NUL)
  ‖ algo_name                        ("ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024")
  ‖ client_nonce                     (32)
  ‖ server_nonce                     (32)
  ‖ client_x25519_pub                (32)
  ‖ client_mlkem_pub                 (800 | 1184 | 1568)
  ‖ server_x25519_pub                (32)
  ‖ mlkem_ciphertext                 (768 | 1088 | 1568)
```

### 5.2 Server identity

The server has one long-term **ML-DSA-65** identity keypair, generated once
(`ServerAuthenticator::generate`). Its public key (1952 B) is **pinned in the
client** — shipped in the installer / config file, never fetched at runtime,
never TOFU. `signature` in `ServerHello` is `sign(identity_sk, transcript)`.

The client MUST verify `signature` against the pinned key **before** deriving
any secret or sending `ClientFinish`. This is the whole MitM defence: an
attacker can relay or substitute `server_x25519_pub` / `mlkem_ciphertext`, but
cannot produce a signature over the modified transcript.

### 5.3 Hybrid secret → PSK

```
hybrid_secret = SHA256(x25519_shared ‖ mlkem_shared)      // core, unchanged, 32 B

ikm  = hybrid_secret
salt = client_nonce ‖ server_nonce
psk         = HKDF-SHA256(ikm, salt, info = "pqc-vpn wg psk",   L = 32)
confirm_key = HKDF-SHA256(ikm, salt, info = "pqc-vpn confirm",  L = 32)
```

`psk` is what goes to `wg set ... preshared-key`. `confirm_key` keys the
`ClientFinish` / `ServerFinish` tags. Deriving two independent keys via HKDF
rather than reusing the raw secret keeps the confirmation MAC from ever exposing
anything about the PSK.

---

## 6. Rekey semantics

Base rule (`INTERFACE_FREEZE_PROPOSAL.md` §2.1): `rekey-now` means **rotate key
material** — the client sends `RekeyRequest` with the existing `session_id`, the
server runs a fresh handshake, derives a new `psk`, and updates the existing
peer's preshared key. The server MUST NOT `wg set ... remove` the peer or force
the tunnel down; WireGuard picks up the new PSK on its next handshake.

**Amendment — `REKEY_ESCALATES` (`contracts/DECISIONS.md` Decision 1, approved
at the Week 4 checkpoint):** Member 3's Week 3 work found the RL policy asks for
`rekey-now` on ~75% of high-threat states, some of which actually need a
stronger KEM. The client therefore rekeys at the *stronger* of {in-force
algorithm, the policy's top choice} — never weaker. A rekey can legitimately
arrive at a higher algorithm than the session started with.

Server rule: accept `RekeyRequest.algo >= in_force`, do the handshake at the
requested level, swap the PSK, and raise the session's in-force algorithm to the
new level (`registry.rs::Registry::rekey`). A **downgrade** is never a rekey, and
"when to rotate" vs "how strong" remain the client's decisions — the server just
responds.

A downgrade is a full new handshake: new `ClientHello`, new `session_id`, then
the client points its WireGuard at the new PSK.

---

## 7. Replay & rate limiting (enforced since Week 7)

- `client_nonce` / `server_nonce` make every transcript unique, so a recorded
  `ServerHello` cannot be replayed into a new handshake (its signature is bound
  to the client's fresh nonce and ephemeral keys). Symmetrically, a recorded
  `ClientHello` / `RekeyRequest` can never *complete*: the replayer lacks the
  client's ephemeral secrets and cannot produce a valid `ClientFinish`.
- The server enforces three server-local checks (`handshake-server`'s `guard`
  module), all before any ML-KEM / ML-DSA work:

  | check | when | default | on failure |
  |---|---|---|---|
  | `client_nonce` replay cache | message 1 (`ClientHello`, or the hello inside `RekeyRequest`) | 2-minute window | `Error(0x06 AUTH_FAILED)` |
  | per-source-IP token bucket | on accept | burst 20, refill 30/min | `Error(0x07 RATE_LIMITED)` |
  | concurrent connection cap | on accept | 64 | `Error(0x07 RATE_LIMITED)` |

  The nonce is recorded on receipt, not on completion, so even an abandoned
  hello cannot be replayed. A reused nonce maps to `AUTH_FAILED` because the
  frozen v1 code table has no replay code and the handshake cannot be shown
  to be fresh; a client using 32 random bytes per hello never triggers it.
  The rate-limit defaults are deliberately generous: several clients behind
  one NAT share one source IP. All are overridable
  (`--replay-window-secs`, `--rate-burst`, `--rate-per-min`, `--max-conns`).
- **Client note:** a refused-on-accept connection receives the `Error` frame
  *before* sending anything. A client should read whatever the server sends
  rather than assume its own `ClientHello` write succeeds first. `0x07` is
  transient — retry with backoff. Since Week 10 the server half-closes and
  drains a refused connection instead of closing it outright. A client that
  has already sent its hello used to get a TCP reset that could destroy the
  `Error` frame; now it reliably reads `0x07`. The load test found this.
- Both tracking tables are size-bounded; when full of unexpired entries the
  server refuses new handshakes (`0x07`) rather than grow without limit.

---

## 8. Resolved questions (Week 4 checkpoint sign-off)

Kept as a record of what was asked at the freeze and what was decided.

1. **Nonces in the transcript — yes, done.** `vpn_core`'s transcript builder
   takes `client_nonce ‖ server_nonce` right after the algorithm name (Member 1,
   Week 4). The server builds its transcript through the same function
   (`build_handshake_transcript_from_bytes`), so the two cannot drift.
2. **HKDF location — in `vpn_core`, done.**
   `vpn_core::crypto::derive_session_keys(hybrid_secret, client_nonce,
   server_nonce)`; the server's `kdf::derive` now calls it. The finish MACs stay
   in the server crate until `core::protocol` (Week 6) needs them client-side.
3. **ML-KEM key ownership — keep the code.** The client holds the ephemeral
   ML-KEM keypair, the server encapsulates, and the server signs the whole
   transcript (covering both ephemeral X25519 keys, the ML-KEM public key and the
   ciphertext). Strictly stronger than "the server signs its ML-KEM public key";
   the proposal wording is corrected in `RL_PQC_VPN_Proposal_v2.md`.
4. **Port — `51821/tcp` approved.**
5. **Client identification — the WireGuard public key is the peer identity** for
   this quarter. A separate enrolment step is out of scope (future work).
6. **`REKEY_ESCALATES` — approved** (`contracts/DECISIONS.md` Decision 1). A rekey
   may carry an equal or stronger algorithm, never a weaker one (§4.6, §6).
7. **Identity persistence in `core` — done.**
   `ServerAuthenticator::{to_seed_bytes, from_seed_bytes}` exist; the server's
   `identity` module wraps `ServerAuthenticator` and no longer uses `ml-dsa`
   directly. Persisted seeds are unchanged, so the pinned key on the droplet
   stays valid.

## Reference implementation

The Week 2 server-side implementation of this document lives in
`server/handshake-server/` (built on `vpn_core::crypto`). Deterministic test
fixtures — framing, transcript, KDF, MAC — are in `server/handshake-vectors.json`
(generated by `cargo run -p handshake-server --bin emit-vectors`), for Member 1
to verify the client side of `core/protocol/` against the same bytes, the same
way `contracts/*_vectors.json` work.

---

## 9. What is frozen (signed off at the Week 4 checkpoint)

- Message types, header format, field order and encoding (§3, §4).
- The transcript definition and signing rule (§5.1, §5.2).
- The key schedule (§5.3) and rekey rule (§6).

**Not frozen:** the Week 7 replay/rate-limit tuning constants, the `Error`
message strings, and the server's algorithm-acceptance policy (which levels it
is willing to serve) — those are server config, not wire format.

Versioned: any incompatible change bumps `VER` to `0x02` and gets a
`PROTOCOL.md` v2. Member 2 maintains this document (`TEAM_TIMELINE_PROPOSAL.md`
Week 11).

---

## Appendix A — `wg-relay`: WireGuard over obfuscated TCP (transport v1)

**What and why.** Some networks (seen on university eduroam and a 4G hotspot,
Week 8) drop WireGuard's UDP and reset TCP streams that *contain* recognisable
WireGuard packets. The relay carries WireGuard's UDP datagrams over a TCP
connection whose bytes look uniformly random. It is **camouflage, not
security**: the key is a public constant. Confidentiality and integrity come
only from WireGuard itself, keyed with the PSK from this protocol. The relay
never sees plaintext.

```
WireGuard ──UDP──► relay client ══TCP :443 (obfuscated)══► relay server ──UDP──► wg0 (127.0.0.1:51820)
(Endpoint = 127.0.0.1:<local port>)
```

The handshake (§2–§6) is unchanged and still goes to TCP 51821 directly. Only
the WireGuard data plane uses the relay. With the relay, the client's
WireGuard `Endpoint` is the relay client's local UDP socket, and the server
sees the peer's endpoint as `127.0.0.1:<port>`.

### A.1 Connection opening

1. The client opens TCP to the relay port (team server: `168.144.73.113:443`)
   and sends `nonce_c`: 16 random bytes, in the clear.
2. The server replies with `nonce_s`: 16 random bytes, in the clear. It closes
   the connection if `nonce_c` does not arrive within 10 s.
3. From then on each direction is an independent stream of frames.

### A.2 Keystream (one per direction)

```
LABEL = "pqc-vpn wg-relay obfuscation v1"          (31 ASCII bytes, no NUL)
up   (client → server): nonce = nonce_c, dir = 0x00
down (server → client): nonce = nonce_s, dir = 0x01
block_i = SHA-256(LABEL ‖ nonce ‖ dir ‖ u64_be(i)),  i = 0, 1, 2, …
keystream = block_0 ‖ block_1 ‖ …
```

The keystream runs continuously across frame boundaries for the whole life of
the connection. Every byte after the nonces (headers, datagrams, padding) is
XORed with the next keystream byte of its direction.

### A.3 Frame (before XOR)

| Field | Size | |
|---|---|---|
| `len` | 2 (u16 BE) | datagram length, `1 ..= 65535` |
| `pad` | 1 | padding length, `0 ..= 63` |
| `datagram` | `len` | exactly one WireGuard UDP datagram |
| `padding` | `pad` | random bytes, discarded by the reader |

A reader closes the connection on `len = 0` or `pad > 63`. Writers should
choose `pad` uniformly at random: WireGuard's fixed 148/92-byte handshake
sizes must not show on the wire.

### A.4 Behaviour

- One TCP connection carries one WireGuard peer. The server gives each
  connection its own UDP socket toward wg0, so WireGuard sees a distinct source
  port and its endpoint roaming handles reconnects.
- The server forwards **only** to its local WireGuard port. It is not a
  general proxy.
- A connection idle in both directions for 180 s is closed.
  `PersistentKeepalive = 25` keeps a live tunnel well inside that.
- A client should reconnect with backoff when the TCP connection drops. A UDP
  "port unreachable" from the local WireGuard (Windows `WSAECONNRESET` /
  10054, Linux `ECONNREFUSED`) is not a reason to drop the TCP connection.
- Server limit: 64 concurrent relay connections.

### A.5 Test vector

`nonce = 00 01 02 … 0f` (16 bytes):

| | bytes (hex) |
|---|---|
| up keystream, block 0 | `dd7a94fe5769f31a6b225a7070e69e1d01475c694be8816d351221646dc6b21a` |
| up keystream, block 1 | `eb7df9c6767df11fda8b1f89860304b34326e7e1683c85fe50f4ae3064e7ebbc` |
| down keystream, block 0 | `a7a32ff8b51732873ad81b210bc24ab14dae2d84958a83bfd973c549b9d35fc1` |
| first upstream frame `00 05 00 "hello"` after XOR | `dd7f949632059f75` |

Reference implementation: `server/handshake-server/src/relay.rs` (client and
server; `wg-relay client|server` binary).

## Appendix B — Session log (schema v1)

The server writes one JSON object per line for every session-level event to
`/var/lib/pqc-vpn/sessions.jsonl` (root-only on the droplet; rotated at 20 MB,
5 backups). **`server/SESSION_LOG.md` is the normative schema**; this appendix
is a summary.

- Every record has `v` (schema version, `1`), `ts_ms` (Unix milliseconds) and
  `event`, plus that event's fields.
- Events:
  - `server_start`, `handshake`, `rekey`;
  - `rejected` (a protocol `Error` was sent);
  - `refused` (turned away by the §7 guard);
  - `aborted` (the client vanished mid-handshake);
  - `tunnel_up` / `tunnel_down` (WireGuard's own handshakes; down = none for
    180 s, or `reason: "peer_removed"`);
  - `evicted`.
- Peers are identified by their base64 WireGuard public key (`peer`). Session
  ids appear in the log but **never** on the status page (Appendix C).
- PSKs, KEM secrets and the identity seed are never logged.
- Additive fields keep `v: 1`. A removed or retyped field bumps `v`.

## Appendix C — Status page (API v1)

Read-only HTTP on the **tunnel address only**: `http://10.8.0.1:8080/`. It is
reachable from a connected client and not from the internet; ufw allows 8080
on `wg0` only. Started by `handshake-server --status-bind 10.8.0.1:8080`.

| Path | Response |
|---|---|
| `GET /status.json` | the document below (`application/json`) |
| `GET /healthz` | `ok` |
| `GET /` | an HTML page that renders `/status.json` every 5 s |
| anything else | `404`; non-GET methods `405` |

```json
{
  "v": 1, "server_time_ms": 1796060000000, "health": "ok",
  "server": { "version": "0.1.0", "commit": "1fc6852", "started_ms": 1796056400000,
              "uptime_s": 3600, "psk_install": "wg set wg0",
              "tunnel_cidr": "10.8.0.0/24", "max_peers": 64 },
  "counts": { "peers": 2, "tunnels_up": 1 },
  "peers": [ { "peer": "<base64 WireGuard public key>", "assigned_ip": "10.8.0.3",
               "algo": "ML-KEM-768", "tunnel": "up",
               "last_wg_handshake_s": 12, "rx_bytes": 7540, "tx_bytes": 9120,
               "session_age_s": 600, "last_pqc_s": 590, "rekeys": 1 } ],
  "recent_events": [ { "v": 1, "ts_ms": 1796059990000, "event": "rekey",
                       "peer": "<base64 key>", "algo": "ML-KEM-768", "…": "…" } ]
}
```

**`health`:**
- `ok`;
- `degraded` when the server cannot read `wg show`. The tunnel fields are then
  `null`.

**Peer `tunnel`:**
- `up`: a WireGuard handshake within 180 s;
- `down`: an older handshake;
- `never`: the peer has never handshaken;
- `null`: unknown.

**`recent_events`** are the latest ≤ 50 session-log records (Appendix B),
oldest first.

**Never included:**
- `session_id`. With the public key it is what a `RekeyRequest` is matched on
  (§4.6), so publishing it would let a reader replace another client's PSK.
- PSKs and the identity seed.

Additive fields keep `v: 1`.

## Appendix D — Writing an independent client (e.g. mobile)

What a new client needs, in order. Everything else is server-side.

1. **Pin the server.** Embed the ML-DSA-65 verifying key (`server-vk.hex`, 1952
   bytes) and reject any `ServerHello` whose signature does not verify (§5.2).
   There is no trust-on-first-use.
2. **Generate a WireGuard key pair once** and keep it. The server keys peers by
   WireGuard public key, so a stable key keeps the same tunnel address across
   reconnects (§4.5, `new_peer: false` in the log).
3. **Handshake over TCP 51821:** `ClientHello` → `ServerHello` → `ClientFinish`
   → `ServerFinish` (§4).
   - Use a fresh random `client_nonce` every time. A reused one is rejected
     with `0x06` (§7).
   - Verify the transcript signature and the finish MAC.
   - Check your implementation against `server/handshake-vectors.json` before
     talking to the real server.
4. **Configure WireGuard** from `ServerFinish`:
   - `PrivateKey`: your key;
   - `Address`: `assigned_ip/24`;
   - `[Peer] PublicKey`: `server_wg_pubkey`;
   - `PresharedKey`: the derived PSK (§5.3);
   - `Endpoint`: `<server>:wg_port`, or the local relay socket (Appendix A);
   - `AllowedIPs`: `10.8.0.0/24` for split tunnel. For a full tunnel, exclude
     the server's own address so the handshake and the relay never enter the
     tunnel they carry;
   - `PersistentKeepalive = 25`;
   - `MTU = 1358` (Week 12). WireGuard's default 1420 silently loses packets
     on a measured campus path of MTU 1438 that sends no ICMP back. The server
     runs `wg0` at 1358 and clamps the MSS of forwarded TCP.
5. **Rekey** with `RekeyRequest` (§4.6, §6) on the same TCP port: the same
   WireGuard key and the current `session_id`, at an equal or stronger
   algorithm. Then hot-swap the PSK in WireGuard. The tunnel stays up.
6. **Handle errors** (§4.7). `0x07 RATE_LIMITED` may arrive as the first frame,
   before you send anything; back off and retry. `0x04 UNKNOWN_SESSION` on a
   rekey means do a full handshake instead.
7. **Detect a dead tunnel and recover.** No WireGuard handshake for about 180 s
   while you expect traffic means the server lost your peer (for example a
   server restart). Do a new full handshake with the same WireGuard key; you
   get the same address back.
8. **If WireGuard's UDP is blocked,** run the Appendix A relay. Test the relay
   against the A.5 vector first.
9. **Verify end to end:**
   - `ping 10.8.0.1`;
   - `GET http://10.8.0.1:8080/status.json` lists your key as `tunnel: "up"`;
   - for the Windows reference client, `scripts/acceptance.ps1` runs the full
     check.
