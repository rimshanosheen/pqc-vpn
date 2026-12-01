# Week 11 step 0a: is "1024 doesn't get through" a learning problem? (Member 3)

**No. It is a TCP path-MTU black hole that a one-line MSS clamp removes.**
Deliverability is dropped from the RL agent's job.

## Raw material

All from Week 10's campus cell. Nothing new was run against any server.

- `evaluation/raw/net/vm-wan-campus-pmtu.txt`: DF ping from the Mac.
- `evaluation/raw/pcap/vm-wan-campus-{client,server}.pcap`.
- `evaluation/raw/hs/vm-wan-campus.jsonl`: 320 timed handshakes.

## Findings

1. **Path MTU is 1438 B upstream, and no ICMP comes back.** A DF ping with a
   1410 B payload (1438 B IP) gets through; 1412 B (1440 B IP) is lost, to
   both the droplet and 1.1.1.1.
2. **The handshake is TCP, so only the size of the first segment matters.**
   The server advertises MSS 1460, so the client sends 1500 B IP packets.
   ClientHello TCP payloads: 512 = 905 B, 768 = 1289 B, 1024 = 1673 B.
   Only 1024's exceeds one segment, and its 1448 B head becomes a 1500 B
   packet, larger than the 1438 B path.
3. **Server capture, every handshake:**
   - 64/64 ML-KEM-1024 handshakes: the head segment never arrived. The tail
     (225 B) arrived first.
   - 63 of those 64: the head was re-sent as a 1188 B segment (MSS 1200)
     after a median **1.98 s** (min 1.78, max 4.26). That is macOS TCP
     black-hole detection (`net.inet.tcp.pmtud_blackhole_detection=1`,
     `pmtud_blackhole_mss=1200`). The VM's NAT proxies TCP through the Mac's
     own stack: the VM sees MSS 65479 in its SYN-ACK.
   - 0/128 ML-KEM-512 and 768 handshakes lost anything. Their whole
     ClientHello fits in one segment.
   - No client segment with more than 1289 B of payload ever reached the
     server.
4. **Timing:** 1024 p50 is 2678 ms against 500 ms for 768 in the no-loss
   blocks. The difference is the ~2 s retransmission, not cryptography.

## Engineering fix (not mine to apply)

Clamp the handshake connection's MSS to 1200. Segments of exactly that size
are proven, in the capture above, to cross this path (63/63).

- **Server side (recommended):** `TCP_MAXSEG` = 1200 on the
  `server/handshake-server` listening socket. The SYN-ACK then advertises
  MSS 1200, and every client OS sends at most 1240 B IP packets, with no
  client change. This is Member 2's code.
- **Client side:** `TCP_MAXSEG` before `connect` in
  `core/src/protocol/transport.rs` (Member 1's code). It works on
  Linux/macOS/Android. Windows support is not verified.

## Weak points, stated

- **Linux and Windows clients would likely fail outright** (10 s timeout)
  on this network rather than stall 2 s. Both OSes ship black-hole detection
  off (`tcp_mtu_probing=0`, `EnablePMTUBHDetect=0`). This is inferred from
  OS defaults, **not measured**.
- **The fix is not yet run end to end.** The evidence that MSS 1200 crosses
  is the 63 fallback retransmissions, not a clamped handshake. Verify by
  re-running the campus cell after the clamp: expect 1024 p50 near 768's.
- **Possible separate data-plane issue:** the code sets no WireGuard
  interface MTU (default 1420, so outer packets up to 1480 B). Large tunnel
  packets may black-hole on this network too, regardless of KEM. Not
  measured; for Member 2.

## Consequence for the RL agent

A network where 1024 stalls is a fixed property of that path, fixed by
the clamp. It is not a trade-off to learn. The RL's job narrows to
**timing**: when to escalate, de-escalate and rekey on noisy path
evidence, with each switch costing a handshake.
