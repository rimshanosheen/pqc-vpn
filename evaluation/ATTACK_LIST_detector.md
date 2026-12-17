# What the detector should and cannot catch (Member 3, 2026-12-17)

Scope: the desktop app as shipped. It always uses the full tunnel, reads OS
counters every 5 s, and has no packet capture. Numbers marked *tuning* come
from the three benign tuning recordings (90 min, two laptops, no VPN tunnel
of ours).

## What this data contains

Per 5 s tick: CPU, one ping, total bytes up and down, packets, new and failed
TCP connections, count of distinct destination ports, retransmit rate, DNS
server. It does **not** contain destination addresses, which program sent the
traffic, or anything about packet contents. On macOS the connection,
retransmit and DNS fields are empty.

## Attacks that matter to a VPN user

| # | Attack | Matters because | Can this data show it? | Verdict |
|---|---|---|---|---|
| A1 | Malware on this machine scans many **ports**, fast | infected machine | yes | keep (works today) |
| A2 | Same, **slowly** (10 ports / 5 s) | real tools do this by default settings | **yes, with a longer window**: 120 ports a minute against a benign worst minute of 13 *(tuning; per-tick counts summed)* | fix |
| A3 | **One port, many hosts** (worm, credential spraying) | most common worm behaviour | **partly**: failed connections show it (benign worst minute: 10). Distinct *hosts* are not recorded | fix with failures; ask Member 1 for a host count |
| A4 | Bulk data theft, fast | direct loss | volume yes, intent **no** (see below) | reword |
| A5 | Bulk data theft, slow (200 KB/s) or hidden behind downloads | direct loss | volume yes: 60 MB in 5 min against a benign worst of 22 MB *(tuning)*; intent **no** | reword |
| A6 | Rogue DNS server | redirects the user | Windows only, and only as "it changed" | keep |
| A7 | Relay on the path that adds **variable** delay | may be recording traffic | partly | keep, modest claim |
| A8 | Relay that adds a **steady** delay | same | **no** (see below) | declare undetectable |
| A9 | Passive recording ("harvest now, decrypt later") | the threat this VPN exists for | **no. It leaves no trace on the client** | declare; answered by ML-KEM-1024 and key rotation, not detection |
| A10 | Beaconing to a control server | infected machine | not from 5 s totals; needs packets or destinations | declare out of scope |
| A11 | Server or tunnel impersonation | total compromise | not the detector's job: the handshake's | Members 1 and 2 |

## Three limits that no threshold can fix

**1. Problems 2 and 4 contradict each other with today's inputs.** A 200 KB/s
theft and a 200 KB/s cloud backup produce the same byte counts. Any rule that
catches more of the first flags more of the second. Telling them apart needs
*where* the data goes or *which program* sends it. Until then the honest
output is "large upload in progress", a notice, not a threat. It should not
shorten the key's life either: a new key does nothing against theft from the
machine itself.

**2. A steady +200 ms relay (problem 3) cannot be told from an ordinary route.**
Present from the start, it looks the same as a more distant server. Starting
mid-session, it looks like congestion: on the hotspot the one-minute median
latency moved between 66 and 217 ms with nothing injected *(tuning)*, a
swing of 151 ms. An attacker can also relay with almost no added delay. We
should claim only "unstable path", never "relay detected".

**3. Scans of closed ports are mostly invisible.** The app compares TCP tables
5 s apart. A closed port answers within one round trip, so the attempt appears
and vanishes between two looks. Only ports that drop packets stay visible.
The existing scan test used dropped ports only, so it tested the easy case.
Fixing it needs OS event tracing (Member 1) or packet capture.

## Simulated claims, and what still has to be confirmed on real traffic

Problems 1-4 were shown by feeding made-up numbers to the detector functions.
They prove the rule's arithmetic, not what real `nmap` or a real upload
produces through the tunnel. The pre-registration's captures test that.

**Update, 2026-12-17:** tested with real attacks in `LAB_ATTACK_RESULTS.md`. A1 is
wrong above: the detector also misses *fast* real `nmap` scans of firewalled hosts
(0/5). A2 and A3 need a count of distinct ports and hosts over a minute.
