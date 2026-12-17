"""Demo / evaluation helper: a small port scan of the TEAM'S OWN server, so the
anomaly detector's port-scan layer has something real to catch.

    python scripts/demo_portscan.py [N_PORTS]        # default 50

Opens non-blocking TCP connections to N closed (ufw-dropped) ports
20000..20000+N-1 on the team droplet, holds them in SYN_SENT for 12 s (so the
detector's 5 s connection-table snapshot sees many failed attempts to distinct
ports), then closes them. Prints UTC timestamps to line up with the app's
event log or a recorded trace.

The scan goes through the tunnel: the app's kill switch blocks any other port
on the server's public address, so the probes would never leave this computer.

Used for Member 3's held-out evaluation (evaluation/raw/member2/, Week 11):
the scan was caught on its first tick, credited to `port_scan` (0.95).

The target is fixed to our own server on purpose: never point this at a
machine the team does not own.
"""
import datetime
import socket
import sys
import time

HOST = "10.8.0.1"  # the team's own server, inside the tunnel (connect first), and nothing else
FIRST_PORT = 20000
HOLD_S = 12

n = int(sys.argv[1]) if len(sys.argv) > 1 else 50
if not 1 <= n <= 200:
    sys.exit("N_PORTS must be 1..200")

socks = []
t0 = datetime.datetime.now(datetime.timezone.utc)
for port in range(FIRST_PORT, FIRST_PORT + n):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setblocking(False)
    s.connect_ex((HOST, port))  # returns at once; the SYN goes out and ufw drops it
    socks.append(s)
    time.sleep(0.02)
print(f"scan start {t0:%H:%M:%S}Z: {n} ports {FIRST_PORT}-{FIRST_PORT + n - 1} on {HOST}, holding {HOLD_S}s", flush=True)
time.sleep(HOLD_S)
for s in socks:
    s.close()
print(f"scan end   {datetime.datetime.now(datetime.timezone.utc):%H:%M:%S}Z", flush=True)
