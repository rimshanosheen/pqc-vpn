#!/usr/bin/env python3
"""Open connections to 'host:port' args spread over SPREAD s, hold them to TOTAL s."""
import socket, sys, time
spread, total, start, socks = float(sys.argv[1]), float(sys.argv[2]), time.time(), []
for a in sys.argv[3:]:
    h, p = a.rsplit(":", 1); s = socket.socket(); s.setblocking(False); s.connect_ex((h, int(p))); socks.append(s)
    time.sleep(spread / len(sys.argv[3:]))
time.sleep(max(0, total - (time.time() - start)))
