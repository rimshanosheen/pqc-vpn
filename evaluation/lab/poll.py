#!/usr/bin/env python3
"""Snapshot the TCP table every STEP s to OUT (lab only: it logs lab addresses).
Line: [time, read cost in ms, {"localport>ip:port": state}], ports as the kernel's hex."""
import json, sys, time
step, out = float(sys.argv[1]), open(sys.argv[2], "w")
nxt = time.time()
while True:
    a = time.time(); snap = {}
    for x in open("/proc/self/net/tcp").read().splitlines()[1:]:
        f = x.split()
        if f[3] != "0A":
            snap[f[1].split(":")[1] + ">" + f[2]] = f[3]
    out.write(json.dumps([a, round(1e3 * (time.time() - a), 3), snap]) + "\n"); out.flush()
    nxt += step; time.sleep(max(0, nxt - time.time()))
