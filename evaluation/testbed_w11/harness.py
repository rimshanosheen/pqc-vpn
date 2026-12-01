#!/usr/bin/env python3
"""
Week 11 step 0b testbed harness (Member 3). Runs inside the client
container; design fixed by evaluation/PREREGISTRATION_switch_cost.md.

Every switch does what the product does: the PQC handshake (Member 2's
test-client, unmodified), then `wg set <if> peer <server> preshared-key
<file>`, the exact command of desktop/src-tauri/src/wg_tunnel.rs rotate_psk.
Events go to /out/events.jsonl (CLOCK_REALTIME, the same clock as the server
container's pcap). A 100 Hz echo through the tunnel goes to /out/ping.txt.

    harness.py full            # the pre-registered run
    harness.py smoke           # <= 3 trials per phase, to debug the harness only
"""
import json
import random
import re
import signal
import statistics
import subprocess
import sys
import time

SRV = "w11-srv"
HS = f"{SRV}:51821"
VK = "@/out/ident/server-identity.pub"
WG_EP = f"{SRV}:51820"
EV = open("/out/events.jsonl", "a", buffering=1)
RNG = random.Random(20261130)
QUIET_S = 90

FULL = dict(a_n=30, b_n=30, c_n=30, d_n=20, e_n=20, quiet=QUIET_S)
SMOKE = dict(a_n=1, b_n=2, c_n=2, d_n=2, e_n=2, quiet=15)


def log(**kw):
    kw["t_log"] = time.time()
    EV.write(json.dumps(kw) + "\n")


def sh(*args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True)


def netem(rtt_ms, loss_pct):
    sh("tc", "qdisc", "del", "dev", "eth0", "root", check=False)
    if rtt_ms or loss_pct:
        cmd = ["tc", "qdisc", "add", "dev", "eth0", "root", "netem"]
        if rtt_ms:
            cmd += ["delay", f"{rtt_ms}ms"]
        if loss_pct:
            cmd += ["loss", f"{loss_pct}%"]
        sh(*cmd)
    log(ev="netem", rtt_ms=rtt_ms, loss_pct=loss_pct)


def quiet(seconds, **meta):
    """Baseline period: traffic flows, no switch (pre-registration 5)."""
    t0 = time.time()
    time.sleep(seconds)
    log(ev="quiet", t0=t0, t1=time.time(), **meta)


def peer_args(spub):
    return ["peer", spub, "preshared-key", "/tmp/psk", "endpoint", WG_EP,
            "allowed-ips", "10.8.0.0/24", "persistent-keepalive", "25"]


def setup():
    sh("test-client", HS, VK, "--algo", "768", "--wg-endpoint", SRV, "--out", "/tmp/c.conf",
       "--psk-out", "/tmp/psk", "--session-out", "/tmp/sid")
    conf = open("/tmp/c.conf").read()
    priv = re.search(r"PrivateKey\s*=\s*(\S+)", conf).group(1)
    addr = re.search(r"Address\s*=\s*(\S+)", conf).group(1)
    spub = re.search(r"PublicKey\s*=\s*(\S+)", conf).group(1)
    with open("/tmp/wgkey", "w") as f:
        f.write(priv + "\n")
    sh("ip", "link", "add", "wg0", "type", "wireguard")
    sh("wg", "set", "wg0", "private-key", "/tmp/wgkey", *peer_args(spub))
    sh("ip", "addr", "add", addr, "dev", "wg0")
    sh("ip", "link", "set", "wg0", "up")
    log(ev="setup", addr=addr, server_pub=spub)
    return spub, addr


def latest_hs():
    out = sh("wg", "show", "wg0", "latest-handshakes").stdout.split()
    return int(out[1]) if len(out) >= 2 else 0


def wait_new_hs(after, timeout=200.0):
    end = time.time() + timeout
    while time.time() < end:
        if latest_hs() > after:
            return True
        time.sleep(0.25)
    return False


LEVEL = {"in_force": "768"}   # setup() connects at 768


def switch(spub, addr, action, kem, set_delay=0.0, force_hs=False, **meta):
    # The server refuses a rekey that would downgrade (protocol rule), and
    # the product rekeys at the level in force (R4 timer). So a measured
    # rekey always runs at the level in force: if another level is in force,
    # an unmeasured fresh handshake to `kem` comes first (phase "setup").
    if action == "rekey" and LEVEL["in_force"] != kem and meta.get("phase") != "setup":
        switch(spub, addr, "handshake", kem, phase="setup", before=meta.get("phase"))
        time.sleep(0.3)
    sid = open("/tmp/sid").read().strip()
    args = ["test-client", HS, VK, "--algo", kem, "--wg-key", "@/tmp/wgkey", "--wg-endpoint", SRV,
            "--psk-out", "/tmp/psk", "--session-out", "/tmp/sid"]
    if action == "rekey":
        args += ["--rekey", "--session", sid]
    t0 = time.time()
    r = subprocess.run(args, capture_output=True, text=True)
    t1 = time.time()
    rec = dict(ev="switch", action=action, kem=kem, ok=r.returncode == 0, t0=t0, t1=t1,
               t2=None, t3=None, set_delay=set_delay, force_hs=force_hs, **meta)
    if r.returncode != 0:
        rec["err"] = (r.stderr or r.stdout)[-300:]
        log(**rec)
        return rec
    LEVEL["in_force"] = kem
    m = re.search(r"assigned IP\s*:\s*(\S+)", r.stdout)
    rec["assigned_ip"] = m.group(1) if m else None
    if rec["assigned_ip"] and rec["assigned_ip"] != addr.split("/")[0]:
        rec["address_changed"] = True
    if set_delay:
        time.sleep(set_delay)
    sh("wg", "set", "wg0", "peer", spub, "preshared-key", "/tmp/psk")   # = rotate_psk
    rec["t2"] = time.time()
    if force_hs:   # phase E: drop the peer's session so the next packet handshakes
        sh("wg", "set", "wg0", "peer", spub, "remove")
        sh("wg", "set", "wg0", *peer_args(spub))
        rec["t3"] = time.time()
    log(**rec)
    return rec


def median_wall(events, **match):
    w = [e["t1"] - e["t0"] for e in events
         if e.get("ev") == "switch" and e["ok"] and all(e.get(k) == v for k, v in match.items())]
    return statistics.median(w)


def main(mode):
    cfg = FULL if mode == "full" else SMOKE
    log(ev="start", mode=mode, cfg=cfg)
    spub, addr = setup()
    ping = subprocess.Popen(["stdbuf", "-oL", "ping", "-i", "0.01", "-D", "-n", "10.8.0.1"],
                            stdout=open("/out/ping.txt", "w"), stderr=subprocess.STDOUT)
    time.sleep(3)
    done = []

    # Phase A: handshake wall time.
    for rtt in (0, 50, 150):
        for loss in (0, 1):
            netem(rtt, loss)
            cells = [(k, a) for k in ("512", "768", "1024") for a in ("rekey", "handshake")] * cfg["a_n"]
            RNG.shuffle(cells)
            for i, (kem, action) in enumerate(cells):
                done.append(switch(spub, addr, action, kem, phase="A", rtt_ms=rtt, loss_pct=loss, trial=i))
                time.sleep(0.3)

    # Phase B: P1/P2 at 50 ms, random WireGuard-timer phase.
    netem(50, 0)
    quiet(cfg["quiet"], phase="B", rtt_ms=50)
    for i in range(cfg["b_n"]):
        last = latest_hs()
        u = RNG.uniform(0.0, 120.0)
        target = last + u
        while target < time.time() + 1.0:
            target += 120.0
        time.sleep(target - time.time())
        done.append(switch(spub, addr, "rekey", "768", phase="B", rtt_ms=50, trial=i, u=u, last_hs=last))
        wait_new_hs(latest_hs())
        time.sleep(5)

    # Phase C: P1 at 0 and 150 ms.
    for rtt in (0, 150):
        netem(rtt, 0)
        quiet(cfg["quiet"], phase="C", rtt_ms=rtt)
        for i in range(cfg["c_n"]):
            done.append(switch(spub, addr, "rekey", "768", phase="C", rtt_ms=rtt, trial=i))
            time.sleep(8)

    # Phase D: P3 fault injection at 150 ms (client wg set delayed 3 s, server
    # install landed ~1 s before the predicted WireGuard rekey).
    netem(150, 0)
    quiet(cfg["quiet"], phase="D", rtt_ms=150)
    hdur = median_wall(done, phase="A", rtt_ms=150, loss_pct=0, action="rekey", kem="768")
    for i in range(cfg["d_n"]):
        last = latest_hs()
        t_pred = last + 120.0
        while t_pred - 1.0 - hdur < time.time() + 1.0:
            t_pred += 120.0
        time.sleep(t_pred - 1.0 - hdur - time.time())
        done.append(switch(spub, addr, "rekey", "768", set_delay=3.0, phase="D", rtt_ms=150,
                           trial=i, t_pred=t_pred, last_hs=last, hdur=hdur))
        wait_new_hs(last)
        time.sleep(5)

    # Phase E: forced WireGuard handshake after rotate_psk.
    for rtt in (0, 50, 150):
        netem(rtt, 0)
        quiet(cfg["quiet"], phase="E", rtt_ms=rtt)
        for i in range(cfg["e_n"]):
            done.append(switch(spub, addr, "rekey", "768", force_hs=True, phase="E", rtt_ms=rtt, trial=i))
            time.sleep(8)

    netem(0, 0)
    ping.send_signal(signal.SIGINT)
    ping.wait(timeout=10)
    log(ev="done", switches=len(done), failed=sum(not d["ok"] for d in done))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "smoke")
