#!/usr/bin/env python3
"""
Week 11 step-down testbed (Member 3), Part 1 of
evaluation/PREREGISTRATION_stepdown_k2.md. Runs on the host and drives three
containers through docker:

    client (k2-cli0: tcp_mtu_probing=0, k2-cli1: =1) -- router (k2-rtr) -- server (k2-srv)

The router's interface MTU, with ICMP "fragmentation needed" dropped, is a
real PMTU black hole. The server is Member 2's image, built unmodified. Its
MSS clamp is emulated on the wire with iptables TCPMSS.

    venv/bin/python evaluation/testbed_k2/run_k2.py smoke|full

Touches no tunnel on this Mac and nothing remote. Output goes to
evaluation/raw/stepdown_k2/<mode>/, and the script refuses to overwrite it.
"""
import json
import random
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TB, TBW = REPO / "evaluation/testbed_k2", REPO / "evaluation/testbed_w11"
IMG = "pqc-vpn/testbed-k2-tools"
NA, NB, SUBA, SUBB = "k2a", "k2b", "10.99.1.0/24", "10.99.2.0/24"
RTR_A, RTR_B, SRV_IP = "10.99.1.254", "10.99.2.254", "10.99.2.10"
CLI_IP = {0: "10.99.1.10", 1: "10.99.1.11"}
NAMES = ["k2-cli0", "k2-cli1", "k2-rtr", "k2-srv"]
FULL = dict(b1_n=20, b2_n=30, b3_n=30, b4_n=20)
SMOKE = dict(b1_n=2, b2_n=2, b3_n=2, b4_n=3)
RNG = random.Random(20261130)
OUT = None
EV = None


def run(*a, check=True):
    r = subprocess.run(a, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(a)}\n{r.stdout}\n{r.stderr}")
    return r


def ex(c, *cmd, check=True):
    return run("docker", "exec", c, *cmd, check=check)


def log(**kw):
    kw["t_log"] = time.time()
    EV.write(json.dumps(kw) + "\n")
    EV.flush()
    print(json.dumps(kw)[:160], flush=True)


def cleanup():
    run("docker", "rm", "-f", *NAMES, check=False)
    run("docker", "network", "rm", NA, NB, check=False)


def setup():
    if run("docker", "image", "inspect", "pqc-vpn/handshake-server:testbed-w11", check=False).returncode:
        run("docker", "build", "-f", str(REPO / "server/Dockerfile"), "-t",
            "pqc-vpn/handshake-server:testbed-w11", str(REPO))
    if run("docker", "image", "inspect", "pqc-vpn/testbed-w11-tools", check=False).returncode:
        run("docker", "build", "-t", "pqc-vpn/testbed-w11-tools", str(TBW))
    run("docker", "build", "-q", "-t", IMG, str(TB))
    cleanup()
    run("docker", "network", "create", "--subnet", SUBA, NA)
    run("docker", "network", "create", "--subnet", SUBB, NB)
    run("docker", "run", "-d", "--name", "k2-rtr", "--hostname", "k2-rtr", "--network", NA, "--ip", RTR_A,
        "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv4.ip_forward=1", IMG, "sleep", "infinity")
    run("docker", "network", "connect", "--ip", RTR_B, NB, "k2-rtr")
    run("docker", "run", "-d", "--name", "k2-srv", "--hostname", "k2-srv", "--network", NB, "--ip", SRV_IP,
        "--cap-add", "NET_ADMIN", "-v", f"{OUT}:/out", "-v", f"{TBW}:/tbw:ro", IMG, "/tbw/server_start.sh")
    for _ in range(60):
        if (OUT / "ident/server-identity.pub").exists():
            break
        time.sleep(1)
    else:
        raise RuntimeError(run("docker", "logs", "k2-srv", check=False).stderr)
    ex("k2-srv", "ip", "route", "add", SUBA, "via", RTR_B)
    for p, ip in CLI_IP.items():
        run("docker", "run", "-d", "--name", f"k2-cli{p}", "--hostname", f"k2-cli{p}", "--network", NA,
            "--ip", ip, "--cap-add", "NET_ADMIN", "--sysctl", f"net.ipv4.tcp_mtu_probing={p}",
            "-e", f"K2_SERVER={SRV_IP}", "-v", f"{OUT}:/out", "-v", f"{TB}:/tb:ro", IMG, "sleep", "infinity")
        ex(f"k2-cli{p}", "ip", "route", "add", SUBB, "via", RTR_A)
    # Router: which interface faces which side; ICMP "fragmentation needed" never leaves it.
    ifs = {}
    for line in ex("k2-rtr", "ip", "-o", "-4", "addr").stdout.splitlines():
        parts = line.split()
        ifs[parts[3].split("/")[0]] = parts[1].split("@")[0]
    ex("k2-rtr", "iptables", "-A", "OUTPUT", "-p", "icmp", "--icmp-type", "fragmentation-needed", "-j", "DROP")
    for p in CLI_IP:
        ex(f"k2-cli{p}", "ping", "-c", "2", "-W", "2", SRV_IP)
    probing = {p: ex(f"k2-cli{p}", "cat", "/proc/sys/net/ipv4/tcp_mtu_probing").stdout.strip() for p in CLI_IP}
    log(ev="setup", router_if_client=ifs[RTR_A], router_if_server=ifs[RTR_B], probing=probing,
        server_probing=ex("k2-srv", "cat", "/proc/sys/net/ipv4/tcp_mtu_probing").stdout.strip())
    return ifs[RTR_A], ifs[RTR_B]


def set_path(path, ifa, ifb):
    ex("k2-rtr", "ip", "link", "set", ifb, "mtu", "1438" if path in ("up", "both") else "1500")
    ex("k2-rtr", "ip", "link", "set", ifa, "mtu", "1438" if path == "both" else "1500")
    for c in ("k2-cli0", "k2-cli1", "k2-srv"):
        ex(c, "ip", "route", "flush", "cache", check=False)


def set_clamp(on):
    ex("k2-srv", "iptables", "-t", "mangle", "-F")
    if on:
        ex("k2-srv", "iptables", "-t", "mangle", "-A", "PREROUTING", "-p", "tcp", "--dport", "51821",
           "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", "1200")
        ex("k2-srv", "iptables", "-t", "mangle", "-A", "OUTPUT", "-p", "tcp", "--sport", "51821",
           "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", "1200")


def set_loss(pct, ifa, ifb):
    for i in (ifa, ifb):
        ex("k2-rtr", "tc", "qdisc", "del", "dev", i, "root", check=False)
        if pct:
            ex("k2-rtr", "tc", "qdisc", "add", "dev", i, "root", "netem", "loss", f"{pct}%")


def trials(cli, n, cond, levels="512,768,1024"):
    seed = RNG.randrange(1 << 30)
    log(ev="block", cli=cli, n=n, seed=seed, **cond)
    ex(cli, "python3", "/tb/trials.py", "--levels", levels, "--n", str(n), "--seed", str(seed),
       "--cond", json.dumps(cond))


def data_plane(n, ifa, ifb):
    """B4: a WireGuard tunnel over the `up` path; pings at two tunnel MTUs."""
    c = "k2-cli0"
    ex(c, "sh", "-c", "test -f /tmp/wgkey || wg genkey > /tmp/wgkey")
    ex(c, "test-client", f"{SRV_IP}:51821", "@/out/ident/server-identity.pub", "--algo", "1024",
       "--wg-key", "@/tmp/wgkey", "--wg-endpoint", SRV_IP, "--out", "/tmp/c.conf", "--psk-out", "/tmp/psk")
    conf = ex(c, "cat", "/tmp/c.conf").stdout
    addr = next(l.split("=", 1)[1].strip() for l in conf.splitlines() if l.startswith("Address"))
    spub = next(l.split("=", 1)[1].strip() for l in conf.splitlines() if l.startswith("PublicKey"))
    ex(c, "ip", "link", "del", "wg0", check=False)
    ex(c, "ip", "link", "add", "wg0", "type", "wireguard")
    ex(c, "wg", "set", "wg0", "private-key", "/tmp/wgkey", "peer", spub, "preshared-key", "/tmp/psk",
       "endpoint", f"{SRV_IP}:51820", "allowed-ips", "10.8.0.0/24", "persistent-keepalive", "25")
    ex(c, "ip", "addr", "add", addr, "dev", "wg0")
    ex(c, "ip", "link", "set", "wg0", "up")
    ex(c, "ping", "-c", "3", "-W", "2", "10.8.0.1", check=False)    # bring the WireGuard session up
    for mtu, sizes in (("1420", (1200, 1392)), ("1358", (1200, 1330))):
        ex(c, "ip", "link", "set", "wg0", "mtu", mtu)
        for size in sizes:
            r = ex(c, "ping", "-M", "do", "-s", str(size), "-c", str(n), "-i", "0.2", "-W", "2", "10.8.0.1",
                   check=False)
            summ = [l for l in r.stdout.splitlines() if "packets transmitted" in l]
            log(ev="b4", wg_mtu=int(mtu), size=size, summary=summ[0] if summ else r.stderr[-160:])
    ex(c, "ip", "link", "del", "wg0", check=False)


def main(mode):
    global OUT, EV
    cfg = FULL if mode == "full" else SMOKE
    OUT = REPO / "evaluation/raw/stepdown_k2" / mode
    if (OUT / "events.jsonl").exists():
        sys.exit(f"refusing to overwrite {OUT}")
    OUT.mkdir(parents=True, exist_ok=True)
    EV = open(OUT / "events.jsonl", "a")
    log(ev="start", mode=mode, cfg=cfg)
    try:
        ifa, ifb = setup()
        # B1: deliverability, the 12 path x detection x clamp blocks in shuffled order.
        blocks = [(p, d, c) for p in ("none", "up", "both") for d in (0, 1) for c in (False, True)]
        RNG.shuffle(blocks)
        for path, det, clamp in blocks:
            set_path(path, ifa, ifb)
            set_clamp(clamp)
            trials(f"k2-cli{det}", cfg["b1_n"], dict(block="B1", path=path, det=det, clamp=clamp))
        # B2: loss, path none, clamp on, detection 0.
        set_path("none", ifa, ifb)
        set_clamp(True)
        losses = [0, 5, 10, 20]
        RNG.shuffle(losses)
        for loss in losses:
            set_loss(loss, ifa, ifb)
            trials("k2-cli0", cfg["b2_n"], dict(block="B2", path="none", det=0, clamp=True, loss=loss))
        set_loss(0, ifa, ifb)
        # B3: constrained CPU.
        run("docker", "update", "--cpus", "0.05", "k2-cli0")
        trials("k2-cli0", cfg["b3_n"], dict(block="B3", path="none", det=0, clamp=True, cpus=0.05))
        run("docker", "update", "--cpus", "0", "k2-cli0")
        # B4: data plane over the `up` path with the clamp on.
        set_path("up", ifa, ifb)
        data_plane(cfg["b4_n"], ifa, ifb)
        log(ev="done")
    finally:
        run("docker", "logs", "k2-srv", check=False)
        (OUT / "server.log").write_text(run("docker", "logs", "k2-srv", check=False).stdout)
        run("docker", "exec", "k2-srv", "pkill", "-INT", "tcpdump", check=False)
        time.sleep(2)
        cleanup()


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "smoke")
