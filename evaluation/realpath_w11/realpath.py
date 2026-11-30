#!/usr/bin/env python3
"""
Week 11 step 0b, section 6: the real-path confirmation (Member 3).

Run as root, because macOS needs root for the WireGuard tunnel, tcpdump and a 100 Hz ping:

    sudo venv/bin/python evaluation/realpath_w11/realpath.py

What it does, and nothing else:
  1. Observes the droplet (as you, over SSH, read-only): uptime, docker ps,
     peers with a recent handshake, tcp_mtu_probing. It aborts if the droplet
     is busy (1-min load > 1.0 or a load-test container is running).
  2. One PQC handshake at ML-KEM-768 (test-client, run as you), then a
     WireGuard tunnel to the droplet with AllowedIPs limited to the tunnel
     subnet. No other traffic on this Mac goes through it, and its DNS is
     untouched.
  3. Captures this Mac's traffic to the droplet (UDP WireGuard plus TCP
     51821), and runs a 100 Hz ping through the tunnel.
  4. 90 s quiet baseline, then 20 rekeys at ML-KEM-768, exactly as phase B
     of the testbed: each launched at a uniformly random point of
     WireGuard's 120 s timer. Every rekey runs the product's rotate_psk
     command (`wg set <if> peer <server> preshared-key <file>`).
  5. Takes the tunnel down (also on Ctrl-C or error) and hands the files
     back to you.

Output goes to evaluation/raw/switch_cost/realpath/ in the format
evaluation/analysis/switch_cost.py reads, so the frozen P1/P2 rules judge it
unchanged. The pcap is named server.pcap only for that reason: here it is
captured on the client.
"""
import datetime
import json
import os
import random
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DROPLET = "168.144.73.113"
HS = f"{DROPLET}:51821"
VK = f"@{REPO}/server-vk.hex"
TC = str(REPO / "target/release/test-client")
SSH = ["ssh", "-i", os.path.expanduser(f"~{os.environ.get('SUDO_USER', '')}/.ssh/pqc_droplet"),
       "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", f"member2@{DROPLET}"]
OUT = REPO / "evaluation/raw/switch_cost/realpath"
IFNAME = "pqcw11"
N_TRIALS, QUIET_S = 20, 90
RNG = random.Random(20261201)
USER = os.environ.get("SUDO_USER")
# sudo's secure_path drops Homebrew, where wg, wg-quick, wireguard-go and bash 5 live.
os.environ["PATH"] = "/opt/homebrew/bin:/opt/homebrew/sbin:" + os.environ.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")


def as_user(*args, check=True):
    return subprocess.run(["sudo", "-u", USER, *args], capture_output=True, text=True, check=check)


def sh(*args, check=True):
    return subprocess.run(args, capture_output=True, text=True, check=check)


EV = None


def log(**kw):
    kw["t_log"] = time.time()
    EV.write(json.dumps(kw) + "\n")
    EV.flush()
    print(json.dumps({k: v for k, v in kw.items() if k not in ("err",)})[:200], flush=True)


def observe_droplet():
    cmd = ("uptime; echo ---; docker ps --format '{{.Names}} {{.Image}} {{.Status}}'; echo ---; "
           "sudo -n wg show all latest-handshakes 2>/dev/null | awk -v now=$(date +%s) "
           "'$3>0 && now-$3<180{n++} END{print n+0}'; echo ---; cat /proc/sys/net/ipv4/tcp_mtu_probing")
    r = as_user(*SSH, cmd)
    parts = r.stdout.split("---\n")
    load1 = float(re.search(r"load average[s]?:\s*([\d.]+)", parts[0]).group(1))
    containers = [l for l in parts[1].splitlines() if l.strip()]
    rec = dict(ev="droplet", uptime=parts[0].strip(), containers=containers,
               peers_recent=int(parts[2].strip() or 0), tcp_mtu_probing=parts[3].strip(), load1=load1)
    log(**rec)
    return rec


def latest_hs(iface):
    out = sh("wg", "show", iface, "latest-handshakes").stdout.split()
    return int(out[1]) if len(out) >= 2 else 0


def wait_new_hs(iface, after, timeout=200.0):
    end = time.time() + timeout
    while time.time() < end:
        if latest_hs(iface) > after:
            return True
        time.sleep(0.25)
    return False


def main():
    global EV
    if os.geteuid() != 0 or not USER:
        sys.exit("run with sudo (needs root for wg-quick, tcpdump and the 100 Hz ping)")
    if (OUT / "events.jsonl").exists():
        sys.exit(f"refusing to overwrite {OUT}")
    OUT.mkdir(parents=True, exist_ok=True)
    work = OUT / "work"
    work.mkdir(exist_ok=True)
    os.chmod(work, 0o700)
    sh("chown", "-R", USER, str(OUT))
    EV = open(OUT / "events.jsonl", "a")
    log(ev="start", mode="realpath", n=N_TRIALS, quiet=QUIET_S,
        route=sh("route", "-n", "get", DROPLET, check=False).stdout)

    d = observe_droplet()
    busy = [c for c in d["containers"] if re.search(r"load|soak|stress|bench", c, re.I)]
    if d["load1"] > 1.0 or busy:
        log(ev="abort", reason="droplet busy", load1=d["load1"], busy=busy)
        sys.exit("droplet busy: not running (nothing was changed)")

    conf, psk, sid, key = work / f"{IFNAME}.conf", work / "psk", work / "sid", work / "wgkey"
    r = as_user(TC, HS, VK, "--algo", "768", "--out", str(conf), "--psk-out", str(psk),
                "--session-out", str(sid), check=False)
    if r.returncode != 0:
        log(ev="abort", reason="first handshake failed", err=(r.stderr or r.stdout)[-300:])
        sys.exit(1)
    text = conf.read_text()
    priv = re.search(r"PrivateKey\s*=\s*(\S+)", text).group(1)
    addr = re.search(r"Address\s*=\s*(\S+)", text).group(1)
    spub = re.search(r"PublicKey\s*=\s*(\S+)", text).group(1)
    key.write_text(priv + "\n")
    sh("chown", USER, str(key))
    net = addr.split("/")[0].rsplit(".", 1)[0]
    target = f"{net}.1"
    # Tunnel only the tunnel subnet; no DNS change; nothing else on this Mac is affected.
    text = re.sub(r"(?m)^DNS\s*=.*\n", "", text)
    text = re.sub(r"(?m)^AllowedIPs\s*=.*$", f"AllowedIPs = {net}.0/24", text)
    conf.write_text(text)
    os.chmod(conf, 0o600)
    log(ev="setup", addr=addr, server_pub=spub, ping_target=target)

    procs = []

    def cleanup(*_):
        for p in procs:
            if p.poll() is None:
                p.send_signal(signal.SIGINT)
        time.sleep(1)
        sh("wg-quick", "down", str(conf), check=False)
        sh("chown", "-R", USER, str(OUT), check=False)

    signal.signal(signal.SIGTERM, lambda *a: (cleanup(), sys.exit(1)))
    try:
        up = sh("wg-quick", "up", str(conf), check=False)
        if up.returncode != 0:
            log(ev="abort", reason="wg-quick up failed", err=up.stderr[-300:])
            sys.exit(1)
        iface = Path(f"/var/run/wireguard/{IFNAME}.name").read_text().strip()
        en = re.search(r"interface:\s*(\S+)", sh("route", "-n", "get", DROPLET).stdout).group(1)
        procs.append(subprocess.Popen(
            ["tcpdump", "-i", en, "-U", "-s", "128", "-w", str(OUT / "server.pcap"),
             f"host {DROPLET} and (udp or tcp port 51821)"], stderr=subprocess.DEVNULL))
        procs.append(subprocess.Popen(["ping", "--apple-time", "-i", "0.01", target],
                                      stdout=open(OUT / "ping_raw.txt", "w"), stderr=subprocess.STDOUT))
        log(ev="tunnel", iface=iface, capture_iface=en, day=datetime.date.today().isoformat())
        time.sleep(5)
        if not wait_new_hs(iface, 0, timeout=30):
            log(ev="abort", reason="no WireGuard handshake with the droplet")
            sys.exit(1)

        t0 = time.time()
        time.sleep(QUIET_S)
        log(ev="quiet", t0=t0, t1=time.time(), phase="B", rtt_ms="real")

        failed = 0
        for i in range(N_TRIALS):
            last = latest_hs(iface)
            u = RNG.uniform(0.0, 120.0)
            tgt = last + u
            while tgt < time.time() + 1.0:
                tgt += 120.0
            time.sleep(tgt - time.time())
            s = sid.read_text().strip()
            a = time.time()
            r = as_user(TC, HS, VK, "--algo", "768", "--rekey", "--session", s, "--wg-key", f"@{key}",
                        "--psk-out", str(psk), "--session-out", str(sid), check=False)
            b = time.time()
            rec = dict(ev="switch", action="rekey", kem="768", ok=r.returncode == 0, t0=a, t1=b, t2=None,
                       t3=None, set_delay=0.0, force_hs=False, phase="B", rtt_ms="real", trial=i, u=u,
                       last_hs=last)
            if r.returncode != 0:
                failed += 1
                rec["err"] = (r.stderr or r.stdout)[-300:]
                log(**rec)
                time.sleep(60)
                continue
            sh("wg", "set", iface, "peer", spub, "preshared-key", str(psk))   # = rotate_psk
            rec["t2"] = time.time()
            log(**rec)
            wait_new_hs(iface, latest_hs(iface))
            time.sleep(5)
        log(ev="droplet_after", **{k: v for k, v in observe_droplet().items() if k != "ev"})
        log(ev="done", switches=N_TRIALS, failed=failed)
    finally:
        cleanup()
        convert_ping()
        sh("chown", "-R", USER, str(OUT), check=False)


def convert_ping():
    """macOS ping --apple-time prints local wall-clock HH:MM:SS.us. Rewrite it
    as switch_cost.py's `[epoch] N bytes from` lines (midnight-safe)."""
    raw = OUT / "ping_raw.txt"
    if not raw.exists():
        return
    start = json.loads((OUT / "events.jsonl").read_text().splitlines()[0])["t_log"]
    day = datetime.datetime.fromtimestamp(start).replace(hour=0, minute=0, second=0, microsecond=0)
    prev, out = None, []
    for line in raw.read_text().splitlines():
        m = re.match(r"(\d\d):(\d\d):(\d\d\.\d+) (\d+ bytes from .*)", line)
        if not m:
            continue
        h, mi, se = int(m.group(1)), int(m.group(2)), float(m.group(3))
        t = day.timestamp() + h * 3600 + mi * 60 + se
        if prev is not None and t < prev - 3600:
            day += datetime.timedelta(days=1)
            t += 86400
        prev = t
        out.append(f"[{t:.6f}] {m.group(4)}")
    (OUT / "ping.txt").write_text("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
