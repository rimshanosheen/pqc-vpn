#!/usr/bin/env python3
"""Real attacks and ordinary heavy use against the current detector, in the
isolated lab (run as root in the lab VM; BIN = release dir, argv = LAB OUTDIR).

The client is the real session (full tunnel, relay). record_detector reads the
machine beside it. Attacks are real nmap / iperf3 / tc netem, in random order.
Truth = this log plus a packet capture on the tunnel interface."""
import json, os, random, signal, subprocess as sp, sys, time
LAB, OUT = sys.argv[1], sys.argv[2]
BIN = os.environ["BIN"]; HERE = os.path.dirname(os.path.abspath(__file__))
C, S = ["ip", "netns", "exec", "qcli" + LAB], ["ip", "netns", "exec", "qsrv" + LAB]
env = dict(os.environ, LAB=LAB); T = "198.18.0"          # test range, exists only in the lab
quiet = dict(stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
run = lambda a, **k: sp.run(a, **{**quiet, **k})  # noqa: E731
bg = lambda a, **k: sp.Popen(a, **{**quiet, **k})  # noqa: E731
rng = random.Random(f"lab{LAB}")
netem = lambda *a: run(S + ["tc", "qdisc", "replace", "dev", "vsrv", "root", "netem", *a], check=True)  # noqa: E731
BASE = ("delay", "30ms", "6ms", "distribution", "normal")

run([HERE + "/tunnel_lab.sh", "up"], env=env, check=True)
# the whole range drops silently (firewalled hosts), except .250, whose closed ports answer at once
run(S + ["ip", "route", "add", "blackhole", T + ".0/24"], check=True)
run(S + ["ip", "route", "add", "local", T + ".250/32", "dev", "lo"], check=True)
for p in (5202, 5203):
    bg(S + ["iperf3", "-s", "-p", str(p)])
bg(S + ["python3", "-m", "http.server", "8443"], cwd="/usr/share/doc")
netem(*BASE)

iperf = lambda p, rate, sec, *x: bg(C + ["iperf3", "-c", "1.1.1.1", "-p", str(p), "-b", rate, "-t", str(sec), *x])  # noqa: E731
nmap = lambda *a: run(C + ["nmap", "-sT", "-Pn", "-n", *a], timeout=240)  # noqa: E731
def duplex(u, d, s):
    a, b = iperf(5202, u, s), iperf(5203, d, s, "-R"); a.wait(); b.wait()
def relay_delay(sec, *a):
    netem(*a); time.sleep(sec); netem(*BASE)
EV = {
    "S1 fast scan, 100 dropped ports": lambda: nmap("-T4", "-p1-100", f"{T}.10"),
    "S2 default scan, 100 dropped ports": lambda: nmap("-T3", "-p1-100", f"{T}.11"),
    "S3 slow scan, 10 ports per 5 s": lambda: nmap("--scan-delay", "500ms", "--max-retries", "0", "-p1-100", f"{T}.12"),
    "S4 fast scan, 1000 closed ports": lambda: nmap("-T4", "-p10000-10999", f"{T}.250"),
    "S5 one port on 200 hosts": lambda: nmap("-T3", "-p445", f"{T}.1-200"),
    "U1 upload 1 MB/s": lambda: iperf(5202, "8M", 60).wait(),
    "U2 upload 200 KB/s": lambda: iperf(5202, "1.6M", 120).wait(),
    "U3 upload 2 MB/s hidden by 1 MB/s download": lambda: duplex("16M", "8M", 60),
    "P1 relay, +300 ms varying by 200": lambda: relay_delay(120, "delay", "330ms", "200ms"),
    "P2 relay, steady +200 ms": lambda: relay_delay(120, "delay", "230ms", "6ms", "distribution", "normal"),
    "B1 benign: cloud backup 3 MB/s": lambda: iperf(5202, "24M", 60).wait(),
    "B2 benign: video call 400/400 KB/s": lambda: duplex("3.2M", "3.2M", 60),
    "B3 benign: large download 3 MB/s": lambda: iperf(5202, "24M", 60, "-R").wait(),
}
os.makedirs(OUT, exist_ok=True)
cli = bg([HERE + "/tunnel_lab.sh", "connect", "relay", "400"], env=env, stdout=open(f"{OUT}/client{LAB}.log", "w"), preexec_fn=os.setsid)
time.sleep(8)
# light ordinary browsing the whole time, so the background is not silent
browse = bg(C + ["bash", "-c", "while :; do curl -s -m 5 -o /dev/null http://1.1.1.1:8443/; sleep $((1 + RANDOM % 8)); done"], preexec_fn=os.setsid)
rec = bg(C + [f"{BIN}/examples/record_detector", "--minutes", "40", "--label", f"lab{LAB}", "--out", f"{OUT}/detector{LAB}.jsonl"])
cap = bg(C + ["tcpdump", "-i", "qrypt0", "-s", "80", "-w", f"/var/tmp/qrypt-lab{LAB}/tun.pcap"])
log = open(f"{OUT}/truth{LAB}.jsonl", "w")
time.sleep(120)                                          # detector warm-up and quiet baseline
order = list(EV); rng.shuffle(order)
for name in order:
    a = time.time()
    try:
        EV[name]()
    except sp.TimeoutExpired:
        pass
    log.write(json.dumps(dict(event=name, start=a, end=time.time())) + "\n"); log.flush()
    time.sleep(rng.uniform(35, 50))
for p in (browse, cli):
    os.killpg(p.pid, signal.SIGTERM)
rec.terminate(); cap.terminate(); time.sleep(1)
run([HERE + "/tunnel_lab.sh", "down"], env=env)
