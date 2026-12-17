#!/usr/bin/env python3
"""Scans against the 60 s port and host counts, in the isolated lab (root in the
lab VM; BIN = release dir, argv = LAB OUTDIR). Same setup as attacks.py; the gap
between events is over 60 s so nothing is left in the window.
POLL=1: instead of the recorder, snapshot the TCP table every 0.25 s (poll.py),
to measure what a faster look would see; short gaps, each event scored alone."""
import json, os, random, signal, subprocess as sp, sys, time
LAB, OUT = sys.argv[1], sys.argv[2]
BIN = os.environ["BIN"]; HERE = os.path.dirname(os.path.abspath(__file__))
C, S = ["ip", "netns", "exec", "qcli" + LAB], ["ip", "netns", "exec", "qsrv" + LAB]
env = dict(os.environ, LAB=LAB); T = "198.18"            # test range, exists only in the lab
quiet = dict(stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
run = lambda a, **k: sp.run(a, **{**quiet, **k})  # noqa: E731
bg = lambda a, **k: sp.Popen(a, **{**quiet, **k})  # noqa: E731
rng = random.Random(f"scan{LAB}"); POLL = os.environ.get("POLL") == "1"
run([HERE + "/tunnel_lab.sh", "up"], env=env, check=True)
run(S + ["ip", "route", "add", "blackhole", T + ".0.0/24"], check=True)            # firewalled hosts
for net in (".0.250/32", ".1.0/24", ".2.0/24"):                                     # hosts that answer
    run(S + ["ip", "route", "add", "local", T + net, "dev", "lo"], check=True)
bg(S + ["python3", "-m", "http.server", "8443"], cwd="/usr/share/doc")
run(S + ["tc", "qdisc", "replace", "dev", "vsrv", "root", "netem", "delay", "30ms", "6ms", "distribution", "normal"], check=True)
nmap = lambda *a: run(C + ["nmap", "-sT", "-Pn", "-n", *a], timeout=240).returncode  # noqa: E731
hold = lambda *a: run(C + ["python3", HERE + "/hold.py", *a]).returncode  # noqa: E731
EV = {
    "S1 fast scan, 100 dropped ports": lambda: nmap("-T4", "-p1-100", f"{T}.0.10"),
    "S2 default scan, 100 dropped ports": lambda: nmap("-T3", "-p1-100", f"{T}.0.11"),
    "S3 slow scan, 10 ports per 5 s": lambda: nmap("--scan-delay", "500ms", "--max-retries", "0", "-p1-100", f"{T}.0.12"),
    "S4 fast scan, 1000 closed ports": lambda: nmap("-T4", "-p10000-10999", f"{T}.0.250"),
    "S5 one port on 200 firewalled hosts": lambda: nmap("-T3", "-p445", f"{T}.0.1-200"),
    "S6 very slow scan, 1 port per 2 s": lambda: nmap("--scan-delay", "2s", "--max-retries", "0", "-p1-60", f"{T}.0.13"),
    "S7 one closed port on 200 hosts": lambda: nmap("-T3", "-p445", f"{T}.2.1-200"),
    "B4 benign: 60 web servers in 20 s": lambda: hold("20", "60", *[f"{T}.1.{i}:8443" for i in range(1, 61)]),
    "B5 benign: torrent-like, 60 peers, half dead": lambda: hold("40", "60", *[
        f"{T}.1.{i}:8443" if i % 2 else f"{T}.0.{i}:{rng.randint(10000, 60000)}" for i in range(100, 160)]),
}
os.makedirs(OUT, exist_ok=True)
cli = bg([HERE + "/tunnel_lab.sh", "connect", "relay", "400"], env=env, stdout=open(f"{OUT}/client{LAB}.log", "w"), preexec_fn=os.setsid)
time.sleep(8)
browse = bg(C + ["bash", "-c", "while :; do curl -s -m 5 -o /dev/null http://1.1.1.1:8443/; sleep $((1 + RANDOM % 8)); done"], preexec_fn=os.setsid)
rec = bg(C + (["python3", HERE + "/poll.py", "0.25", f"{OUT}/poll{LAB}.jsonl"] if POLL else
         [f"{BIN}/examples/record_detector", "--minutes", "40", "--label", f"scan{LAB}", "--out", f"{OUT}/detector{LAB}.jsonl"]))
log = open(f"{OUT}/truth{LAB}.jsonl", "w")
time.sleep(5 if POLL else 75)
order = list(EV); rng.shuffle(order)
for name in order:
    a = time.time()
    try:
        rc = EV[name]()
    except sp.TimeoutExpired:
        rc = "timeout"
    log.write(json.dumps(dict(event=name, start=a, end=time.time(), rc=rc)) + "\n"); log.flush()
    time.sleep(8 if POLL else rng.uniform(80, 90))
for p in (browse, cli):
    os.killpg(p.pid, signal.SIGTERM)
rec.terminate(); time.sleep(1)
run([HERE + "/tunnel_lab.sh", "down"], env=env)
