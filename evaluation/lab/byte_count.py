#!/usr/bin/env python3
"""Does the app count bytes correctly with the tunnel up? (run as root in the lab VM)

Sends a known 50 MB with iperf3 in each direction with no tunnel, with the
tunnel over UDP, and with the tunnel through the TCP relay (how the app ships).
Compares iperf3's own count, a packet capture on the physical link, the kernel
counters, the detector's reading (record_detector: traffic.rs) and the agent's
UPLOAD input (vertical_slice: device_state.rs)."""
import json, os, re, subprocess as sp, sys, time
BIN = os.environ["BIN"]; LAB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tunnel_lab.sh")
OUT = sys.argv[1]; MB = 50; RATE = "20M"          # 2.5 MB/s: below the 5 MB/s cap on the UPLOAD input
NS = ["ip", "netns", "exec", "qcli"]

def counters():
    t = sp.run(NS + ["cat", "/proc/net/dev"], capture_output=True, text=True).stdout
    return {m[1]: (int(m[3]), int(m[2])) for m in re.finditer(r"^\s*(\S+):\s*(\d+)(?:\s+\d+){7}\s+(\d+)", t, re.M)}

rows = []
for mode in ("none", "udp", "relay"):
    for direction in ("up", "down"):
        tag = f"{mode}-{direction}"; trace = f"/var/tmp/qrypt-lab/{tag}.jsonl"; cap = f"/var/tmp/qrypt-lab/{tag}.pcap"
        cli = None
        if mode != "none":
            cli = sp.Popen([LAB, "connect", mode, "14"], stdout=open(f"/var/tmp/qrypt-lab/{tag}.log", "w"), stderr=sp.STDOUT, stdin=sp.DEVNULL)
            time.sleep(6)
        rec = sp.Popen(NS + [f"{BIN}/examples/record_detector", "--minutes", "0.75", "--label", tag, "--out", trace], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        dump = sp.Popen(NS + ["tcpdump", "-i", "vcli", "-s", "96", "-w", cap], stderr=sp.DEVNULL)
        time.sleep(7)
        a = counters()
        r = sp.run(NS + ["iperf3", "-c", "1.1.1.1", "-n", f"{MB}000000", "-b", RATE, "-J"] + (["-R"] if direction == "down" else []), capture_output=True, text=True)
        time.sleep(6)
        b = counters(); dump.terminate(); rec.wait(); cli and cli.wait()
        end = json.loads(r.stdout)["end"]; sent = end["sum_received"]["bytes"]
        i = 0 if direction == "up" else 1
        iface = {k: (b[k][i] - a.get(k, (0, 0))[i]) / 1e6 for k in b}
        ticks = [json.loads(x) for x in open(trace)]; ticks = [x for x in ticks if x["kind"] == "tick"]
        key = "upload_bytes_per_sec" if direction == "up" else "download_bytes_per_sec"
        ts = [int(x["t_unix_ms"]) / 1e3 for x in ticks]; dt = [5.0] + [q - p for p, q in zip(ts, ts[1:])]
        det = sum(x[key] * d for x, d in zip(ticks, dt)) / 1e6
        agent = None
        if cli and direction == "up":
            log = open(f"/var/tmp/qrypt-lab/{tag}.log").read()
            agent = sum(float(s.split()[3]) for s in re.findall(r"state \[([^\]]+)\]", log)) * 5e6 * 5 / 1e6
        src = "10.99.0.2" if direction == "up" else "not 10.99.0.2"
        flt = "src host 10.99.0.2" if direction == "up" else "dst host 10.99.0.2"
        q = sp.run(["sh", "-c", f"tcpdump -r {cap} -e -n '{flt}' 2>/dev/null"], capture_output=True, text=True).stdout
        wire = sum(int(x) for x in re.findall(r"^\S+ \S+ > \S+ ethertype .*?length (\d+):", q, re.M)) / 1e6
        rows.append(dict(mode=mode, direction=direction, iperf3_MB=round(sent / 1e6, 2), capture_physical_MB=round(wire, 2),
                         interfaces_MB={k: round(v, 2) for k, v in iface.items()}, detector_MB=round(det, 2),
                         agent_upload_input_MB=None if agent is None else round(agent, 1),
                         max_threat=max(x["threat"] for x in ticks), detector_ratio=round(det / (sent / 1e6), 2)))
        print(json.dumps(rows[-1]), flush=True)
        os.remove(cap)
json.dump(rows, open(OUT, "w"), indent=1)
