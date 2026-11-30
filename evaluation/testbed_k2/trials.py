#!/usr/bin/env python3
"""
Week 11 step-down testbed (Member 3): runs inside a client container. Runs n
handshakes per level, in shuffled order, against the server behind the
router, and appends one JSON line per handshake to /out/k2_events.jsonl.
Design: evaluation/PREREGISTRATION_stepdown_k2.md.

    trials.py --levels 512,768,1024 --n 20 --seed 7 --cond '{"block":"B1",...}'
"""
import argparse
import json
import os
import random
import subprocess
import time

SRV = os.environ.get("K2_SERVER", "10.99.2.10")
VK = "@/out/ident/server-identity.pub"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--levels", default="512,768,1024")
    ap.add_argument("--n", type=int, required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--cond", required=True)
    a = ap.parse_args()
    cond = json.loads(a.cond)
    if not os.path.exists("/tmp/wgkey"):
        k = subprocess.run(["wg", "genkey"], capture_output=True, text=True, check=True).stdout
        open("/tmp/wgkey", "w").write(k)
    order = [lvl for lvl in a.levels.split(",")] * a.n
    random.Random(a.seed).shuffle(order)
    with open("/out/k2_events.jsonl", "a", buffering=1) as ev:
        for i, lvl in enumerate(order):
            args = ["test-client", f"{SRV}:51821", VK, "--algo", lvl, "--wg-key", "@/tmp/wgkey",
                    "--wg-endpoint", SRV, "--psk-out", "/tmp/psk"]
            t0 = time.time()
            r = subprocess.run(args, capture_output=True, text=True)
            t1 = time.time()
            rec = dict(ev="hs", kem=lvl, ok=r.returncode == 0, t0=t0, t1=t1, dt=t1 - t0, i=i, **cond)
            if r.returncode != 0:
                rec["err"] = (r.stderr or r.stdout)[-200:]
            ev.write(json.dumps(rec) + "\n")
            time.sleep(0.3)


if __name__ == "__main__":
    main()
