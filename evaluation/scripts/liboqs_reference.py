"""Week 10 external check: the same operations through liboqs, on the same CPU.

liboqs is the reference that `speed_kem` / `speed_sig` publish numbers for.
Running it here, per call, through liboqs-python on the same machine as
`core/examples/crypto_samples.rs`, gives a like-for-like external reference
without having to find a published run on an identical CPU. The Python call
overhead (~1-2 us per call, measured below with a no-op) is reported so it
can be subtracted, not hidden.

Writes the same CSV shape as crypto_samples.rs: host,round,op,level,ns,warmup.

    python evaluation/scripts/liboqs_reference.py --n 2000 --host m2 --out evaluation/raw/crypto/liboqs_m2.csv
"""
import argparse
import csv
import os
import random
import time

import oqs

KEMS = {"ML-KEM-512": "ML-KEM-512", "ML-KEM-768": "ML-KEM-768", "ML-KEM-1024": "ML-KEM-1024"}
# The server signs a transcript whose length depends on the KEM level
# (core/benches/crypto.rs prints them: 1726 / 2430 / 3295 bytes).
TRANSCRIPT_LEN = {"ML-KEM-512": 1726, "ML-KEM-768": 2430, "ML-KEM-1024": 3295}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=1000)
    ap.add_argument("--warmup", type=int, default=50)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--host", default="unknown")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    rng = random.Random(a.seed)
    signer = oqs.Signature("ML-DSA-65")
    sig_pk = signer.generate_keypair()
    verifier = oqs.Signature("ML-DSA-65")
    kems = {lvl: oqs.KeyEncapsulation(name) for lvl, name in KEMS.items()}

    def one(op: str, lvl: str) -> int:
        if op == "noop":
            t = time.perf_counter_ns()
            return time.perf_counter_ns() - t
        if op in ("keygen", "encaps", "decaps"):
            k = oqs.KeyEncapsulation(KEMS[lvl])
            t = time.perf_counter_ns()
            pk = k.generate_keypair()
            dt = time.perf_counter_ns() - t
            if op == "keygen":
                return dt
            t = time.perf_counter_ns()
            ct, _ss = kems[lvl].encap_secret(pk)
            dt = time.perf_counter_ns() - t
            if op == "encaps":
                return dt
            t = time.perf_counter_ns()
            k.decap_secret(ct)
            return time.perf_counter_ns() - t
        msg = os.urandom(TRANSCRIPT_LEN[lvl])
        t = time.perf_counter_ns()
        sig = signer.sign(msg)
        dt = time.perf_counter_ns() - t
        if op == "sign":
            return dt
        t = time.perf_counter_ns()
        assert verifier.verify(msg, sig, sig_pk)
        return time.perf_counter_ns() - t

    jobs = [(op, lvl) for lvl in KEMS for op in ("keygen", "encaps", "decaps", "sign", "verify")]
    jobs.append(("noop", "none"))
    with open(a.out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["host", "round", "op", "level", "ns", "warmup"])
        for rnd in range(a.warmup + a.n):
            rng.shuffle(jobs)
            for op, lvl in jobs:
                w.writerow([a.host, rnd, op, lvl, one(op, lvl), str(rnd < a.warmup).lower()])
    print(f"liboqs {oqs.oqs_version()}: wrote {(a.warmup + a.n) * len(jobs)} rows to {a.out}")


if __name__ == "__main__":
    main()
