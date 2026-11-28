"""
Week 9 (Member 3 track): paired latency measurement, relay vs. direct UDP,
per real network condition -- not a pooled anecdote.

Flagged by the team: "In his latency evaluation, measurements should say
whether they went through the relay or direct UDP." There is no pre-existing
latency evaluation script in the repo to fix; this is the tool itself.

What "relay vs. direct" actually means here (confirmed by reading
test-client.rs and server/CONNECTING.md): the PQC handshake is always a
direct TCP connection to port 51821 -- `--relay` only changes which
`Endpoint` test-client prints into the client's WireGuard config. The real
fork in the data path is downstream of the handshake, in the live WireGuard
tunnel: with the relay, WireGuard's own UDP packets are framed over a TCP
connection to port 443 by `wg-relay` (CONNECTING.md step 3); without it,
WireGuard's Endpoint points straight at the server's UDP port. So the only
thing worth measuring, and the only thing this script measures, is ping RTT
through an already-up WireGuard tunnel -- which has to be the case either
way, since skipping the relay means WireGuard talks to the server directly.

This script does not and cannot bring the tunnel up itself: that needs the
WireGuard GUI app and a real network (CONNECTING.md steps 1-4), which is a
manual, per-machine action. What it does do: once the tunnel is up, in
EITHER configuration, it fires real ICMP pings at the tunnel IP, parses
every individual RTT (not just the summary line), and appends a labelled
record -- path, network, full sample -- to a durable JSON-lines log. A
second pass over that log reports mean/median/p95/p99 per (path, network)
pair, because a relay's tail latency under loss is exactly what a single
mean hides.

Usage (after bringing the tunnel up per CONNECTING.md, once per path):
    python -m client.rl_agent.evaluate_tunnel_latency record \
        --path relay --network campus-eduroam --target 10.8.0.1 --count 60

    python -m client.rl_agent.evaluate_tunnel_latency record \
        --path direct --network campus-eduroam --target 10.8.0.1 --count 60

    python -m client.rl_agent.evaluate_tunnel_latency report
"""
import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

LOG_PATH = Path(__file__).resolve().parent / "models" / "tunnel_latency_log.jsonl"

_RTT_RE = re.compile(r"time=([\d.]+)\s*ms")


def ping_samples(target: str, count: int, timeout_s: int = 2) -> list[float]:
    """Real RTTs in ms, one per received reply, parsed from each reply line
    (not the summary line) so a run with partial packet loss still reports
    exactly the samples that came back."""
    proc = subprocess.run(
        ["ping", "-c", str(count), "-W", str(timeout_s * 1000), target],
        capture_output=True, text=True, timeout=count * timeout_s + 30,
    )
    return [float(m.group(1)) for m in _RTT_RE.finditer(proc.stdout)]


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return float("nan")
    k = (len(sorted_vals) - 1) * p
    f, c = int(k), min(int(k) + 1, len(sorted_vals) - 1)
    if f == c:
        return sorted_vals[f]
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


def summarize(samples: list[float]) -> dict:
    s = sorted(samples)
    n = len(s)
    return {
        "n": n,
        "loss_note": None,
        "mean_ms": round(sum(s) / n, 2) if n else None,
        "median_ms": round(percentile(s, 0.50), 2) if n else None,
        "p95_ms": round(percentile(s, 0.95), 2) if n else None,
        "p99_ms": round(percentile(s, 0.99), 2) if n else None,
        "min_ms": round(s[0], 2) if n else None,
        "max_ms": round(s[-1], 2) if n else None,
    }


def cmd_record(args) -> int:
    if args.path not in ("relay", "direct"):
        print("--path must be 'relay' or 'direct'", file=sys.stderr)
        return 1
    print(f"pinging {args.target} x{args.count} (path={args.path}, network={args.network})...")
    samples = ping_samples(args.target, args.count)
    requested = args.count
    received = len(samples)
    if received < requested:
        print(f"warning: {requested - received}/{requested} replies lost "
              f"(or arrived after the timeout) -- this itself is a real "
              f"relay-vs-direct signal, not just noise to discard")
    record = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "path": args.path,
        "network": args.network,
        "target": args.target,
        "requested": requested,
        "received": received,
        "packet_loss_pct": round(100.0 * (requested - received) / requested, 1),
        "samples_ms": samples,
        "summary": summarize(samples),
    }
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOG_PATH.open("a") as f:
        f.write(json.dumps(record) + "\n")
    print(json.dumps(record["summary"], indent=2))
    print(f"appended to {LOG_PATH}")
    return 0


def cmd_report(_args) -> int:
    if not LOG_PATH.exists():
        print(f"no records yet at {LOG_PATH}")
        return 0
    groups: dict[tuple[str, str], list[float]] = {}
    losses: dict[tuple[str, str], list[float]] = {}
    for line in LOG_PATH.read_text().splitlines():
        rec = json.loads(line)
        key = (rec["network"], rec["path"])
        groups.setdefault(key, []).extend(rec["samples_ms"])
        losses.setdefault(key, []).append(rec["packet_loss_pct"])

    print(f"{'network':<20} {'path':<8} {'n':>5} {'mean':>8} {'median':>8} "
          f"{'p95':>8} {'p99':>8} {'loss%':>7}")
    for (network, path), samples in sorted(groups.items()):
        s = summarize(samples)
        mean_loss = sum(losses[(network, path)]) / len(losses[(network, path)])
        # 100% loss (every ping on this path/network was lost, e.g. a
        # network that blocks raw WireGuard UDP) leaves no samples to
        # summarize -- that is itself the finding, not a formatting error,
        # so print "n/a" rather than crash on None.
        fmt = lambda v: f"{v:>8.2f}" if v is not None else f"{'n/a':>8}"
        print(f"{network:<20} {path:<8} {s['n']:>5} {fmt(s['mean_ms'])} "
              f"{fmt(s['median_ms'])} {fmt(s['p95_ms'])} {fmt(s['p99_ms'])} "
              f"{mean_loss:>7.1f}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    rec = sub.add_parser("record", help="run one labelled batch of pings")
    rec.add_argument("--path", required=True, choices=["relay", "direct"])
    rec.add_argument("--network", required=True,
                      help="free-text label for the real network, e.g. campus-eduroam")
    rec.add_argument("--target", default="10.8.0.1")
    rec.add_argument("--count", type=int, default=60)
    rec.set_defaults(func=cmd_record)

    rep = sub.add_parser("report", help="summarize all recorded batches, grouped by (network, path)")
    rep.set_defaults(func=cmd_report)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
