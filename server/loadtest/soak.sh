#!/usr/bin/env bash
# server/loadtest/soak.sh — the Week 10 soak: load + real tunnels + monitoring.
#
#     sudo bash soak.sh SOAK_MINUTES DRAIN_MINUTES
#
# Needs `instance.sh up`. In parallel, for SOAK_MINUTES:
#   - load-test: 4 workers, 3 keys each, 2 rekeys/session, 20% chaos, 100 ms
#     think time (sustained heavy load, not CPU saturation, so the tunnels and
#     the production server on the same 1-vCPU box aren't starved);
#   - netns-soak: 3 real WireGuard tunnels pinging through, rekeyed every 30 s;
# and monitor.sh samples the test server every 10 s for SOAK + DRAIN minutes,
# so the drain shows whether threads, fds, connections and peers return to
# their idle baseline after the load stops and idle eviction (120 s) runs.
#
# Results land in /var/lib/pqc-loadtest/results/B-*.

set -euo pipefail
[[ "$(id -u)" -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
SOAK="${1:?soak minutes}"; DRAIN="${2:?drain minutes}"
HERE="$(cd "$(dirname "$0")" && pwd)"
DIR=/var/lib/pqc-loadtest
R="$DIR/results"

echo "$(date +%T) soak start: ${SOAK} min load + tunnels, then ${DRAIN} min drain"
bash "$HERE/monitor.sh" $(( (SOAK + DRAIN) * 60 )) "$R/B-monitor.csv" 10 &
MON=$!
sleep 30   # idle baseline first

bash "$HERE/netns-soak.sh" 3 "$SOAK" 30 > "$R/B-netns.txt" 2>&1 &
NS=$!
docker run --rm --network host -v "$DIR:$DIR" --entrypoint /usr/local/bin/load-test \
    pqc-vpn/handshake-server:latest 127.0.0.1:51831 "@$DIR/id.pub" \
    --workers 4 --keys-per-worker 3 --rekeys 2 --chaos 0.2 --think-ms 100 \
    --duration-secs $(( SOAK * 60 )) --json "$R/B-load.json" > "$R/B-load.txt" 2>&1 || true
wait "$NS" || true
echo "$(date +%T) load + tunnels done; draining"
wait "$MON" || true
docker exec pqc-loadtest-server session-report "$DIR/sessions.jsonl" > "$R/B-session-report.txt"
echo "$(date +%T) soak done"
