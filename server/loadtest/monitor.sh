#!/usr/bin/env bash
# server/loadtest/monitor.sh — sample the test server's resources to CSV.
#
#     sudo bash monitor.sh SECONDS OUT.csv [INTERVAL]
#
# Columns: elapsed seconds; the server process's threads, RSS (kB) and open
# file descriptors; established TCP connections on its port; peers on wgtest;
# peers in its registry; session-log lines; host MemAvailable (MB); 1-min
# load. "No leaked state" means threads, fds, TCP connections and peers all
# fall back to their idle baseline once the load stops and eviction runs.

set -euo pipefail
[[ "$(id -u)" -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
SECS="${1:?seconds}"
OUT="${2:?out.csv}"
EVERY="${3:-5}"
DIR=/var/lib/pqc-loadtest
NAME=pqc-loadtest-server

PID="$(docker inspect -f '{{.State.Pid}}' "$NAME")"
echo "t,threads,rss_kb,fds,tcp_conns,wg_peers,registry_peers,log_lines,mem_avail_mb,load1" > "$OUT"
start=$(date +%s)
while :; do
    now=$(date +%s); t=$((now - start))
    (( t > SECS )) && break
    threads=$(awk '/^Threads:/{print $2}' "/proc/$PID/status")
    rss=$(awk '/^VmRSS:/{print $2}' "/proc/$PID/status")
    fds=$(ls "/proc/$PID/fd" | wc -l)
    tcp=$(ss -Htn state established '( sport = :51831 )' | wc -l)
    wgp=$(wg show wgtest peers 2>/dev/null | wc -l)
    reg=$(python3 -c "import json;print(len(json.load(open('$DIR/peers.json'))['peers']))" 2>/dev/null || echo 0)
    lines=$(wc -l < "$DIR/sessions.jsonl" 2>/dev/null || echo 0)
    mem=$(awk '/^MemAvailable:/{print int($2/1024)}' /proc/meminfo)
    load=$(cut -d' ' -f1 /proc/loadavg)
    echo "$t,$threads,$rss,$fds,$tcp,$wgp,$reg,$lines,$mem,$load" >> "$OUT"
    sleep "$EVERY"
done
