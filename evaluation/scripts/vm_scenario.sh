#!/usr/bin/env bash
# Week 10 (Member 3): drive one scripted scenario while recording a real
# per-tick session trace. Runs as root INSIDE the Linux evaluation machine
# (OrbStack `pqceval`, Ubuntu 24.04), where the client's full Linux signal
# path is live (desktop/src-tauri/src/traffic.rs reads /proc/net/tcp and
# /proc/net/snmp; on macOS those inputs are not implemented).
#
#   vm_scenario.sh SCENARIO SESSION MINUTES OUT.jsonl [SERVER] [VK_FILE]
#
# SCENARIO:
#   idle          nothing added; whatever the machine does on its own
#   threat        sustained attack-shaped traffic, the live analogue of the
#                 Week 8 captures: an nmap TCP-connect scan of 1000 ports of
#                 192.0.2.1 (RFC 5737 TEST-NET-1: assigned to nobody, SYNs go
#                 unanswered) at parallelism 100 (port-scan signature), then
#                 a 200 MB upload to the host (exfiltration signature), 20 s
#                 apart, repeated to the end. The scan target is unanswered
#                 on purpose: the client's Layer 2 input is a /proc/net/tcp
#                 snapshot every 5 s, and the pilot showed a scan of
#                 responsive closed ports (127.0.0.1) completes between
#                 snapshots and is never seen (see PREREGISTRATION.md s.1).
#   constrained   stress-ng: every CPU at 90% load plus one VM worker holding
#                 60% of RAM (resource-constrained device)
#   lossy1 / lossy5   tc netem 1% / 5% random loss on eth0 egress
#
# Everything the script changes is undone on exit (trap), including netem.
# The host-side sink for the upload is `nc -lk 9999 > /dev/null` on the Mac;
# HOST is reached as host.orb.internal.
set -euo pipefail

SCENARIO=${1:?scenario}; SESSION=${2:?session}; MINUTES=${3:?minutes}; OUT=${4:?out}
SERVER=${5:-168.144.73.113:51821}; VK=${6:-server-vk.hex}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
BIN=${RECORD_TRACE_BIN:-$HOME/target-linux/release/examples/record_trace}
SINK_HOST=${SINK_HOST:-host.orb.internal}; SINK_PORT=${SINK_PORT:-9999}
IFACE=${IFACE:-eth0}

pids=()
cleanup() {
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done
  pkill -P $$ 2>/dev/null || true
  tc qdisc del dev "$IFACE" root 2>/dev/null || true
}
trap cleanup EXIT INT TERM

threat_loop() {
  while true; do
    nmap -sT -Pn -n -p 1-1000 --min-parallelism 100 --max-rate 300 --max-retries 0 192.0.2.1 >/dev/null 2>&1 || true
    sleep 20
    head -c 200000000 /dev/urandom | nc -N -w 5 "$SINK_HOST" "$SINK_PORT" || true
    sleep 20
  done
}

case "$SCENARIO" in
  idle) ;;
  threat) threat_loop & pids+=($!) ;;
  constrained)
    stress-ng --cpu "$(nproc)" --cpu-load 90 --vm 1 --vm-bytes 60% --timeout "$((MINUTES * 60 + 120))s" \
      >/dev/null 2>&1 & pids+=($!) ;;
  lossy1) tc qdisc replace dev "$IFACE" root netem loss 1% ;;
  lossy5) tc qdisc replace dev "$IFACE" root netem loss 5% ;;
  *) echo "unknown scenario $SCENARIO" >&2; exit 2 ;;
esac

# Let the load reach steady state before the session connects, so the
# connect-time reading already reflects the scenario.
sleep 15
cd "$REPO"
"$BIN" --server "$SERVER" --vk "@$VK" --minutes "$MINUTES" \
  --scenario "$SCENARIO" --session "$SESSION" --out "$OUT"
