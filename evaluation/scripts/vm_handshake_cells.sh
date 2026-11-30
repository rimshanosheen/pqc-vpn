#!/usr/bin/env bash
# Week 10 (Member 3): handshake latency cells from the Linux VM, as root.
#
#   vm_handshake_cells.sh wan [ROUNDS] [TAG] # VM -> droplet, real WAN path
#                                            # TAG names the network (default vm-wan)
#   vm_handshake_cells.sh loopback [ROUNDS]  # VM -> local handshake-server on 127.0.0.1
#
# wan: four conditions, interleaved in blocks of 5 rounds
#      (loss0, loss1, loss5, cpu, loss0, loss1, ...) so slow drift in the
#      Wi-Fi/WAN path hits every condition equally. loss = tc netem on eth0
#      egress; cpu = stress-ng, every CPU at 90%. tcpdump captures port 51821
#      on eth0 for the whole run. Each block is a separate hs_timing call with
#      --round-offset, so round numbers stay unique per condition.
# loopback: a local handshake-server (rate limits raised, dry-run PSK install,
#      no session log contention), tcpdump on lo, ROUNDS rounds, no pacing.
#
# Everything is reverted on exit.
set -euo pipefail
MODE=${1:?wan|loopback}; ROUNDS=${2:-60}; TAG=${3:-vm-wan}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=/home/hammadahmed/target-linux/release
HS=$T/examples/hs_timing
RAW=$REPO/evaluation/raw
mkdir -p "$RAW/pcap" "$RAW/hs" "$RAW/server"
pids=()
cleanup() {
  tc qdisc del dev eth0 root 2>/dev/null || true
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done
  pkill stress-ng 2>/dev/null || true
}
trap cleanup EXIT INT TERM

if [ "$MODE" = wan ]; then
  DROPLET=168.144.73.113
  tcpdump -i eth0 -s 0 -U -w "$RAW/pcap/$TAG-client.pcap" "tcp port 51821 and host $DROPLET" 2>/dev/null & pids+=($!)
  sleep 2
  BLOCK=5; NB=$(( (ROUNDS + BLOCK - 1) / BLOCK ))
  for b in $(seq 0 $((NB - 1))); do
    for cond in loss0 loss1 loss5 cpu; do
      tc qdisc del dev eth0 root 2>/dev/null || true
      case $cond in
        loss1) tc qdisc replace dev eth0 root netem loss 1% ;;
        loss5) tc qdisc replace dev eth0 root netem loss 5% ;;
        cpu) stress-ng --cpu "$(nproc)" --cpu-load 90 --timeout 120s >/dev/null 2>&1 & sleep 3 ;;
      esac
      warm=0; [ "$b" -eq 0 ] && warm=3
      "$HS" --server "$DROPLET:51821" --vk "@$REPO/server-vk.hex" --rounds "$BLOCK" --warmup "$warm" \
        --round-offset $((b * BLOCK + (b > 0 ? 3 : 0))) --pace-ms 2500 --seed $((1000 + b)) \
        --label "$TAG-$cond" --out "$RAW/hs/$TAG.jsonl" 2>/dev/null
      pkill stress-ng 2>/dev/null || true
      echo "block $b $cond done"
    done
  done
else
  SRV=$T/handshake-server
  WORK=$(mktemp -d)
  "$SRV" --bind 127.0.0.1:51899 --identity "$WORK/id.seed" --rate-burst 100000 --rate-per-min 100000 \
    --replay-window-secs 1 --session-log "$RAW/server/vm-loopback-sessions.jsonl" > "$WORK/srv.log" 2>&1 & pids+=($!)
  sleep 2
  tcpdump -i lo -s 0 -U -w "$RAW/pcap/vm-loopback-client.pcap" "tcp port 51899" 2>/dev/null & pids+=($!)
  sleep 2
  "$HS" --server 127.0.0.1:51899 --vk "@$WORK/id.pub" --rounds "$ROUNDS" --warmup 10 --pace-ms 20 \
    --seed 7 --label vm-loopback --out "$RAW/hs/vm-loopback.jsonl" 2>/dev/null
  sleep 1
fi
echo "done: $MODE"
