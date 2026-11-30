#!/usr/bin/env bash
# Week 10 (Member 3): the Wi-Fi -> droplet handshake latency cell, with a
# client-side packet capture. Needs sudo ONLY for tcpdump (macOS BPF devices
# are root-only); the handshakes themselves run as the invoking user.
#
#   sudo ./evaluation/scripts/mac_capture_wifi.sh LABEL [ROUNDS] [SEED]
#
# What it does, and nothing else:
#   1. tcpdump on the default-route interface, filtered to TCP port 51821 to
#      the droplet only, headers + full payload (the handshake bytes are
#      public: keys, ciphertexts, signatures; no secret is on the wire), into
#      evaluation/raw/pcap/LABEL-client.pcap
#   2. ten pings to the droplet, saved next to it (RTT context)
#   3. hs_timing: ROUNDS randomized blocks of 512/768/1024 (+3 warm-up),
#      paced 2.5 s, into evaluation/raw/hs/LABEL.jsonl
#   4. stops tcpdump and hands the files back to the invoking user
#   Around 2-3, unless NO_SERVER=1: droplet_observe.sh (as the invoking user,
#   over SSH) captures the server side, its CPU ticks and its session-log
#   lines for the same window (server pcaps, server CPU, E3).
set -euo pipefail
LABEL=${1:?label, e.g. wifi-home}; ROUNDS=${2:-60}; SEED=${3:-1}
DROPLET=168.144.73.113
REPO=$(cd "$(dirname "$0")/../.." && pwd)
USER_NAME=${SUDO_USER:?run this with sudo}
IFACE=$(route -n get default | awk '/interface:/{print $2}')
mkdir -p "$REPO/evaluation/raw/pcap" "$REPO/evaluation/raw/hs" "$REPO/evaluation/raw/net"
PCAP="$REPO/evaluation/raw/pcap/$LABEL-client.pcap"

tcpdump -i "$IFACE" -s 0 -U -w "$PCAP" "tcp port 51821 and host $DROPLET" &
TCPDUMP=$!
OBS="$REPO/evaluation/scripts/droplet_observe.sh"; OBS_ON=0
finish() {
  kill $TCPDUMP 2>/dev/null || true; chown "$USER_NAME" "$PCAP" 2>/dev/null || true
  # also on failure, so the droplet's tcpdump never outlives the window
  if [ "$OBS_ON" = 1 ]; then OBS_ON=0; sudo -u "$USER_NAME" "$OBS" stop "$LABEL" || true; fi
}
trap finish EXIT
sleep 2

if [ "${NO_SERVER:-0}" != 1 ]; then sudo -u "$USER_NAME" "$OBS" start "$LABEL"; OBS_ON=1; fi
sudo -u "$USER_NAME" ping -c 10 -i 0.5 "$DROPLET" > "$REPO/evaluation/raw/net/$LABEL-ping.txt"
sudo -u "$USER_NAME" "$REPO/target/release/examples/hs_timing" \
  --server "$DROPLET:51821" --vk "@$REPO/server-vk.hex" \
  --rounds "$ROUNDS" --warmup 3 --pace-ms 2500 --seed "$SEED" \
  --label "$LABEL" --out "$REPO/evaluation/raw/hs/$LABEL.jsonl"
sleep 2
if [ "$OBS_ON" = 1 ]; then OBS_ON=0; sudo -u "$USER_NAME" "$OBS" stop "$LABEL"; fi
echo "done: $PCAP and evaluation/raw/hs/$LABEL.jsonl (interface $IFACE)"
