#!/bin/sh
# Server container: its own wg0, a pcap of WireGuard + handshake traffic,
# then Member 2's handshake-server with command-line overrides only.
set -eu
mkdir -p /out/ident
ip link add wg0 type wireguard
wg genkey > /tmp/srv.key
wg set wg0 listen-port 51820 private-key /tmp/srv.key
ip addr add 10.8.0.1/24 dev wg0
ip link set wg0 up
tcpdump -i eth0 -U -s 128 -w /out/server.pcap 'udp port 51820 or tcp port 51821' 2>/out/tcpdump.err &
exec handshake-server --bind 0.0.0.0:51821 \
  --identity /out/ident/server-identity.seed \
  --wg-interface wg0 --wg-port 51820 --tunnel-cidr 10.8.0.0/24 \
  --rate-burst 100000 --rate-per-min 100000 --max-peers 1000 \
  --session-log /out/sessions.jsonl
