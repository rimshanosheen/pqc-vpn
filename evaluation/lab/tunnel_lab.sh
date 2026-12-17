#!/usr/bin/env bash
# A closed copy of the product in two Linux network namespaces: the real
# handshake-server + wg-relay in one, the real client session (vertical_slice,
# the app's own session code, full tunnel) in the other. There is no route out:
# the addresses below exist only inside the namespaces, so nothing here can
# reach the live server or the internet.
#
#   sudo ./tunnel_lab.sh up                 # namespaces, server, relay
#   sudo ./tunnel_lab.sh connect [relay|udp] [ticks]
#   sudo ./tunnel_lab.sh down
#   sudo ip netns exec qcli <command>       # run something on the client side
# LAB=2 (any suffix) runs a second, independent lab beside the first.
set -euo pipefail
BIN=${BIN:-/home/$(logname 2>/dev/null || echo "$SUDO_USER")/target-linux/release}
LAB=${LAB:-}; S=qsrv$LAB; C=qcli$LAB
D=${LAB_DIR:-/var/tmp/qrypt-lab$LAB}
SRV_IP=168.144.73.113     # the client's built-in server address, faked locally
PING_IP=1.1.1.1           # the client's built-in ping/DNS address, faked locally

up() {
  down 2>/dev/null || true
  mkdir -p "$D"/{srv,cli,bin}; chmod 700 "$D"
  ip netns add $S; ip netns add $C
  ip link add vsrv netns $S type veth peer name vcli netns $C
  ip -n $S addr add 10.99.0.1/24 dev vsrv; ip -n $C addr add 10.99.0.2/24 dev vcli
  for n in $S $C; do ip -n $n link set lo up; done
  ip -n $S link set vsrv up; ip -n $C link set vcli up
  ip -n $C route add default via 10.99.0.1
  for a in $SRV_IP $PING_IP; do ip -n $S addr add $a/32 dev lo; done
  ip netns exec $S sysctl -qw net.ipv4.ip_forward=1
  wg genkey > "$D/srv/wg.key"; chmod 600 "$D/srv/wg.key"
  ip -n $S link add wg0 type wireguard
  ip netns exec $S wg set wg0 listen-port 51820 private-key "$D/srv/wg.key"
  ip -n $S addr add 10.8.0.1/24 dev wg0; ip -n $S link set wg0 mtu 1358 up
  # wg-quick wants resolvconf for the tunnel's DNS lines; names don't matter here
  printf '#!/bin/sh\ncat >/dev/null 2>&1 </dev/null; exit 0\n' > "$D/bin/resolvconf"; chmod +x "$D/bin/resolvconf"
  ip netns exec $S "$BIN/handshake-server" --identity "$D/srv/id.seed" --wg-interface wg0 > "$D/srv/server.log" 2>&1 &
  ip netns exec $S "$BIN/wg-relay" server > "$D/srv/relay.log" 2>&1 &
  ip netns exec $S iperf3 -s > "$D/srv/iperf.log" 2>&1 &
  sleep 2; tail -n 2 "$D/srv/server.log"; cat "$D/srv/relay.log"
}

connect() {
  local mode=${1:-relay} ticks=${2:-30} norelay=0
  [ "$mode" = udp ] && norelay=1
  PATH="$D/bin:$PATH" XDG_DATA_HOME="$D/cli" QRYPT_FULL_TUNNEL=1 QRYPT_NO_RELAY=$norelay \
    ip netns exec $C "$BIN/examples/vertical_slice" "$SRV_IP:51821" "@$D/srv/id.pub" "$ticks"
}

down() {
  for n in $C $S; do
    ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null || true
  done
  sleep 1
  for n in $C $S; do ip netns del $n 2>/dev/null || true; done
}

"$@"
