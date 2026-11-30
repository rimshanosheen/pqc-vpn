#!/usr/bin/env bash
# server/loadtest/instance.sh — an ISOLATED handshake-server for load/soak tests.
#
#     sudo bash instance.sh up        # create wgtest + start the test container
#     sudo bash instance.sh down      # remove both (production is never touched)
#     sudo bash instance.sh status
#
# Same image as production, but its own WireGuard interface (wgtest,
# 10.9.0.0/24, udp 51830), its own handshake port bound to 127.0.0.1:51831
# (unreachable from outside), its own identity, registry and session log in
# /var/lib/pqc-loadtest. The guard is relaxed by default so one load generator
# on one IP isn't rate limited; override with env vars, e.g.
#     sudo RATE_BURST=20 RATE_PER_MIN=30 bash instance.sh up   # production guard

set -euo pipefail
[[ "$(id -u)" -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }

IFACE=wgtest
NET=10.9.0
WG_PORT=51830
HS_PORT=51831
DIR=/var/lib/pqc-loadtest
NAME=pqc-loadtest-server
IMAGE=pqc-vpn/handshake-server:latest

up() {
    install -d -m 700 "$DIR" "$DIR/results" "$DIR/work"
    if ! ip link show "$IFACE" >/dev/null 2>&1; then
        echo "==> creating $IFACE ($NET.1/24, udp $WG_PORT)"
        [[ -f "$DIR/wg.key" ]] || (umask 077; wg genkey > "$DIR/wg.key")
        ip link add "$IFACE" type wireguard
        wg set "$IFACE" private-key "$DIR/wg.key" listen-port "$WG_PORT"
        ip addr add "$NET.1/24" dev "$IFACE"
        ip link set "$IFACE" up
    fi
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    echo "==> starting $NAME"
    docker run -d --name "$NAME" --network host \
        --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges:true \
        -v "$DIR:$DIR" "$IMAGE" \
        --bind "127.0.0.1:$HS_PORT" --identity "$DIR/id.seed" \
        --wg-interface "$IFACE" --wg-port "$WG_PORT" --tunnel-cidr "$NET.0/24" \
        --max-peers "${MAX_PEERS:-200}" --idle-timeout-secs "${IDLE:-120}" \
        --rate-burst "${RATE_BURST:-1000000}" --rate-per-min "${RATE_PER_MIN:-1000000}" \
        --max-conns "${MAX_CONNS:-256}" --session-log "$DIR/sessions.jsonl" >/dev/null
    sleep 2
    docker logs "$NAME" 2>&1 | grep -E "psk install|guard|idle|session log|listening"
}

down() {
    docker rm -f "$NAME" >/dev/null 2>&1 && echo "==> removed $NAME" || true
    ip link del "$IFACE" 2>/dev/null && echo "==> removed $IFACE" || true
}

status() {
    docker ps --filter "name=$NAME" --format '{{.Names}} {{.Status}}'
    wg show "$IFACE" 2>/dev/null | head -4 || echo "$IFACE: absent"
}

case "${1:-}" in
    up) up ;;
    down) down ;;
    status) status ;;
    *) echo "usage: sudo bash instance.sh up|down|status" >&2; exit 2 ;;
esac
