#!/usr/bin/env bash
# server/loadtest/netns-soak.sh — real WireGuard tunnels under PQC rekey churn.
#
#     sudo bash netns-soak.sh CLIENTS MINUTES REKEY_EVERY_SECS
#
# Needs `instance.sh up`. Each client gets its own network namespace (pqccN)
# joined to the host by a veth pair (10.200.N.0/24), a WireGuard interface and
# key, and a real PQC handshake against the test server (test-client in the
# server image). Then, for MINUTES, each client pings 10.9.0.1 through its
# tunnel 5 times a second while being rekeyed every REKEY_EVERY_SECS:
# 512 -> 768 -> 1024 by RekeyRequest (REKEY_ESCALATES), then a fresh
# ClientHello with the same key (a reconnect: new session, same address) to
# start over. Each new PSK is hot-swapped into the running interface with
# `wg set ... preshared-key` — never `wg-quick down`. Ping loss is the
# data-plane cost of rekeying.
#
# At the end the namespaces are deleted (the tunnels die without saying
# goodbye), which the server's liveness monitor should report as tunnel_down
# and the idle sweep should then evict.

set -euo pipefail
[[ "$(id -u)" -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
N="${1:?clients}"; MIN="${2:?minutes}"; EVERY="${3:?rekey interval secs}"
DIR=/var/lib/pqc-loadtest
W="$DIR/work"
IMAGE=pqc-vpn/handshake-server:latest
HS=127.0.0.1:51831
SRV_PUB="$(wg show wgtest public-key)"
OUT="$DIR/results/netns-$(date +%H%M%S)"
mkdir -p "$OUT"

tc() { docker run --rm --network host -v "$DIR:$DIR" --entrypoint /usr/local/bin/test-client "$IMAGE" "$@"; }

cleanup() {
    for c in $(seq 1 "$N"); do
        [[ -f "$W/ping$c.pid" ]] && kill -INT "$(cat "$W/ping$c.pid")" 2>/dev/null || true
    done
    sleep 1
    for c in $(seq 1 "$N"); do ip netns del "pqcc$c" 2>/dev/null || true; done
    iptables -D INPUT -i vh+ -p udp --dport 51830 -j ACCEPT 2>/dev/null || true
}
trap cleanup EXIT

# WireGuard from the namespaces reaches wgtest's port through the veths;
# ufw's default-deny INPUT would drop it.
iptables -C INPUT -i vh+ -p udp --dport 51830 -j ACCEPT 2>/dev/null \
    || iptables -I INPUT -i vh+ -p udp --dport 51830 -j ACCEPT

declare -A LEVEL
for c in $(seq 1 "$N"); do
    ip netns del "pqcc$c" 2>/dev/null || true
    ip netns add "pqcc$c"
    ip link add "vh$c" type veth peer name "vc$c"
    ip link set "vc$c" netns "pqcc$c"
    ip addr add "10.200.$c.1/24" dev "vh$c"; ip link set "vh$c" up
    ip netns exec "pqcc$c" ip link set lo up
    ip netns exec "pqcc$c" ip addr add "10.200.$c.2/24" dev "vc$c"
    ip netns exec "pqcc$c" ip link set "vc$c" up

    (umask 077; wg genkey > "$W/c$c.key")
    tc "$HS" "@$DIR/id.pub" --wg-key "@$W/c$c.key" --algo 512 \
        --psk-out "$W/c$c.psk" --session-out "$W/c$c.sid" --out "$W/c$c.conf" >/dev/null
    addr="$(awk '/^Address/{print $3}' "$W/c$c.conf")"
    ip netns exec "pqcc$c" ip link add "wgc$c" type wireguard
    ip netns exec "pqcc$c" wg set "wgc$c" private-key "$W/c$c.key" \
        peer "$SRV_PUB" preshared-key "$W/c$c.psk" endpoint "10.200.$c.1:51830" \
        allowed-ips 10.9.0.0/24 persistent-keepalive 25
    ip netns exec "pqcc$c" ip addr add "$addr" dev "wgc$c"
    ip netns exec "pqcc$c" ip link set "wgc$c" up
    LEVEL[$c]=512
    echo "client $c: $addr, ML-KEM-512, session $(cat "$W/c$c.sid")"
done

for c in $(seq 1 "$N"); do
    ip netns exec "pqcc$c" ping -i 0.2 -W 1 10.9.0.1 > "$OUT/ping$c.log" 2>&1 &
    echo $! > "$W/ping$c.pid"
done
echo "pinging through $N tunnels; rekeying each every ${EVERY}s for ${MIN} min"

rekeys=0; reconnects=0; failures=0
end=$(( $(date +%s) + MIN * 60 ))
while (( $(date +%s) < end )); do
    sleep "$EVERY"
    for c in $(seq 1 "$N"); do
        case "${LEVEL[$c]}" in
            512)  next=768;  mode=rekey ;;
            768)  next=1024; mode=rekey ;;
            *)    next=512;  mode=reconnect ;;
        esac
        if [[ $mode == rekey ]]; then
            args=(--rekey --session "$(cat "$W/c$c.sid")")
        else
            args=()
        fi
        if tc "$HS" "@$DIR/id.pub" --wg-key "@$W/c$c.key" --algo "$next" "${args[@]}" \
                --psk-out "$W/c$c.psk.new" --session-out "$W/c$c.sid.new" >/dev/null 2>"$OUT/err$c.txt"; then
            # hot-swap: the running interface takes the new PSK, no teardown
            ip netns exec "pqcc$c" wg set "wgc$c" peer "$SRV_PUB" preshared-key "$W/c$c.psk.new"
            mv "$W/c$c.psk.new" "$W/c$c.psk"; mv "$W/c$c.sid.new" "$W/c$c.sid"
            LEVEL[$c]=$next
            [[ $mode == rekey ]] && rekeys=$((rekeys + 1)) || reconnects=$((reconnects + 1))
            echo "$(date +%T) client $c: $mode -> ML-KEM-$next" >> "$OUT/rekeys.log"
        else
            failures=$((failures + 1))
            echo "$(date +%T) client $c: $mode -> ML-KEM-$next FAILED: $(cat "$OUT/err$c.txt")" >> "$OUT/rekeys.log"
        fi
    done
done

for c in $(seq 1 "$N"); do kill -INT "$(cat "$W/ping$c.pid")" 2>/dev/null || true; done
sleep 2
{
    echo "clients=$N minutes=$MIN rekey_every=${EVERY}s"
    echo "rekeys=$rekeys reconnects=$reconnects failed=$failures"
    for c in $(seq 1 "$N"); do
        echo "client $c: $(grep -E 'packets transmitted' "$OUT/ping$c.log" || echo 'no ping summary')"
        ip netns exec "pqcc$c" wg show "wgc$c" latest-handshakes | awk '{print "  last wg handshake:", $2}'
    done
} | tee "$OUT/summary.txt"
echo "results in $OUT"
