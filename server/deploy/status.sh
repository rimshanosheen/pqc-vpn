#!/usr/bin/env bash
# server/deploy/status.sh — one-command, read-only health check of the server.
#
#     bash server/deploy/status.sh [DROPLET_IP] [SSH_USER]      # from WSL / Linux
#     scripts\status.ps1                                         # from Windows
#
# Defaults: 168.144.73.113  member2
#
# Changes nothing on the server. Prints PASS/WARN/FAIL per check and exits 1 if
# anything FAILs. No secrets are printed: peers are shown by the first 8
# characters of their public key; PSKs, the identity seed and session ids never.

set -euo pipefail
IP="${1:-168.144.73.113}"
SSH_USER="${2:-member2}"

ssh -o BatchMode=yes -o ConnectTimeout=10 "$SSH_USER@$IP" 'bash -s' <<'REMOTE'
set -u
fails=0; warns=0
pass() { printf '  [PASS] %s\n' "$*"; }
warn() { printf '  [WARN] %s\n' "$*"; warns=$((warns + 1)); }
fail() { printf '  [FAIL] %s\n' "$*"; fails=$((fails + 1)); }
LOG=/var/lib/pqc-vpn/sessions.jsonl

echo "== $(hostname)  $(date -u '+%F %T') UTC  up $(uptime -p | sed 's/^up //')"

echo "-- containers"
for c in pqc-handshake-server pqc-wg-relay; do
    st=$(sudo -n docker inspect -f '{{.State.Status}} since {{.State.StartedAt}}, restarts {{.RestartCount}}' "$c" 2>/dev/null) \
        && { case "$st" in running*) pass "$c: $st";; *) fail "$c: $st";; esac; } \
        || fail "$c: not found"
done
rev=$(sudo -n docker inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' pqc-handshake-server 2>/dev/null || true)
echo "  running commit: ${rev:-unknown}"

echo "-- listeners"
for p in 51821 443; do
    ss -ltn | grep -q ":$p " && pass "tcp :$p listening" || fail "nothing listening on tcp :$p"
done
ss -lun | grep -q ':51820 ' && pass "udp :51820 (WireGuard) listening" || fail "WireGuard not listening on udp :51820"
# Week 12: the listeners clamp MSS to 1200 (path-MTU black holes); a fresh
# connection negotiates <= 1200 (1188 with TCP timestamps).
for p in 51821 443; do
    mss=$(python3 -c "import socket; s=socket.create_connection(('127.0.0.1',$p),3); print(s.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG))" 2>/dev/null)
    if [ -n "$mss" ] && [ "$mss" -le 1200 ]; then pass "tcp :$p MSS clamp active (negotiates $mss)"; else warn "tcp :$p MSS not clamped (${mss:-?}); redeploy (src/net.rs)"; fi
done
if ss -ltn | grep -q '10.8.0.1:8080 '; then
    curl -fsS -m 3 http://10.8.0.1:8080/healthz >/dev/null && pass "status page http://10.8.0.1:8080 answers" \
        || warn "status page bound but not answering"
else
    warn "status page not bound on 10.8.0.1:8080 (older image, or wg0 down)"
fi

echo "-- wireguard"
if ip link show wg0 >/dev/null 2>&1; then
    now=$(date +%s); total=0; up=0
    while read -r key ts; do
        total=$((total + 1))
        [ "$ts" -gt 0 ] && [ $((now - ts)) -lt 180 ] && up=$((up + 1))
    done < <(sudo -n wg show wg0 latest-handshakes 2>/dev/null)
    pass "wg0 up: $total peer(s), $up with a WireGuard handshake in the last 180 s"
    wgmtu=$(cat /sys/class/net/wg0/mtu)
    [ "$wgmtu" -le 1358 ] && pass "wg0 MTU $wgmtu (fits a 1438 B path)" || warn "wg0 MTU $wgmtu: 1358 avoids path-MTU black holes (wireguard-baseline.sh)"
    sudo -n iptables -t mangle -C FORWARD -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null \
        && pass "forwarded TCP MSS-clamped to the tunnel MTU" || warn "no TCPMSS clamp for wg0 forwarding"
else
    fail "wg0 is down"
fi
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] && pass "ip_forward on (full tunnel can reach the internet)" || warn "ip_forward off: full-tunnel clients get no internet"
sudo -n iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE 2>/dev/null \
    && pass "NAT for 10.8.0.0/24 present" || warn "no MASQUERADE for 10.8.0.0/24"

echo "-- firewall"
rules=$(sudo -n ufw status 2>/dev/null)
echo "$rules" | grep -q 'Status: active' && pass "ufw active" || fail "ufw not active"
for want in '51820/udp' '51821/tcp' '443/tcp'; do
    echo "$rules" | grep -q "^$want" && pass "ufw allows $want" || fail "ufw does not allow $want"
done
echo "$rules" | grep -q '8080/tcp on wg0' && pass "ufw allows 8080/tcp on wg0 only" || warn "ufw has no wg0-only rule for the status page (8080)"
if echo "$rules" | grep -E '^8080(/tcp)? ' | grep -vq 'on wg0'; then fail "8080 is open beyond wg0"; fi

echo "-- host"
disk=$(df -P / | awk 'NR==2 {print $5}' | tr -d %)
[ "$disk" -lt 85 ] && pass "disk / ${disk}% used" || warn "disk / ${disk}% used"
mem=$(free -m | awk '/^Mem:/ {print $7}')
[ "$mem" -gt 100 ] && pass "memory available ${mem} MB" || warn "memory available only ${mem} MB"
ct=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)
ctmax=$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || echo 1)
[ "$ctmax" -ge 131072 ] && pass "conntrack ${ct}/${ctmax} (host-tuning applied)" || warn "conntrack max ${ctmax}: run server/deploy/host-tuning.sh"
cc=$(cat /proc/sys/net/ipv4/tcp_congestion_control)
[ "$cc" = bbr ] && pass "TCP congestion control bbr (relay/full-tunnel speed)" || warn "TCP congestion control $cc: run server/deploy/host-tuning.sh (BBR ~15x faster relay on lossy paths)"

echo "-- session log (last 24 h)"
if sudo -n test -r "$LOG"; then
    sudo -n python3 - "$LOG" <<'PY'
import collections, json, sys, time
since = (time.time() - 86400) * 1000
ev, peers, last, starts = collections.Counter(), set(), None, []
for line in open(sys.argv[1], encoding="utf-8"):
    try:
        r = json.loads(line)
    except ValueError:
        continue
    last = r.get("ts_ms", last)
    if r.get("event") == "server_start":
        starts.append(r["ts_ms"])
    if r.get("ts_ms", 0) < since:
        continue
    ev[r.get("event")] += 1
    if r.get("event") == "handshake":
        peers.add(r.get("peer", "")[:8])
print("  events:", ", ".join(f"{k} {v}" for k, v in ev.most_common()) or "none")
print(f"  distinct clients that handshook: {len(peers)}")
if starts:
    print(f"  last server_start: {time.strftime('%F %T', time.gmtime(starts[-1] / 1000))} UTC")
if last:
    print(f"  newest entry: {(time.time() * 1000 - last) / 60000:.0f} min ago")
PY
else
    fail "session log $LOG not readable"
fi

echo
if [ "$fails" -gt 0 ]; then echo "STATUS: FAIL ($fails fail, $warns warn)"; exit 1; fi
echo "STATUS: OK ($warns warn)"
REMOTE
