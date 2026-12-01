#!/usr/bin/env bash
# server/deploy/host-tuning.sh — kernel limits for a public handshake server.
#
#     sudo bash host-tuning.sh          # idempotent; persists across reboots
#
# Found by the Week 10 load test. ufw tracks every connection in netfilter's
# conntrack table; on a 1 GB droplet it holds only 8192 entries and keeps each
# closed TCP connection for 120 s. Above ~70 new connections/s the table fills
# and the kernel logs "nf_conntrack: table full, dropping packet" and drops
# NEW packets for the whole machine — the handshake server, the relay, SSH and
# WireGuard alike — before any application-level rate limit can act. One
# rekey stalled 68 s (six SYN retries) when the load test hit it.
#
# Fix: a larger table (~40 MB at 131072 entries), a 30 s conntrack TIME_WAIT,
# and more TIME_WAIT buckets. The module is loaded at boot so the sysctls
# apply before ufw first loads it.
#
# Week 11: BBR congestion control (+ the fq qdisc it is designed for). From
# eduroam, the path to this droplet loses enough packets that CUBIC held every
# TCP connection to ~35-44 KB/s, and the wg-relay carries a whole full tunnel
# in ONE TCP connection, so the full tunnel ran at ~35 KB/s (YouTube's home
# page 26 s). Measured with BBR on the same network: a single flow 44 -> 736-780
# KB/s; through the full tunnel YouTube 26 s -> 4.4 s and a 5 MB download 90 s+
# -> 6.5 s. The server is the sender for downloads, so only it needs BBR.

set -euo pipefail
[[ "$(id -u)" -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }

echo "tcp_bbr" > /etc/modules-load.d/pqc-vpn-bbr.conf
modprobe tcp_bbr
echo "nf_conntrack" > /etc/modules-load.d/pqc-vpn-conntrack.conf
echo "options nf_conntrack hashsize=32768" > /etc/modprobe.d/pqc-vpn-conntrack.conf
modprobe nf_conntrack

cat > /etc/sysctl.d/90-pqc-vpn-net.conf <<'EOF'
# PQC-VPN host tuning (server/deploy/host-tuning.sh, Week 10)
net.netfilter.nf_conntrack_max = 131072
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 30
net.ipv4.tcp_max_tw_buckets = 65536
net.core.somaxconn = 4096
# Week 11: BBR for lossy long-haul client paths (see the header)
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
# Week 12: path-MTU black holes (Member 3's step 0a: a campus path with MTU
# 1438 and no ICMP). The listeners clamp MSS to 1200 (src/net.rs); this makes
# the kernel also step down on its own when full-size segments vanish.
net.ipv4.tcp_mtu_probing = 1
EOF
sysctl -q -p /etc/sysctl.d/90-pqc-vpn-net.conf
# hashsize can also be raised live
echo 32768 > /sys/module/nf_conntrack/parameters/hashsize 2>/dev/null || true
# default_qdisc only applies to qdiscs created later: give the uplink fq now.
uplink=$(ip -o route get 1.1.1.1 | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}')
[ -n "$uplink" ] && tc qdisc replace dev "$uplink" root fq

echo "conntrack max     : $(cat /proc/sys/net/netfilter/nf_conntrack_max)"
echo "conntrack buckets : $(cat /sys/module/nf_conntrack/parameters/hashsize)"
echo "conntrack tw      : $(cat /proc/sys/net/netfilter/nf_conntrack_tcp_timeout_time_wait)s"
echo "tcp tw buckets    : $(cat /proc/sys/net/ipv4/tcp_max_tw_buckets)"
echo "tcp congestion    : $(cat /proc/sys/net/ipv4/tcp_congestion_control) (qdisc $(cat /proc/sys/net/core/default_qdisc))"
echo "tcp mtu probing   : $(cat /proc/sys/net/ipv4/tcp_mtu_probing)"
