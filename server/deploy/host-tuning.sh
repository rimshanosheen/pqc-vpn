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

set -euo pipefail
[[ "$(id -u)" -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }

echo "nf_conntrack" > /etc/modules-load.d/pqc-vpn-conntrack.conf
echo "options nf_conntrack hashsize=32768" > /etc/modprobe.d/pqc-vpn-conntrack.conf
modprobe nf_conntrack

cat > /etc/sysctl.d/90-pqc-vpn-net.conf <<'EOF'
# PQC-VPN host tuning (server/deploy/host-tuning.sh, Week 10)
net.netfilter.nf_conntrack_max = 131072
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 30
net.ipv4.tcp_max_tw_buckets = 65536
net.core.somaxconn = 4096
EOF
sysctl -q -p /etc/sysctl.d/90-pqc-vpn-net.conf
# hashsize can also be raised live
echo 32768 > /sys/module/nf_conntrack/parameters/hashsize 2>/dev/null || true

echo "conntrack max     : $(cat /proc/sys/net/netfilter/nf_conntrack_max)"
echo "conntrack buckets : $(cat /sys/module/nf_conntrack/parameters/hashsize)"
echo "conntrack tw      : $(cat /proc/sys/net/netfilter/nf_conntrack_tcp_timeout_time_wait)s"
echo "tcp tw buckets    : $(cat /proc/sys/net/ipv4/tcp_max_tw_buckets)"
