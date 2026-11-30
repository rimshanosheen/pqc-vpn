#!/usr/bin/env bash
# Week 10 (Member 3): read-only observation of the droplet during a
# measurement window, from the Mac, over SSH (member2 account, sudo for
# tcpdump and the root-owned session log). Nothing on the droplet is changed:
# no config, no restart; only a tcpdump process for the window and files in
# /tmp that are removed again.
#
#   droplet_observe.sh start LABEL    # before the client cell
#   droplet_observe.sh stop  LABEL    # after it; pulls everything into raw/
#
# Produces (PREREGISTRATION.md s.3 and s.6.2):
#   raw/pcap/LABEL-server.pcap        server-side capture, TCP 51821, only the
#                                     measuring client's public address
#   raw/server/LABEL-sessions.jsonl   the server's session-log lines written
#                                     during the window (`src` redacted: it is
#                                     the measuring network's public IP; no
#                                     metric uses it, matching is on peer key,
#                                     algo and time)
#   raw/server/LABEL-cpu.txt          handshake-server utime+stime (clock
#                                     ticks, /proc/PID/stat) at start and stop,
#                                     CLK_TCK, and the number of handshake
#                                     lines (ours and anyone else's) in the
#                                     window, for server CPU per handshake
set -euo pipefail
CMD=${1:?start|stop}; LABEL=${2:?label}
HOST=${DROPLET_SSH:-member2@168.144.73.113}
KEY=${DROPLET_KEY:-$(eval echo "~$(id -un)")/.ssh/pqc_droplet}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
RAW=$REPO/evaluation/raw
R=/tmp/m3obs-$LABEL
ssh_() { ssh -i "$KEY" -o BatchMode=yes "$HOST" "$@"; }

snap='PID=$(sudo -n ss -ltnp | sed -n "s/.*:51821 .*pid=\([0-9]*\).*/\1/p" | head -1)
echo "t_unix_ms $(date +%s%3N)"; echo "pid $PID"; echo "clk_tck $(getconf CLK_TCK)"
echo "utime_stime $(awk "{print \$14, \$15}" /proc/$PID/stat)"
echo "session_log_lines $(sudo -n cat /var/lib/pqc-vpn/sessions.jsonl | wc -l)"'

case $CMD in
  start)
    ssh_ "set -e; mkdir -p $R; ME=\$(echo \$SSH_CLIENT | cut -d' ' -f1)
      { $snap; } > $R/start.txt
      sudo -n nohup tcpdump -i eth0 -s 0 -U -w $R/server.pcap \"tcp port 51821 and host \$ME\" > $R/tcpdump.log 2>&1 &
      echo \$! > $R/tcpdump.pid; sleep 2; cat $R/start.txt"
    ;;
  stop)
    mkdir -p "$RAW/pcap" "$RAW/server"
    ssh_ "set -e; sleep 2; sudo -n kill \$(cat $R/tcpdump.pid) || true; sleep 1
      { $snap; } > $R/stop.txt; cat $R/start.txt $R/stop.txt"
    ssh_ "sudo -n cat $R/server.pcap" > "$RAW/pcap/$LABEL-server.pcap"
    # session-log lines appended during the window, src redacted
    ssh_ "a=\$(awk '/^session_log_lines/{print \$2}' $R/start.txt); b=\$(awk '/^session_log_lines/{print \$2}' $R/stop.txt)
      sudo -n sed -n \"\$((a+1)),\${b}p\" /var/lib/pqc-vpn/sessions.jsonl" \
      | sed -E 's/"src":"[^"]*"/"src":"redacted"/' > "$RAW/server/$LABEL-sessions.jsonl"
    { echo "# droplet handshake-server, /proc/PID/stat utime stime in clock ticks"
      echo "## start"; ssh_ "cat $R/start.txt"; echo "## stop"; ssh_ "cat $R/stop.txt"
      echo "## handshake lines in window: $(grep -c '"event":"handshake"' "$RAW/server/$LABEL-sessions.jsonl" || true)"
    } > "$RAW/server/$LABEL-cpu.txt"
    ssh_ "sudo -n rm -rf $R"
    cat "$RAW/server/$LABEL-cpu.txt"
    echo "pulled: pcap/$LABEL-server.pcap ($(wc -c < "$RAW/pcap/$LABEL-server.pcap") B), server/$LABEL-sessions.jsonl ($(wc -l < "$RAW/server/$LABEL-sessions.jsonl") lines)"
    ;;
  *) echo "start|stop" >&2; exit 2 ;;
esac
