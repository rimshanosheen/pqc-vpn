#!/usr/bin/env bash
# Week 10 (Member 3): unattended rest of the campaign after the Wi-Fi cell.
# Run detached on the Mac (nohup), as the normal user:
#   1. logs en0's MTU every minute to raw/net/en0-mtu.log (the clamp,
#      PREREGISTRATION.md s.11, resets if Wi-Fi reconnects)
#   2. keeps the Mac awake (caffeinate) and runs the upload sink for the
#      threat scenario (nc on 9999)
#   3. waits for wifi-home to finish (its server-side CPU file is written
#      last), then starts in the VM, detached: vm-wan cells, 60 s pause,
#      trace campaign. Never overlaps with wifi-home (shared IP rate limit).
set -uo pipefail
REPO=$(cd "$(dirname "$0")/../.." && pwd)
RAW=$REPO/evaluation/raw
mkdir -p "$RAW/net"
( while true; do echo "$(date -u +%FT%TZ) $(ifconfig en0 | grep -o 'mtu [0-9]*')"; sleep 60; done ) \
  >> "$RAW/net/en0-mtu.log" 2>&1 &
MTU_LOG=$!
caffeinate -ims -t 21600 & CAF=$!
nc -lk 9999 > /dev/null 2>&1 & SINK=$!
trap 'kill $MTU_LOG $CAF $SINK 2>/dev/null' EXIT

until [ -s "$RAW/server/wifi-home-cpu.txt" ]; do sleep 20; done
sleep 30
echo "$(date -u +%FT%TZ) wifi-home finished; starting vm-wan + traces"
orb -m pqceval -u root bash -c "cd '$REPO' && setsid nohup bash -c '
  echo \$(date -u +%FT%TZ) vm-wan start
  ./evaluation/scripts/vm_handshake_cells.sh wan 60 vm-wan; echo \$(date -u +%FT%TZ) vm-wan end rc=\$?
  sleep 60
  ./evaluation/scripts/vm_trace_campaign.sh; echo \$(date -u +%FT%TZ) campaign end
' > evaluation/raw/hs/vm-wan.log 2>&1 < /dev/null &"
# keep the MTU log, caffeinate and sink alive until the campaign ends
until grep -q "campaign end" "$RAW/hs/vm-wan.log" 2>/dev/null; do sleep 60; done
echo "$(date -u +%FT%TZ) all done"
