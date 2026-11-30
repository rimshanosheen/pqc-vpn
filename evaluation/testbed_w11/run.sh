#!/bin/sh
# Week 11 step 0b testbed (Member 3): two containers on a private bridge, one
# host kernel, one clock. Touches no tunnel on this Mac and nothing remote.
#   evaluation/testbed_w11/run.sh smoke|full
set -eu
MODE=${1:-smoke}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
TB=$ROOT/evaluation/testbed_w11
OUT=$ROOT/evaluation/raw/switch_cost/$MODE
NET=w11tb
[ -e "$OUT/events.jsonl" ] && { echo "refusing to overwrite $OUT"; exit 1; }
mkdir -p "$OUT"

docker image inspect pqc-vpn/handshake-server:testbed-w11 >/dev/null 2>&1 || \
  docker build -f "$ROOT/server/Dockerfile" -t pqc-vpn/handshake-server:testbed-w11 "$ROOT"
docker build -q -t pqc-vpn/testbed-w11-tools "$TB" >/dev/null

cleanup() { docker rm -f w11-srv w11-cli >/dev/null 2>&1 || true; docker network rm $NET >/dev/null 2>&1 || true; }
cleanup
trap cleanup EXIT
docker network create $NET >/dev/null

docker run -d --name w11-srv --hostname w11-srv --network $NET --cap-add NET_ADMIN \
  -v "$OUT:/out" -v "$TB:/tb:ro" pqc-vpn/testbed-w11-tools /tb/server_start.sh >/dev/null
i=0; until [ -s "$OUT/ident/server-identity.pub" ]; do i=$((i+1)); [ $i -gt 60 ] && { docker logs w11-srv; exit 1; }; sleep 1; done

echo "$(date -u +%FT%TZ) $MODE start" | tee -a "$OUT/run.log"
docker run --name w11-cli --hostname w11-cli --network $NET --cap-add NET_ADMIN \
  -v "$OUT:/out" -v "$TB:/tb:ro" pqc-vpn/testbed-w11-tools python3 /tb/harness.py "$MODE" \
  2>&1 | tee -a "$OUT/run.log"
docker logs w11-srv > "$OUT/server.log" 2>&1 || true
docker exec w11-srv pkill -INT tcpdump >/dev/null 2>&1 || true
sleep 2
echo "$(date -u +%FT%TZ) $MODE end" | tee -a "$OUT/run.log"
