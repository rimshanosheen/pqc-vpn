#!/usr/bin/env bash
# Week 10: every trace session in PREREGISTRATION.md section 6.1, in its
# pre-registered interleaved order. Run as root inside the VM:
#   orb -m pqceval -u root ./evaluation/scripts/vm_trace_campaign.sh
# A session that fails is NOT retried here (stopping rule, section 6); its
# log line says so and the deviation is recorded by hand.
set -uo pipefail
REPO=$(cd "$(dirname "$0")/../.." && pwd)
export RECORD_TRACE_BIN=/home/hammadahmed/target-linux/release/examples/record_trace
OUT=$REPO/evaluation/raw/traces; mkdir -p "$OUT"
LOG=$OUT/campaign.log
PLAN="threat:1:30 idle:1:20 constrained:1:20 threat:2:30 lossy5:1:20 idle:2:20 constrained:2:20 threat:3:30"
for item in $PLAN; do
  IFS=: read -r sc n min <<<"$item"
  echo "$(date -u +%FT%TZ) start $sc-$n ($min min)" | tee -a "$LOG"
  if "$REPO/evaluation/scripts/vm_scenario.sh" "$sc" "$n" "$min" "$OUT/$sc-$n.jsonl" >>"$LOG" 2>&1; then
    echo "$(date -u +%FT%TZ) done  $sc-$n" | tee -a "$LOG"
  else
    echo "$(date -u +%FT%TZ) FAILED $sc-$n (exit $?)" | tee -a "$LOG"
  fi
  sleep 30   # let the previous scenario's load fully drain
done
