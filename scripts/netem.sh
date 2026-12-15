#!/usr/bin/env bash
# Make the loopback interface lossy with the kernel's netem qdisc (needs root,
# Linux, and the sch_netem module). Undo with:  sudo ./scripts/netem.sh off
#
#   sudo ./scripts/netem.sh 10% 20ms      # 10% loss, 20 ms delay each way
#
# Note: on loopback both directions share one qdisc, so a packet and its
# ACK each see the loss once, like wl-netsim with the same settings.
set -euo pipefail
DEV=${DEV:-lo}
if [ "${1:-}" = "off" ]; then
  tc qdisc del dev "$DEV" root 2>/dev/null || true
  echo "netem removed from $DEV"; exit 0
fi
LOSS=${1:-10%}
DELAY=${2:-20ms}
tc qdisc replace dev "$DEV" root netem loss "$LOSS" delay "$DELAY"
tc qdisc show dev "$DEV"
