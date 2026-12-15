#!/usr/bin/env bash
# Real-world measurement: TCP vs WeakLink on YOUR network, plus a wl-doctor report.
#
# On a server you control (a cheap VPS, a lab machine), open UDP+TCP 9000 and 9100:
#   cargo build --release
#   target/release/wl-bench serve --listen 0.0.0.0:9000 &
#   target/release/wl-doctor serve --listen 0.0.0.0:9100 &
#
# On your laptop, once per network (campus Wi-Fi, phone hotspot on 4G, home...):
#   ./scripts/measure-real.sh my.server.example campus-wifi
#
# Appends to results/real-world.csv (date,label,algo,mbit) and saves
# results/doctor-<label>.txt. Works on Linux and macOS (macOS can't pick the
# TCP algorithm, so its TCP line is the system default, CUBIC).
set -euo pipefail
cd "$(dirname "$0")/.."
SERVER=${1:?usage: $0 SERVER [LABEL]}
LABEL=${2:-$(date +%Y%m%d-%H%M)}
SECS=${SECS:-15}
cargo build --release -q -p wl-bench -p wl-doctor
B=./target/release
mkdir -p results
CSV=results/real-world.csv
[ -f "$CSV" ] || echo "date,label,algo,mbit" > "$CSV"
now=$(date -u +%Y-%m-%dT%H:%MZ)

echo "== wl-doctor ($LABEL)"
$B/wl-doctor check "$SERVER" --echo "$SERVER:9100" --tcp-port 9000 \
  --color always | tee "results/doctor-$LABEL.txt" || true

run() { # name, args...
  local name=$1; shift
  local line
  line=$(timeout $((SECS * 4)) $B/wl-bench client --addr "$SERVER:9000" --secs "$SECS" --label "$name" "$@" 2>/dev/null || echo "$name,0")
  echo "$now,$LABEL,$line" | tee -a "$CSV"
}
echo "== throughput, $SECS s each (upload: this machine -> server)"
run tcp-cubic --tcp cubic
if [ "$(uname)" = Linux ] && grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
  run tcp-bbr --tcp bbr
fi
run wl-cubic --cc cubic --no-loss-tolerant
run wl-cubic+lt --cc cubic
run wl-bbr --cc bbr
echo "saved to $CSV"
