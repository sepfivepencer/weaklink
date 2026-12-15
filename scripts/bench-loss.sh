#!/usr/bin/env bash
# Throughput vs random loss: kernel TCP (CUBIC, BBR) vs WeakLink, through the
# kernel's netem on loopback. One command, writes results/loss-sweep.csv and
# docs/img/throughput-vs-loss.png.
#
#   ./scripts/bench-loss.sh        # Linux; calls sudo for tc/ip/modprobe
#
# Env knobs: RATE (default 100mbit), DELAY (one-way on lo, default 20ms => 40ms RTT),
#            SECS per run (default 10), LOSSES (default "0 0.1 0.5 1 2 5 10 15 20").
set -euo pipefail
RATE=${RATE:-100mbit}
DELAY=${DELAY:-20ms}
SECS=${SECS:-10}
LOSSES=${LOSSES:-"0 0.1 0.5 1 2 5 10 15 20"}
PORT=9400

cd "$(dirname "$0")/.."
SUDO=""; [ "$(id -u)" = 0 ] || SUDO=sudo
$SUDO modprobe sch_netem 2>/dev/null || true
$SUDO modprobe tcp_bbr 2>/dev/null || true
cargo build --release -q -p wl-bench
BIN=target/release/wl-bench

OLD_MTU=$(cat /sys/class/net/lo/mtu)
cleanup() {
  $SUDO tc qdisc del dev lo root 2>/dev/null || true
  $SUDO ip link set lo mtu "$OLD_MTU" || true
  kill "$SRV" 2>/dev/null || true
}
trap cleanup EXIT
# Loopback MTU is 64 KiB; real paths are 1500. Without this TCP would send
# 64 KiB segments and one netem drop would lose 45 packets' worth at once.
$SUDO ip link set lo mtu 1500

$BIN serve --listen 127.0.0.1:$PORT 2>/dev/null &
SRV=$!
sleep 0.5

TCP_ALGOS="cubic"
grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control && TCP_ALGOS="cubic bbr"

mkdir -p results
OUT=results/loss-sweep.csv
echo "loss_pct,algo,goodput_mbit" > "$OUT"
for loss in $LOSSES; do
  $SUDO tc qdisc replace dev lo root netem delay "$DELAY" loss "${loss}%" rate "$RATE" limit 1000
  for algo in $TCP_ALGOS; do
    r=$(timeout $((SECS * 6)) $BIN client --addr 127.0.0.1:$PORT --secs "$SECS" --tcp "$algo" 2>/dev/null || echo "tcp-$algo,0")
    echo "$loss,${r}" | tee -a "$OUT"
  done
  for spec in "wl-cubic:--cc cubic --no-loss-tolerant" "wl-cubic+lt:--cc cubic" "wl-bbr:--cc bbr"; do
    name=${spec%%:*}; cc=${spec#*:}
    # A run that cannot finish within 6x its time counts as 0 (collapsed).
    # shellcheck disable=SC2086
    r=$(timeout $((SECS * 6)) $BIN client --addr 127.0.0.1:$PORT --secs "$SECS" --label "$name" $cc 2>/dev/null || echo "$name,0")
    echo "$loss,${r}" | tee -a "$OUT"
  done
done
$SUDO tc qdisc del dev lo root 2>/dev/null || true

python3 scripts/plot_loss.py "$OUT" docs/img/throughput-vs-loss.png \
  "netem on loopback: ${RATE}, RTT $(( ${DELAY%ms} * 2 )) ms, ${SECS} s per point"
