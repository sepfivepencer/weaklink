#!/usr/bin/env bash
# wl-doctor demo, one command, no root needed:
#   ./scripts/doctor-demo.sh            (also checks DNS/UDP/NAT on the real internet)
#   ./scripts/doctor-demo.sh --offline  (local checks only)
# Starts an echo service behind the wl-netsim relay set up like bad Wi-Fi
# (3% loss in 60 ms bursts each way, 20 ms delay, jitter), plus a wl-recv,
# then runs wl-doctor and renders docs/img/wl-doctor.png.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --release -q -p wl-doctor -p wl-netsim -p wl-send
B=./target/release
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true' EXIT
$B/wl-doctor serve --listen 127.0.0.1:9100 2>/dev/null & pids+=($!)
$B/wl-netsim --listen 127.0.0.1:9200 --upstream 127.0.0.1:9100 \
  --loss 3 --burst 60ms --delay 20ms --jitter 15ms 2>/dev/null & pids+=($!)
mkdir -p results docs/img /tmp/wl-doctor-inbox
$B/wl-recv --listen 127.0.0.1:9300 --dir /tmp/wl-doctor-inbox 2>/dev/null & pids+=($!)
sleep 0.5
args=(check github.com --echo 127.0.0.1:9200 --tcp-echo 127.0.0.1:9100 --weaklink 127.0.0.1:9300 "$@")
$B/wl-doctor "${args[@]}" --color always | tee results/doctor.txt || true
if python3 -c "import matplotlib" 2>/dev/null; then
  python3 scripts/render_term.py results/doctor.txt docs/img/wl-doctor.png "\$ wl-doctor ${args[*]}"
fi
