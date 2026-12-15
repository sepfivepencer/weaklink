#!/usr/bin/env bash
# Stage 1 demo: send a file through a 10%-loss link and check it arrives intact.
#
#   ./scripts/demo-stage1.sh [size_mib] [loss_percent] [one_way_delay]
#
# No root needed: the lossy link is the user-space `wl-netsim` relay.
set -euo pipefail
SIZE_MIB=${1:-20}
LOSS=${2:-10}
DELAY=${3:-20ms}

cd "$(dirname "$0")/.."
cargo build --release -q
BIN=target/release
WORK=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT

head -c $((SIZE_MIB * 1024 * 1024)) /dev/urandom > "$WORK/input.bin"
mkdir -p "$WORK/inbox"

$BIN/wl-recv --listen 127.0.0.1:9000 --dir "$WORK/inbox" --once &
$BIN/wl-netsim --listen 127.0.0.1:9001 --upstream 127.0.0.1:9000 \
    --loss "$LOSS" --delay "$DELAY" --jitter 2ms &
sleep 0.5

echo "== sending ${SIZE_MIB} MiB through ${LOSS}% loss each way, ${DELAY} one-way delay"
$BIN/wl-send "$WORK/input.bin" 127.0.0.1:9001
wait %1

a=$(sha256sum < "$WORK/input.bin" | cut -d' ' -f1)
b=$(sha256sum < "$WORK/inbox/input.bin" | cut -d' ' -f1)
if [ "$a" = "$b" ]; then echo "== OK: files identical ($a)"; else echo "== MISMATCH"; exit 1; fi
