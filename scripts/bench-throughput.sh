#!/usr/bin/env bash
# Stage 4 throughput benchmark: one command, prints a Markdown table.
#   ./scripts/bench-throughput.sh
# Rows: in-memory protocol cost (cpu), then real UDP over 127.0.0.1 with the
# tokio loop, the hand-written epoll loop, without syscall batching, and encrypted.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --release -q -p wl-bench
B=./target/release/wl-bench
SECS=${SECS:-5}

rate() { grep -oE '[0-9.]+ (Mbit|Gbit)/s' | tail -1; }

echo "| benchmark | throughput |"
echo "|---|---|"
echo "| cpu (in-memory, no I/O) | $($B cpu --mb 2000 2>&1 | rate) per core |"
echo "| cpu, encrypted | $($B cpu --mb 1000 --encrypt 2>&1 | rate) per core |"
echo "| loopback, tokio + sendmmsg | $($B loopback --secs "$SECS" --no-pacing 2>&1 | rate) |"
echo "| loopback, tokio, no batching | $(WEAKLINK_NO_BATCH=1 $B loopback --secs "$SECS" --no-pacing 2>&1 | rate) |"
echo "| loopback, epoll loop | $($B loopback --secs "$SECS" --io epoll --no-pacing 2>&1 | rate) |"
echo "| loopback, tokio, encrypted | $($B loopback --secs "$SECS" --no-pacing --encrypt 2>&1 | rate) |"
