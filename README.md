# WeakLink

A reliable transport over UDP that stays fast on lossy networks, plus
`wl-send` (resumable file transfer) and `wl-doctor` (explains why a
connection is bad, in plain words).

> **Throughput vs loss rate, TCP vs WeakLink:** this chart arrives in
> Stage 2, together with congestion control and a one-command reproduce
> script (`scripts/bench-loss.sh`). Until then, see the Stage 1 numbers below.

## Why

On campus Wi-Fi, on 4G in a train, or on the way to an overseas server,
packets get lost at random. TCP reads every loss as "the network is full" and
slows down hard. A big download that breaks restarts from zero. And when a
connection fails, nobody can tell whether it was DNS, loss, MTU or a firewall.

## Status

| Stage | What | Status |
|---|---|---|
| 1 | Packet format, ACK ranges, RTT estimation, loss detection, sliding window, flow control | **done** |
| 2 | Pluggable congestion control (Reno, CUBIC, simple BBR), random vs congestion loss, TCP comparison chart | next |
| 3 | Reed-Solomon FEC with adaptive redundancy, connection migration (Wi-Fi to 4G) | |
| 4 | epoll / io_uring event loop, `sendmmsg` batching, fewer copies, encrypted handshake | |
| 5 | `wl-doctor` diagnosis report, `wl-send` resume | |

## Try it

```bash
# 20 MiB through 10% loss in each direction, 20 ms one-way delay.
# No root needed: the lossy link is the user-space wl-netsim relay.
./scripts/demo-stage1.sh 20 10 20ms
```

Or by hand, in three terminals:

```bash
cargo build --release
target/release/wl-recv --listen 127.0.0.1:9000 --dir /tmp/inbox
target/release/wl-netsim --listen 127.0.0.1:9001 --upstream 127.0.0.1:9000 --loss 10 --delay 20ms
target/release/wl-send bigfile.iso 127.0.0.1:9001
```

With the kernel's netem instead (Linux, root): `sudo ./scripts/netem.sh 10% 20ms`,
then point `wl-send` straight at port 9000. `sudo ./scripts/netem.sh off` to undo.

## Stage 1 results

Real UDP sockets on localhost through `wl-netsim`, 10% loss each way, 40 ms RTT:

```
sender: sent 21344 pkts, recv 2510 pkts, declared lost 2239 (10.5%), retransmitted 2.35 MiB, srtt 45.4 ms
sent input.bin: 20.00 MiB in 7.61s = 2.63 MiB/s (22.04 Mbit/s), sha256 ok
```

The window is fixed at 128 packets in Stage 1, so the ceiling is
128 x 1200 B / 45 ms = 27 Mbit/s whatever the loss. Stage 2 lifts that.
Real-world measurements (campus Wi-Fi, 4G, overseas server) come with Stage 2.

## Layout

```
crates/weaklink    the protocol library (sans-IO state machine + tokio driver)
crates/wl-netsim   seeded bad-network model + lossy UDP relay (no root needed)
crates/wl-send     wl-send / wl-recv file transfer tools
docs/              one concept guide per stage
scripts/           demo, netem and (later) benchmark scripts
```

## Tests

```bash
cargo test                                   # unit + simulation + real UDP tests
cargo test --release -p weaklink --test sim -- --ignored   # soak: 3000 random networks
```

The simulation tests run the real protocol code against a fake network with a
fake clock, so a 10%-loss transfer is exactly reproducible from its seed.

## Learn

* [Stage 1 concepts: sequence numbers, SACK, selective repeat, RTT, windows](docs/stage1-concepts.md)
  (also lists every idea borrowed from QUIC RFC 9000/9002 and KCP)

## Contributing

Commits follow [Conventional Commits](https://www.conventionalcommits.org/)
(`feat(conn): ...`, `fix(stream): ...`, `docs: ...`). CI runs rustfmt,
clippy and all tests.

## License

Apache-2.0, see [LICENSE](LICENSE).
