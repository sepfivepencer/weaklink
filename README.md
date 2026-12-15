# WeakLink

A reliable transport over UDP that stays fast on lossy networks, plus
`wl-send` (resumable, encrypted file transfer) and `wl-doctor` (explains why
a connection is bad, in plain words).

![Throughput vs loss rate: TCP vs WeakLink](docs/img/throughput-vs-loss.png)

Reproduce with one command (Linux, uses `sudo` only for `tc`/`modprobe`):

```bash
./scripts/bench-loss.sh        # writes results/loss-sweep.csv and the chart above
```

The chart comes from a real Linux kernel: `tc netem` on loopback, 100 Mbit/s,
40 ms RTT, random loss in both directions, 10 s per point, run on a GitHub
Actions runner (`.github/workflows/bench.yml`). At 5% loss Linux TCP CUBIC
manages 1.6 Mbit/s and WeakLink BBR 78 Mbit/s. **Linux TCP BBR is better than
WeakLink up to 10% loss**; above that it collapses (2.5 Mbit/s at 20%) while
WeakLink BBR holds 67 Mbit/s. Details in [Stage 2](docs/stage2-concepts.md).

## Why

On campus Wi-Fi, on 4G in a train, or on the way to an overseas server,
packets get lost at random. TCP reads every loss as "the network is full" and
slows down hard. A big download that breaks restarts from zero. And when a
connection fails, nobody can tell whether it was DNS, loss, MTU or a firewall.

## wl-doctor

![wl-doctor report](docs/img/wl-doctor.png)

Real DNS, STUN and TCP checks from a GitHub Actions runner; the loss checks go
to a local echo behind `wl-netsim` set up like bad Wi-Fi (3% loss in 60 ms
bursts, 20 ms delay). Reproduce: `./scripts/doctor-demo.sh`.

```bash
wl-doctor serve                                   # on a server: UDP+TCP echo on :9100
wl-doctor check my.server --echo my.server:9100   # on your laptop
wl-doctor check                                   # no server: DNS, UDP egress, NAT only
```

It checks DNS (system vs public resolvers, captive portals), whether UDP gets
out (STUN), NAT type, loss rate split into uplink and downlink, **random vs
bursty loss**, RTT spread and bufferbloat, jitter, reordering, path MTU (Don't
Fragment + binary search), TCP RSTs and mid-transfer resets, and a real
WeakLink handshake. Exit code 2 means "serious problem".

## wl-send

```bash
cargo build --release
target/release/wl-recv --gen-key                       # prints a private and a public key
target/release/wl-recv --listen 0.0.0.0:9000 --dir ./inbox --key <private>
target/release/wl-send bigfile.iso my.server:9000 --server-pub <public> --retry 10
```

* **Resume:** pull the cable mid-transfer and `wl-send` reconnects and
  continues from the last whole MiB the receiver had synced to disk. Both
  sides check SHA-256 hashes, so a changed or damaged file starts over
  instead of being silently corrupted.
* **Encryption:** Noise NK (X25519, ChaCha20-Poly1305, BLAKE2s) via the
  [`snow`](https://crates.io/crates/snow) crate. No home-made crypto.
* `--cc reno|cubic|bbr`, `--fec off|adaptive|K,M`, `--no-loss-tolerant`.

## Status

| Stage | What | Status |
|---|---|---|
| 1 | Packet format, ACK ranges, RTT estimation, loss detection, sliding window, flow control | done |
| 2 | Pluggable Reno / CUBIC / simplified BBR, pacing, random vs congestion loss, TCP comparison chart | done |
| 3 | Adaptive Reed-Solomon FEC, connection IDs and migration (Wi-Fi to 4G) | done |
| 4 | Hand-written epoll loop, `sendmmsg`/`recvmmsg`, one-copy send path, Noise NK encryption, benchmark | done (io_uring and GSO not done) |
| 5 | `wl-doctor`, `wl-send` resume, keep-alives | done |
| - | Measurements on real campus Wi-Fi / 4G / overseas server | **needs you**, see below |

## Measured numbers

Real kernel (GitHub Actions runner), `./scripts/bench-throughput.sh`:

| benchmark | throughput |
|---|---|
| protocol only, in memory | 12.7 Gbit/s per core |
| protocol only, encrypted | 3.75 Gbit/s per core |
| UDP loopback, tokio + sendmmsg | 1.17 Gbit/s |
| UDP loopback, hand-written epoll loop | 1.50 Gbit/s |
| UDP loopback, encrypted | 0.82 Gbit/s |

Batching syscalls did *not* help on loopback (1.21 Gbit/s without it); the
[Stage 4 notes](docs/stage4-concepts.md) explain why.

FEC (simulation, 5% loss, 200 ms RTT): BBR 27.9 -> 33.1 Mbit/s, CUBIC with the
random-loss filter 25.1 -> 35.6 Mbit/s. See [Stage 3](docs/stage3-concepts.md).

### Real-world measurements

Everything above is a lab: netem, a simulator, or a cloud runner. Real
networks need a real laptop. With a server you control:

```bash
# server
target/release/wl-bench serve --listen 0.0.0.0:9000 & target/release/wl-doctor serve &
# laptop, once per network
./scripts/measure-real.sh my.server campus-wifi
./scripts/measure-real.sh my.server 4g-hotspot
```

Results go to `results/real-world.csv` and `results/doctor-<label>.txt`.
*No real-world rows yet.*

## Layout

```
crates/weaklink    the protocol: sans-IO state machine, CC, FEC, crypto, tokio driver
crates/wl-netsim   seeded bad-network model + lossy UDP relay (no root needed)
crates/wl-send     wl-send / wl-recv, resumable file transfer
crates/wl-doctor   network diagnosis + echo service
crates/wl-bench    benchmarks: simulated sweeps, TCP vs WeakLink, CPU, loopback, epoll loop
docs/              one concept guide per stage
scripts/           one-command benchmarks, demos, netem helper, chart rendering
```

## Tests

```bash
cargo test                                   # unit, simulation, real UDP, resume, doctor
cargo test --release -p weaklink --test sim -- --ignored   # soak: 3000 random networks
```

The simulation tests run the real protocol code against a fake network with a
fake clock, so a 10%-loss transfer is exactly reproducible from its seed. CI
runs rustfmt, clippy (`-D warnings`), all tests, the soak test and a demo.

## Learn

Each guide explains the course concepts in short, lists which ideas came
from QUIC (RFC 9000/9001/9002) and KCP, shows results, and ends with
"what you learned".

1. [Basic reliability: sequence numbers, SACK, selective repeat, RTT, windows](docs/stage1-concepts.md)
2. [Congestion control: AIMD, CUBIC, BBR, pacing, random vs congestion loss](docs/stage2-concepts.md)
3. [FEC with Reed-Solomon over GF(256), connection IDs, migration](docs/stage3-concepts.md)
4. [epoll, syscall batching, copies, AEAD and the Noise handshake](docs/stage4-concepts.md)
5. [DNS, STUN/NAT, loss patterns, PMTU, resets, resumable transfer](docs/stage5-concepts.md)

## Contributing

Commits follow [Conventional Commits](https://www.conventionalcommits.org/)
(`feat(conn): ...`, `fix(stream): ...`, `docs: ...`).

## License

Apache-2.0, see [LICENSE](LICENSE).
