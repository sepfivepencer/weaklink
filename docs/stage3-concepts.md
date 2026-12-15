# Stage 3: Forward error correction and connection migration

Goal: repair losses **without waiting a round trip**, and keep a connection
alive when the phone switches from Wi-Fi to 4G.

Code: `gf256.rs`, `rs.rs` (the math), `fec.rs` (encoder/decoder and the
adaptive rule), `conn.rs` (REPAIR packets, LOSS_REPORT, PATH_CHALLENGE),
`endpoint.rs` (`WlStream::rebind`).

## The course concepts, in short

### 1. Retransmission vs FEC

A retransmission costs at least one RTT: the receiver has to notice the
gap, tell the sender, and wait. On a 200 ms path that is a long stall.
**Forward error correction** sends extra "repair" packets up front, so the
receiver can rebuild a lost packet by itself. It costs bandwidth all the
time, so it only pays off when loss is real and RTT is long.

### 2. Erasure codes: k data + m repair

We group `k` data packets into a block and add `m` repair packets. With a
good **erasure code**, *any* `k` of the `k + m` packets are enough to rebuild
all of the data. "Erasure" means we know *which* packets are missing
(packet numbers tell us), which is much easier than correcting unknown errors.

The simplest code is XOR (`m = 1`): the repair packet is the XOR of all `k`,
and can rebuild any one missing packet. Reed-Solomon generalizes this to
any `m`.

### 3. Galois field GF(256)

To do linear algebra on bytes we need +, -, x, / that never overflow a byte
and where every non-zero number has an inverse. GF(2^8) gives exactly that:
addition is XOR, multiplication is polynomial multiplication modulo
`x^8 + x^4 + x^3 + x^2 + 1` (0x11d). We use log/exp tables, so multiplying
is two lookups and an add.

### 4. Systematic Reed-Solomon from a Vandermonde matrix

Build a `(k+m) x k` Vandermonde matrix V (row i = 1, a_i, a_i^2, ...). Any k
rows of it are invertible. Multiply V by the inverse of its top k x k block:
now the top k rows are the identity (so the first k outputs **are** the data,
unchanged: "systematic"), and the bottom m rows make the repair packets.
To decode, take the rows of the packets that arrived, invert that k x k
matrix (Gauss-Jordan), and multiply. The test tries every possible loss
pattern for small k and m.

### 5. How much redundancy? Adapt to the loss rate

The receiver measures loss over its last 128 packets and sends it in a
LOSS_REPORT frame. The sender picks

```
m = ceil(2 x k x p)      with k = 16, at least 1, at most k/2, 0 below 0.5% loss
```

(twice the expected losses per block, so most blocks decode). Repair costs
bandwidth, so adaptive mode skips FEC for BBR on short RTTs (< 100 ms), where
a retransmit is cheap: our measurements showed FEC made BBR slower there.

### 6. Connection IDs and migration

TCP identifies a connection by (src IP, src port, dst IP, dst port). Change
any of them (new Wi-Fi, NAT rebinding, Wi-Fi to 4G) and the connection is
dead. WeakLink puts a **connection ID** in every packet header, and the
server finds the connection by that ID, not by address.

### 7. Path validation

Moving to a new address must not be a way to hijack a connection or to
flood a victim ("please send my 1 GB download to this other IP"). When the
server sees our connection ID from a new address, it sends a PATH_CHALLENGE
with 8 random bytes to that address and keeps sending to the old one until
a PATH_RESPONSE with the same bytes comes back. Then it switches, and resets
its RTT and congestion state, because the new path is a different network.
(Only the port changed? That is NAT rebinding on the same network; keep the
state.)

## Ideas borrowed from QUIC and KCP

| Idea | From | Where |
|---|---|---|
| Connection IDs, routing by ID not address | QUIC, RFC 9000 §5.1 | `endpoint.rs`, `packet.rs` |
| Connection migration | QUIC, RFC 9000 §9 | `conn.rs::on_packet_from` |
| PATH_CHALLENGE / PATH_RESPONSE with 8 random bytes | QUIC, RFC 9000 §8.2, §19.17-18 | `packet.rs`, `conn.rs` |
| Reset congestion state on a new path, keep it on NAT rebinding | QUIC, RFC 9000 §9.4 | `conn.rs` |
| FEC as an optional layer under reliability | KCP users pair it with Reed-Solomon FEC (kcptun); QUIC had an FEC experiment early on, later dropped | `fec.rs` |
| Frame types the receiver can ignore (LOSS_REPORT is not ack-eliciting) | QUIC frame design, RFC 9000 §12.4 | `packet.rs` |

Not borrowed: QUIC's multiple connection IDs per connection (to stop
on-path observers linking old and new paths). We use one ID; that is a
privacy trade-off worth knowing.

## Results (simulation)

5% random loss each way, 100 Mbit/s link, Mbit/s. Reproduce one cell with
`target/release/wl-bench sim --loss 5 --rate 100 --rtt 200 --cc bbr --fec adaptive`.

| | RTT 40 ms | RTT 200 ms |
|---|---|---|
| BBR, FEC off | 74.1 | 27.9 |
| BBR, adaptive FEC | 74.1 (FEC skipped on short RTT) | **33.1** (+19%) |
| CUBIC + filter, FEC off | 47.8 | 25.1 |
| CUBIC + filter, adaptive FEC | **55.2** (+15%) | **35.6** (+42%) |

The `fec_rebuilds_lost_packets` test checks repairs actually happen, and
`adaptive_fec_follows_loss_report` that `m` follows the reported loss.

Migration: `survives_wifi_to_4g_switch` (simulation) and
`udp_migration_mid_transfer` (real sockets: the client moves to a new
UDP socket mid-transfer) both finish with the right SHA-256.

## What you learned in Stage 3

1. Retransmission costs an RTT; FEC trades bandwidth for latency.
2. Erasure codes rebuild known-missing packets; any k of k + m is enough.
3. GF(256) lets us do exact linear algebra on bytes (XOR is addition).
4. Systematic Reed-Solomon = Vandermonde matrix times the inverse of its
   top block; decoding = invert the rows you received.
5. FEC must adapt: too little is useless, too much steals bandwidth, and it
   doesn't help much when a retransmit is cheap (short RTT) or when losses
   come in long bursts.
6. A connection ID decouples "who" from "where", which is what makes
   migration possible.
7. Never trust a new address until it proves it can receive (path
   validation), or migration becomes an amplification attack.
8. A test link with a rate limit causes congestion loss, which FEC cannot
   fix; isolating the variable you test matters.
