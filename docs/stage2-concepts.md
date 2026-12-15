# Stage 2: Congestion control

Goal: share the network fairly, fill the pipe, and **don't slow down for
losses that are not congestion**. Then measure it against Linux TCP.

Code: `crates/weaklink/src/cc.rs` (the algorithms and the loss classifier),
`conn.rs` (pacing, delivery-rate samples, adaptive reordering threshold),
`crates/wl-bench` + `scripts/bench-loss.sh` (the benchmark).

## The course concepts, in short

### 1. Flow control vs congestion control

Flow control (Stage 1) protects the **receiver**: "don't send more than I can
buffer". Congestion control protects the **network**: "don't send more than
the slowest link on the path can carry". Nobody tells you how fast that link
is, so the sender has to guess, and keep guessing as other flows come and go.

### 2. The congestion window and AIMD

The sender keeps a congestion window `cwnd` = bytes allowed in flight.
Throughput is about `cwnd / RTT`.

* **Slow start:** start small, double `cwnd` every RTT (add one packet per
  ACK) until the first loss.
* **Congestion avoidance:** then add about one packet per RTT (additive
  increase), and halve on a loss (multiplicative decrease). This is
  **AIMD**, and it is what makes many flows converge to a fair share.

That is **Reno** (RFC 5681). Its weakness: after a halving it needs many RTTs
to climb back, so on a long fat pipe it never fills it.

### 3. CUBIC

CUBIC (RFC 9438, the Linux default) grows the window as a cubic function of
**time since the last loss**, not per ACK: fast when far below the old
maximum `W_max`, flat near it (probing carefully), fast again above it. It
reduces by 30% (beta = 0.7) instead of 50%. Because growth depends on time,
not RTT, flows with long RTTs are treated more fairly. At short RTTs it falls
back to Reno-like growth (the "Reno-friendly region"); our unit test had to
use a 200 ms RTT to see the cubic curve at all.

### 4. BBR: model the pipe instead of reacting to loss

Reno and CUBIC treat **loss** as the congestion signal. BBR (Cardwell et al.,
2016) builds a model instead:

* `BtlBw` = the **max** delivery rate seen in the last ~10 RTTs
  (delivered bytes / time, measured per ACK).
* `RTprop` = the **min** RTT seen in the last ~10 s.
* Send at `pacing_rate = gain x BtlBw`, with `cwnd = 2 x BtlBw x RTprop`.

It cycles the gain 1.25 / 0.75 / 1 ... (ProbeBW) to probe for more
bandwidth and drain the queue it made, and every 10 s drops to 4 packets
for a moment (ProbeRTT) to re-measure the empty-queue RTT. Loss does not
directly shrink the window, which is why BBR stays fast on lossy links.
Our version is a simplified BBRv1: Startup, Drain, ProbeBW, ProbeRTT.

### 5. Pacing

A window says *how much* may be in flight, not *when* to send it. Sending a
whole window in one burst overflows small router queues. A **pacer** spreads
packets out at `pacing_rate` (we use a token bucket; for Reno and CUBIC the
rate is `1.25 x cwnd / srtt`, as Linux does). BBR does not work without it.

### 6. Random loss vs congestion loss

The core problem of the project. On Wi-Fi or 4G, many losses are radio
errors, not full queues. A loss-based algorithm can't tell, so it halves
anyway.

Our classifier uses the RTT (an idea from TCP Vegas and TCP Veno):

```
backlog = cwnd x (1 - min_rtt / srtt)     packets sitting in queues
```

If the RTT is near its minimum, queues are nearly empty, so a queue cannot
have overflowed: the loss was probably random. Below 3 packets of backlog we
call it random and **don't reduce** (with `--no-loss-tolerant` we always
reduce, like normal CUBIC). A test (`queue_overflow_is_classified_as_congestion`)
checks the other direction: real overflow on a small queue is still treated
as congestion, so we stay fair.

### 7. Spurious retransmits and the reordering threshold

Stage 1 called a packet lost when a packet 3 numbers later was ACKed. When
packets are reordered, that fires wrongly. Now, if an ACK arrives for a
packet we already declared lost, we know it was spurious and raise the
threshold (like RACK in Linux and the adaptive thresholds in quinn).

## Ideas borrowed from QUIC and KCP

| Idea | From | Where |
|---|---|---|
| Congestion controller behind a trait, chosen per connection | QUIC, RFC 9002 §7 (pluggable by design), quinn | `cc.rs::CongestionController` |
| One congestion event per recovery period (packets sent before the event don't trigger another) | QUIC, RFC 9002 §7.3.2 | `conn.rs::detect_lost` |
| Persistent congestion: several PTOs with no ACK collapse the window | QUIC, RFC 9002 §7.6 | `conn.rs::handle_timeout` |
| Pacing required; rate about 1.25 x cwnd / srtt | QUIC, RFC 9002 §7.7 | `cc.rs::pacing_rate`, `conn.rs::pacer_allows` |
| Delivery-rate samples per ACK (for BBR) | IETF delivery-rate draft, used by QUIC stacks | `conn.rs::on_ack` |
| Spurious-loss detection, adaptive reorder threshold | RFC 9002 §6.1.1 (allows it), RACK | `conn.rs` |
| "Don't halve on every loss" mode | KCP `nc=1` turns congestion control off entirely; we keep it on, but ignore losses the RTT says are random | `cc.rs::LossClassifier` |

## Results (real kernel)

`./scripts/bench-loss.sh` on a GitHub Actions runner: `tc netem` on
loopback, 100 Mbit/s, 40 ms RTT, 10 s per point, random loss in both
directions. TCP is Linux's own CUBIC and BBR via iperf-like `wl-bench client --tcp`.

![throughput vs loss](img/throughput-vs-loss.png)

| Loss | TCP CUBIC | TCP BBR | WL CUBIC | WL CUBIC + filter | WL BBR |
|---|---|---|---|---|---|
| 0% | 88.2 | 90.9 | 82.0 | 81.9 | 87.8 |
| 1% | 4.7 | 89.4 | 3.3 | 47.8 | 79.5 |
| 5% | 1.6 | 88.3 | 1.1 | 41.7 | 78.2 |
| 10% | 0.7 | 83.0 | 0 | 37.8 | 80.2 |
| 15% | 0.2 | 23.5 | 0 | 39.5 | 74.8 |
| 20% | 0 | 2.5 | 0 | 36.5 | 67.2 |

(Mbit/s; 0 = did not finish handshake/transfer in the time limit.)

What the numbers say, honestly:

* Plain CUBIC (ours and Linux's) collapses at 1% loss. That is the whole
  motivation for the project.
* The random-loss filter makes CUBIC ten times faster at 1-20% loss.
* **Linux TCP BBR is better than WeakLink up to 10% loss** (it is a very
  mature implementation; our BBR stays about 10% under it, and we have not
  yet profiled exactly why: 1200-byte packets, user-space overhead and our
  simplified probing are all suspects). Above 10% TCP BBR falls
  off a cliff (TCP's retransmission timeouts and head-of-line blocking),
  while WeakLink BBR still does 67 Mbit/s at 20%.

## What you learned in Stage 2

1. Flow control protects the receiver; congestion control protects the
   network. You need both.
2. AIMD (add slowly, cut in half) is what makes competing flows fair.
3. CUBIC grows with time since the last loss, so it fills long fat pipes
   faster than Reno and is fairer across RTTs.
4. Loss-based algorithms can't tell a radio error from a full queue, so on
   Wi-Fi/4G they slow down for nothing.
5. BBR measures the pipe (max bandwidth, min RTT) instead of reacting to
   loss; this is why it survives random loss.
6. The RTT is a congestion signal too: if it hasn't grown, queues are empty,
   and a loss at that moment is probably random.
7. Without pacing, even a correct window causes burst losses.
8. Measuring is hard: our first runs had a broken sudo PATH and a missing
   plotting library. Benchmarks need CI and a script anyone can rerun.
9. Be honest with results: Linux TCP BBR beats us at moderate loss.
