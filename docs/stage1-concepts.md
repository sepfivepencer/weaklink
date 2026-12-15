# Stage 1: Basic reliability

UDP gives you "best effort": a datagram may be lost, duplicated, delayed or
reordered, and nobody tells you. Stage 1 builds a reliable, ordered byte
stream on top of it. Everything here is classic Computer Networks material.

## The course concepts, in short

### 1. Sequence numbers (two kinds)
Every packet gets a **packet number** that goes up by one for every packet
sent, *including retransmissions*. Separately, every byte of data has an
**offset** in the stream. TCP mixes the two (the sequence number is the byte
offset), QUIC splits them, and so do we.

Why split? If you resend byte 1000 with the same number and then get an ACK,
you cannot tell which copy was acked, so your RTT sample may be wrong. This is
the *retransmission ambiguity* problem. TCP works around it with Karn's
algorithm (ignore samples from retransmitted segments). With unique packet
numbers the problem simply never happens.

### 2. ACKs with ranges (SACK)
The receiver tells the sender which packet numbers it has, as ranges:
`[100-110], [93-94], [0-88]`. The holes (89-92, 95-99) are packets that are
probably lost. This is a *selective* ACK. The old "cumulative ACK" only says
"I have everything below N", which hides what happened after the first hole.

We ACK every 2nd packet, or after at most 5 ms (*delayed ACK*), or right away
when a packet arrives out of order, because a gap means the sender should hear
about it quickly.

### 3. Selective repeat vs go-back-N
When packet 7 out of 1..10 is lost:
* **Go-back-N** resends 7, 8, 9, 10. Simple, but it wastes bandwidth. At 10%
  loss you would resend a large part of the window again and again.
* **Selective repeat** resends only 7. The receiver keeps 8, 9, 10 in a
  reassembly buffer until 7 arrives.

We do selective repeat. The test `ten_percent_loss_both_directions` checks it:
at 10% loss we resend about 11-13% of the bytes, not 100%.

### 4. Loss detection: when do we call a packet lost?
Following RFC 9002, a packet is lost if a **later** packet was acked and
either:
* it is 3 or more packet numbers behind the newest acked one (this is TCP's
  "3 duplicate ACKs" fast retransmit), or
* it was sent more than 9/8 x RTT ago (a time limit; the extra 1/8 allows a
  little reordering).

If *no* ACK comes back at all, neither rule can fire. Then the
**probe timeout (PTO)** fires and we send 1-2 probe packets to get an ACK out
of the peer. Each timeout in a row makes the next one 1.5x longer
(*exponential backoff*).

### 5. RTT estimation: an EWMA
Each ACK gives an RTT sample. Samples are noisy, so we smooth them:

```
rttvar   = 3/4 * rttvar   + 1/4 * |srtt - sample|
srtt     = 7/8 * srtt     + 1/8 * sample
PTO      = srtt + 4 * rttvar + max_ack_delay
```

This is an *exponentially weighted moving average*: a low-pass filter. One odd
sample moves `srtt` only 1/8 of the way. `rttvar` measures the noise, so the
timeout grows on jittery links and shrinks on stable ones. We also subtract
the peer's reported ACK delay, because that time was not spent on the network.

### 6. Sliding window
The sender may have at most **W** packets "in flight" (sent, not yet acked).
When ACKs come back, the left edge of the window moves right and new data can
go out. Throughput is limited to about:

```
throughput <= W / RTT
```

With W = 128 packets x 1200 B = 154 KB and RTT = 45 ms that is about
27 Mbit/s, which is what the demo measures (22 Mbit/s). To fill a faster or
longer path, W must be at least the **bandwidth-delay product** (BDP), the
amount of data that "fits in the pipe". Stage 2 replaces the fixed W with
congestion control that finds the right size by itself.

### 7. Flow control
The window above protects the *network*. Flow control protects the
*receiver*: it tells the sender "you may send up to byte offset X"
(`MAX_DATA`), where X = bytes the app has read + 4 MiB. A slow reader makes
the sender stop instead of filling the receiver's memory. Test:
`tiny_flow_control_window`.

### 8. Handshake and close
A one-round-trip `HELLO` exchange: the client sends HELLO, the server answers
HELLO and both sides learn each other's flow-control limit. Either HELLO can
be lost; each side keeps resending until a packet carrying its HELLO is
acked. (The 3000-seed soak test found exactly this bug: the server's HELLO was
lost, the client had nothing in flight, and both waited forever.)

Closing is the "two generals" problem: the last ACK can always be lost. We
use QUIC's trick: after sending CLOSE, stay in a *closing* state for 3 x PTO
and answer any late packet with CLOSE again. It is TCP's TIME_WAIT in a new
form. The CLOSE packet also carries a final ACK.

## Ideas borrowed from QUIC and KCP

| Idea | From | Where in the code |
|---|---|---|
| Packet numbers never reused, separate from byte offsets | QUIC, RFC 9000 §12.3 | `packet.rs`, `conn.rs` |
| Frames inside packets (ACK, STREAM, MAX_DATA, ...) so ACKs ride on data | QUIC, RFC 9000 §12.4 | `packet.rs` |
| Variable-length integers (1/2/4/8 bytes) | QUIC, RFC 9000 §16 | `varint.rs` |
| ACK frame layout: Largest, Delay, ranges as (gap, length) | QUIC, RFC 9000 §19.3 | `packet.rs` |
| ACK delay reported and subtracted from RTT samples | QUIC, RFC 9002 §5.3 | `rtt.rs` |
| Loss detection: packet threshold 3 + time threshold 9/8 RTT | QUIC, RFC 9002 §6.1 | `conn.rs::detect_lost` |
| Probe timeout (PTO) instead of a classic RTO | QUIC, RFC 9002 §6.2 | `conn.rs::pto_deadline` |
| ACK immediately on out-of-order packets | QUIC, RFC 9000 §13.2.1 | `conn.rs::handle_datagram` |
| Connection ID in every header, endpoint routes by it | QUIC, RFC 9000 §5.1 | `endpoint.rs` (used in Stage 3) |
| 1200-byte max datagram | QUIC, RFC 9000 §14 | `packet.rs` |
| Closing state that re-sends CLOSE | QUIC, RFC 9000 §10.2 | `conn.rs` |
| Selective retransmission (only what was lost) | KCP | `stream.rs`, `conn.rs` |
| Backoff 1.5x per timeout instead of 2x | KCP "nodelay" mode | `conn.rs::pto_deadline` |
| ACK with every packet that goes out anyway | KCP (UNA + ACK on every segment) | `conn.rs::poll_transmit` |
| Retransmit lost data before new data | KCP & QUIC | `stream.rs::next_chunk` |

Not borrowed yet: congestion control (Stage 2), FEC (Stage 3), connection
migration and path validation (Stage 3), encryption (Stage 4), PMTU discovery
(Stage 5). KCP's "no congestion window" mode is deliberately *not* copied:
it is fast for one user but unfair to everyone else on the link.

## Design choice worth knowing: sans-IO

`Connection` never touches a socket or a clock. You give it datagrams and the
current time, and it tells you what to send and when to wake it up. The tokio
driver (`endpoint.rs`) is a thin loop around it. This lets `tests/sim.rs` run
the real protocol through a fake network with a fake clock: a 1 MiB transfer
over a 10%-loss 50 ms link runs in a few milliseconds and is exactly
reproducible from a seed. That is how the soak test (`cargo test --release --
--ignored`, 3000 random networks) found two real bugs.

## Results

Deterministic simulation (50 Mbit/s link, 25 ms each way, 1 MiB, seeds 0-4):

| Loss each way | Sim time | Goodput | Bytes retransmitted |
|---|---|---|---|
| 0% | 0.45 s | 18.5 Mbit/s | 0% |
| 10% | 0.59-0.61 s | 13.7-14.3 Mbit/s | 11-13% |
| 10%, 30 ms bursts | 0.52 s | 16.0 Mbit/s | 0.6% |
| 30% (256 KiB) | 0.50 s | 4.2 Mbit/s | 48% |

(1 MiB is short, so the handshake and the last round trips weigh a lot.)

**Known weakness:** with heavy reordering (30 ms jitter that reorders
packets) the "3 packets later" rule fires wrongly and we resend about 5x the
data. The transfer is still correct, just wasteful. Real paths rarely reorder
that much, but Stage 2 should make the threshold adaptive (as RACK and
quinn do) when it notices spurious retransmissions.

Real UDP sockets through `wl-netsim` (`./scripts/demo-stage1.sh 20 10 20ms`):
20 MiB through 10% loss in each direction, 40 ms base RTT, 7.6 s,
**22 Mbit/s**, SHA-256 verified.

## What you learned in Stage 1

1. Reliability is just three pieces: **number** things, **acknowledge**
   them, **resend** what is missing.
2. Packet numbers and data offsets are different things; mixing them causes
   retransmission ambiguity.
3. SACK ranges + selective repeat resend only what was lost; go-back-N wastes
   bandwidth on lossy links.
4. Loss detection uses order (3 packets later) and time (9/8 RTT), and the
   probe timeout covers the case where no ACKs come back at all.
5. RTT is estimated with an EWMA (a low-pass filter), and the timeout is
   mean + 4 x deviation.
6. Throughput <= window / RTT. The window must cover the bandwidth-delay
   product to fill the pipe.
7. Flow control (protect the receiver) is not congestion control (protect the
   network).
8. Handshakes and closes fail in the corners: any single packet can be lost,
   so every "I'm done" message needs a retry or a linger state.
9. Sans-IO design plus a seeded simulator turns rare network bugs into
   reproducible test cases.
10. Even with 0% configured loss, bursts of 128 packets overflow socket
    buffers on localhost. That is real congestion, and it is why Stage 2
    exists.
