# Stage 4: Fast I/O and encryption

Goal: move packets with fewer system calls and fewer copies, and encrypt
everything with a well-known, reviewed protocol. Then measure what actually
helped.

Code: `sys.rs` (sendmmsg/recvmmsg), `stream.rs` + `conn.rs` (one-copy send
path), `crates/wl-bench/src/epoll_loop.rs` (hand-written event loop),
`crypto.rs` (Noise via the `snow` crate), `scripts/bench-throughput.sh`.

## The course concepts, in short

### 1. Where the time goes in a user-space transport

For every packet we: copy data into a packet buffer, maybe encrypt it, make a
system call to send it, and on the other side make a system call to receive
it, decrypt, and copy into the reassembly buffer. At 1200 bytes per packet,
1 Gbit/s is about 100,000 packets per second, so per-packet costs dominate:
**system calls**, **copies**, **crypto**.

### 2. Event loops: epoll and io_uring

A server must wait on many things at once (socket readable, timer due).
`epoll` (Linux) is "tell me which file descriptors are ready", and then you
make the read/write calls yourself. `io_uring` goes further: you put whole
operations in a ring shared with the kernel and collect completions, so one
system call can submit and reap many. tokio uses epoll under the hood.
We wrote a small epoll loop by hand (`epoll_loop.rs`) to see the machinery
without the async runtime. We did **not** do io_uring: it needs a newer
kernel than many students have in containers, and batching (below) gets part
of the benefit.

### 3. Batching system calls: sendmmsg / recvmmsg

`sendmmsg` sends up to N datagrams in one system call; `recvmmsg` receives
up to N. We batch up to 32. (Further step, not done: UDP GSO, where you hand
the kernel one big buffer and it slices it into packets.)

### 4. Zero-copy, or at least one-copy

Before: stream data -> temporary `Vec` -> packet -> socket. Now we write the
STREAM frame header and copy the bytes straight from the send buffer into the
packet (`Frame::encode_stream_header` + `SendStream::copy_range`): one copy.
True zero-copy (the NIC reads from your buffer) needs kernel features like
`MSG_ZEROCOPY` and pays off only for big sends.

### 5. Authenticated encryption (AEAD)

ChaCha20-Poly1305 encrypts the payload and adds a 16-byte tag that proves
nobody changed it. The **nonce** must never repeat under one key: we use the
packet number, which is never reused (Stage 1 pays off again). The packet
header is not encrypted (the receiver needs the connection ID and packet
number) but it is **authenticated** as associated data, so it can't be
tampered with either.

### 6. The handshake: Noise NK

We need a shared key without sending it. The **Noise protocol framework**
(used by WireGuard and WhatsApp) has small, analysed handshake patterns. We
use `Noise_NK_25519_ChaChaPoly_BLAKE2s`: the client **K**nows the server's
static public key in advance (like SSH `known_hosts`), the client is
anonymous (**N**). One round trip, X25519 key exchange, forward secrecy from
ephemeral keys. If the server's key is wrong, the handshake simply fails
(test: `wrong_server_key_never_connects`).

**We wrote no crypto.** The project rule was "well-known libraries only".
`snow` implements Noise; it uses `ring` for ChaCha20-Poly1305 (switching from
the pure-Rust backend made it 2.7x faster).

## Ideas borrowed from QUIC and KCP

| Idea | From | Where |
|---|---|---|
| Packet number as AEAD nonce, header as associated data | QUIC-TLS, RFC 9001 §5.3 | `crypto.rs`, `conn.rs::poll_transmit` |
| Encrypt every packet after the handshake; drop packets that fail to decrypt silently | QUIC, RFC 9001 §5 | `conn.rs::handle_datagram` |
| Batching with sendmmsg/recvmmsg (and GSO as the next step) | quinn, msquic, Linux QUIC work | `sys.rs` |
| Handshake data in its own frame type | QUIC CRYPTO frame, RFC 9000 §19.6 | `packet.rs` (HANDSHAKE frame) |
| Pre-shared server key instead of certificates | Not QUIC (QUIC uses TLS 1.3 + certificates); from WireGuard/Noise | `crypto.rs` |
| Lean per-packet path, no per-packet allocation | KCP's spirit: a small, fast core you can embed anywhere | `stream.rs` |

Not borrowed: QUIC's header protection (it hides packet numbers from
observers) and TLS 1.3 with certificates. Both are big; Noise NK is a much
smaller thing to understand fully.

## Results

`./scripts/bench-throughput.sh` on a GitHub Actions runner (real Linux
kernel, 2 vCPUs), client and server in one process over 127.0.0.1:

| benchmark | throughput |
|---|---|
| protocol only, in memory, no I/O | 12.7 Gbit/s per core |
| protocol only, encrypted | 3.75 Gbit/s per core |
| loopback, tokio + sendmmsg | 1.17 Gbit/s |
| loopback, tokio, no batching (`WEAKLINK_NO_BATCH=1`) | 1.21 Gbit/s |
| loopback, hand-written epoll loop | **1.50 Gbit/s** |
| loopback, tokio, encrypted | 0.82 Gbit/s |

The one-copy send path doubled the in-memory number (7.8 -> 15-17 Gbit/s on
the dev machine, 840k -> 1.7M packets/s).

What the numbers say, honestly:

* The protocol logic is fast (12 Gbit/s per core). **Sockets are the
  bottleneck** by an order of magnitude.
* **Batching did not help here.** On loopback each side rarely has 32
  packets ready at once, because pacing and ACK clocking feed packets one or
  two at a time. Batching should matter more on a real NIC at high rates,
  and GSO would matter more still. We measured it rather than assumed it.
* The plain epoll loop beat tokio by about 28%: less machinery per wake-up,
  at the cost of writing timers and readiness by hand.
* Encryption costs about 30% at these rates. 0.8 Gbit/s is still far more
  than any Wi-Fi or 4G link this project targets.

## What you learned in Stage 4

1. At ~100k packets per second, per-packet costs (syscalls, copies, crypto)
   decide throughput.
2. epoll tells you *what is ready*; io_uring lets you *submit work* in
   batches; tokio is built on epoll.
3. sendmmsg/recvmmsg batch syscalls, but only help when there is a batch to
   send; measure before believing.
4. Removing one copy from the hot path doubled the protocol's speed.
5. AEAD gives secrecy and integrity; the nonce must never repeat, and QUIC's
   never-reused packet numbers are a perfect nonce.
6. Noise NK = a one-round-trip, forward-secret handshake where the client
   pins the server's public key.
7. Never invent crypto: use reviewed libraries (`snow`, `ring`) and a
   reviewed protocol (Noise).
8. A sandbox (gVisor) can hide or invert performance effects; benchmark on a
   real kernel.
