# Stage 5: wl-doctor and resumable wl-send

Goal: tell a person, in plain words, **why** their connection is bad, and
never make them restart a big transfer from zero.

Code: `crates/wl-doctor` (checks + report), `crates/wl-send/src/lib.rs`
(resume protocol), `conn.rs` (keep-alive).

## The course concepts, in short

### 1. DNS

Before any connection, a name becomes an address. wl-doctor asks the
**system resolver** (what your apps use) and then asks 1.1.1.1 and 8.8.8.8
**directly over UDP port 53** with a hand-built query (RFC 1035: a 12-byte
header, the name as length-prefixed labels, type A, class IN). Comparing
them separates "the whole network is down" from "your resolver is broken",
and a public name that resolves to a private address (10.x, 192.168.x) is
the classic sign of a captive portal.

### 2. Is UDP allowed out? NAT and STUN

Some networks (hotels, some campuses and companies) allow only TCP. That
kills WeakLink, QUIC/HTTP-3, games and video calls. **STUN** (RFC 8489) is a
tiny UDP request: "what address do you see me as?". If it answers, UDP gets
out. If the answer differs from our own address, we are behind **NAT**. If two
STUN servers see us on *different* public ports, the NAT is **symmetric**,
which breaks peer-to-peer hole punching. NAT mappings for UDP also time out
(often 30-120 s), which is why WeakLink now sends keep-alive PINGs.

### 3. Loss patterns: random vs bursty

500 numbered probes, 10 ms apart, through a small echo service
(`wl-doctor serve`). If losses were independent with probability p, runs of
consecutive losses would average `1 / (1 - p)` (about 1). Wi-Fi fading or a
handover gives runs of many packets. The echo also reports how many probes it
got, so we can split **uplink** from **downlink** loss. This matters for the
fix: FEC repairs scattered losses well; long bursts need retransmission.

### 4. Delay, jitter and bufferbloat

From the probe RTTs: min (the path itself), median, 95th percentile, and
jitter (average change between consecutive RTTs, as in RTP, RFC 3550). If
the 95th percentile is far above the minimum, packets are waiting in an
over-full queue: **bufferbloat**. The fix is in the router (fq_codel/cake,
"SQM"), or a sender that keeps queues short, like BBR.

### 5. Path MTU

The biggest packet that passes without fragmentation. We set the IPv4
**Don't Fragment** bit (`IP_MTU_DISCOVER = IP_PMTUDISC_PROBE` on Linux,
`IP_DONTFRAG` on macOS) and binary-search the largest probe that gets echoed.
VPNs and PPPoE shrink it below 1500. WeakLink sends at most 1200-byte
datagrams (the QUIC minimum) so it fits almost everywhere, and wl-doctor
says loudly when it doesn't.

### 6. Resets

A TCP RST in answer to a connect means "nothing listening" or "firewall
rejects"; silence means "firewall drops". An RST in the **middle** of a
transfer means a middlebox is killing the connection. wl-doctor pushes 1 MiB
through a TCP echo to catch that.

### 7. Resumable transfer

The protocol (`WLS2`) works like HTTP range requests and `rsync --partial`:

1. Sender: name, size, **SHA-256 of the whole file** (the file's identity).
2. Receiver: "I already have `N` bytes of that file, and here is the
   SHA-256 of those `N` bytes."
3. Sender checks that hash against its own first `N` bytes. Match: continue
   from `N`. No match (file changed, partial file damaged): start from 0.
4. At the end the receiver sends the hash of the whole file; both sides
   compare. Only then is `<name>.wlpart` renamed to `<name>`.

The receiver calls `fsync` every 1 MiB and only offers whole synced chunks,
so after a crash it never offers bytes that didn't reach the disk.
`wl-send --retry N` reconnects with exponential backoff (1 s, 2 s, 4 s ...
capped at 10 s). A per-file lock in the receiver makes the new connection
wait until the old, half-dead one has let go of the file.

## Ideas borrowed from QUIC and KCP

| Idea | From | Where |
|---|---|---|
| Keep-alive PINGs so idle connections and NAT bindings survive | QUIC, RFC 9000 §10.1.2 | `conn.rs::keep_alive_deadline` |
| PING as the smallest ack-eliciting frame | QUIC, RFC 9000 §19.2 | `packet.rs` |
| 1200-byte datagrams so PMTU is rarely a problem | QUIC, RFC 9000 §14 | `packet.rs`; checked by wl-doctor |
| DPLPMTUD idea: probe with DF set, search for the largest that works | RFC 8899 (used by QUIC, RFC 9000 §14.3) | `echo.rs::path_mtu` |
| Never reply bigger than the request (no amplification) | QUIC's 3x anti-amplification limit, RFC 9000 §8 | `echo.rs::serve_udp` |
| Idle timeout closes dead connections | QUIC, RFC 9000 §10.1 | `conn.rs`, used by `--retry` |

KCP has no notion of resume or diagnosis; those live above the transport, as
here.

## Results

* `resumes_after_the_path_dies`: 24 MiB through a 2%-loss relay; the relay is
  killed after 1.5 s and restarted on the same port. The receiver kept
  4 MiB, the sender resumed at 4.00 MiB, and the final SHA-256 matched. The
  sender wrote 28 MiB in total for a 24 MiB file (the first attempt's
  unsynced tail is sent again); without resume the retry alone would be
  another full 24 MiB.
* `changed_source_file_starts_over`: a stale `.wlpart` from a different file
  is detected by hash and ignored.
* `encrypted_transfer_with_keys`: `--server-pub` / `--key`; the wrong key
  never connects.
* wl-doctor tests: a clean path, a bursty-loss path (detected as bursty), and
  a closed port (explained as "nothing listens there").

The README screenshot comes from a GitHub Actions runner (`bench.yml`, job
`doctor`): real DNS, STUN and TCP checks against the internet, and a local
echo behind `wl-netsim` set up like bad Wi-Fi (3% loss in 60 ms bursts each
way, 20 ms delay). Reproduce with `./scripts/doctor-demo.sh`.

## What you learned in Stage 5

1. "The internet is slow" is many different problems: DNS, blocked UDP,
   NAT, loss, bursts, queues, MTU, resets. Each has a different fix.
2. You can test most of them with tiny hand-built packets: a DNS query and a
   STUN request are a few dozen bytes.
3. Comparing two measurements (system vs public DNS, uplink vs downlink,
   two STUN servers, min vs p95 RTT) is what turns numbers into a diagnosis.
4. Bursty loss and random loss look the same in a single number; the length
   of loss runs tells them apart.
5. DF + binary search finds the path MTU; 1200-byte packets avoid most MTU
   trouble.
6. Resume = identify the file by its hash, prove the prefix by its hash,
   continue by offset, verify the whole at the end.
7. "Saved to disk" means fsynced; only offer what is durable.
8. Idle UDP connections need keep-alives, or NATs forget them.
