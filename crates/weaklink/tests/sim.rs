//! Deterministic network simulation tests.
//!
//! Two `Connection` state machines talk through two simulated links with
//! a *fake clock*. No sockets, no sleeping: a 1 MiB transfer over a lossy
//! 50 ms path runs in milliseconds of real time, and every run with the
//! same seed does exactly the same thing. When a test fails you can
//! replay it and add prints until you understand it.

use std::net::SocketAddr;
use std::time::{Duration, Instant};
use weaklink::{Config, Connection, ReadResult};
use wl_netsim::{Link, LinkConfig};

struct Outcome {
    received: Vec<u8>,
    sim_time: Duration,
    client: weaklink::Stats,
    server: weaklink::Stats,
    srtt: Duration,
}

fn payload(n: usize) -> Vec<u8> {
    let mut x = 0x1234_5678u32;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

fn earliest(ts: impl IntoIterator<Item = Option<Instant>>) -> Option<Instant> {
    ts.into_iter().flatten().min()
}

/// Send `data` from client to server through `up` / `down` links.
fn transfer(data: &[u8], up: LinkConfig, down: LinkConfig, cfg: Config) -> Outcome {
    transfer_ext(data, up, down, cfg, None)
}

/// Like `transfer`, but at `migrate_at` the client moves to a new address
/// ("Wi-Fi -> 4G"): from then on its packets come from 10.9.9.9:6000 and
/// anything the server sends to the old address is lost.
fn transfer_ext(
    data: &[u8],
    up: LinkConfig,
    down: LinkConfig,
    cfg: Config,
    migrate_at: Option<Duration>,
) -> Outcome {
    let old_caddr: SocketAddr = "10.0.0.1:5000".parse().unwrap();
    let new_caddr: SocketAddr = "10.9.9.9:6000".parse().unwrap();
    let saddr: SocketAddr = "10.0.0.2:9000".parse().unwrap();
    let t0 = Instant::now();
    let mut now = t0;
    let mut up = Link::new(up);
    let mut down = Link::new(down);
    let mut client = Connection::new_client(42, saddr, now, cfg.clone());
    let mut server: Option<Connection> = None;
    let mut written = 0;
    let mut received = Vec::with_capacity(data.len());
    let mut buf = vec![0u8; 64 * 1024];
    let mut server_done = false;

    for _step in 0..5_000_000 {
        let caddr = match migrate_at {
            Some(m) if now - t0 >= m => new_caddr,
            _ => old_caddr,
        };
        // Application on the client: keep the send buffer full.
        if client.is_established() && written < data.len() {
            written += client.write(&data[written..]);
            if written == data.len() {
                client.finish();
            }
        }
        // Application on the server: read everything.
        if let Some(s) = server.as_mut() {
            loop {
                match s.read(&mut buf) {
                    ReadResult::Data(n) => received.extend_from_slice(&buf[..n]),
                    ReadResult::Fin => {
                        server_done = true;
                        break;
                    }
                    _ => break,
                }
            }
        }
        if server_done && client.send_complete() {
            return Outcome {
                received,
                sim_time: now - t0,
                client: client.stats().clone(),
                server: server.as_ref().unwrap().stats(),
                srtt: client.rtt().smoothed(),
            };
        }

        // Network: transmit what each side wants to send.
        while let Some(t) = client.poll_transmit(now) {
            up.send(now, t.data);
        }
        if let Some(s) = server.as_mut() {
            while let Some(t) = s.poll_transmit(now) {
                if t.dest == caddr {
                    down.send(now, t.data);
                }
            }
        }
        // Deliver arrivals.
        let mut delivered = false;
        while let Some(p) = up.recv(now) {
            delivered = true;
            match server.as_mut() {
                Some(s) => s.handle_datagram(now, caddr, &p),
                None => server = Connection::new_server(caddr, now, cfg.clone(), &p),
            }
        }
        while let Some(p) = down.recv(now) {
            delivered = true;
            client.handle_datagram(now, saddr, &p);
        }
        // Something arrived: let the applications react before time moves.
        if delivered {
            continue;
        }
        // Advance the fake clock to the next event.
        let next = earliest([
            client.poll_timeout(),
            server.as_ref().and_then(|s| s.poll_timeout()),
            up.next_arrival(),
            down.next_arrival(),
        ])
        .expect("deadlock: nothing scheduled");
        if next > now {
            now = next;
        }
        if client.poll_timeout().is_some_and(|t| t <= now) {
            client.handle_timeout(now);
        }
        if let Some(s) = server.as_mut() {
            if s.poll_timeout().is_some_and(|t| t <= now) {
                s.handle_timeout(now);
            }
        }
        assert!(
            client.close_reason().is_none(),
            "client closed: {:?} at {:?}, written {written}, received {}, est {}, stats {:?}",
            client.close_reason(),
            now - t0,
            received.len(),
            client.is_established(),
            client.stats()
        );
    }
    panic!("transfer did not finish");
}

fn link(loss: f64, delay_ms: u64, seed: u64) -> LinkConfig {
    LinkConfig {
        loss,
        delay: Duration::from_millis(delay_ms),
        jitter: Duration::from_millis(delay_ms / 10),
        rate_bps: Some(50_000_000),
        seed,
        ..Default::default()
    }
}

fn check(data: &[u8], o: &Outcome, label: &str) {
    assert_eq!(o.received.len(), data.len(), "{label}: length");
    assert!(o.received == data, "{label}: content differs");
    let s = &o.client;
    let goodput = data.len() as f64 * 8.0 / o.sim_time.as_secs_f64() / 1e6;
    eprintln!(
        "{label}: {:.2}s sim, {goodput:.1} Mbit/s, sent {} lost {} retx {} B, pto {}, srtt {:?}",
        o.sim_time.as_secs_f64(),
        s.packets_sent,
        s.packets_lost,
        s.stream_bytes_retransmitted,
        s.pto_count,
        o.srtt
    );
}

#[test]
fn clean_link() {
    let data = payload(1 << 20);
    let o = transfer(&data, link(0.0, 25, 1), link(0.0, 25, 2), Config::default());
    check(&data, &o, "0% loss");
    assert_eq!(o.client.packets_lost, 0);
    // RTT should be ~50 ms (2 x 25 ms) plus queueing.
    assert!(o.srtt >= Duration::from_millis(50) && o.srtt < Duration::from_millis(90));
}

#[test]
fn ten_percent_loss_both_directions() {
    let data = payload(1 << 20);
    for seed in 0..5 {
        let o = transfer(
            &data,
            link(0.10, 25, seed * 2),
            link(0.10, 25, seed * 2 + 1),
            Config::default(),
        );
        check(&data, &o, &format!("10% loss seed {seed}"));
        // Selective repeat: we resend roughly the lost bytes, not the whole
        // window (go-back-N would resend far more).
        let ratio = o.client.stream_bytes_retransmitted as f64 / data.len() as f64;
        assert!(
            ratio < 0.25,
            "retransmitted {:.0}% of the data",
            ratio * 100.0
        );
    }
}

#[test]
fn thirty_percent_loss() {
    let data = payload(256 << 10);
    let o = transfer(
        &data,
        link(0.30, 25, 7),
        link(0.30, 25, 8),
        Config::default(),
    );
    check(&data, &o, "30% loss");
}

#[test]
fn bursty_loss() {
    let data = payload(1 << 20);
    let mut up = link(0.10, 25, 11);
    up.burst = Duration::from_millis(30);
    let mut down = link(0.10, 25, 12);
    down.burst = Duration::from_millis(30);
    let o = transfer(&data, up, down, Config::default());
    check(&data, &o, "10% bursty loss");
}

#[test]
fn heavy_reordering() {
    let data = payload(1 << 20);
    let mut up = link(0.0, 20, 21);
    up.jitter = Duration::from_millis(30); // jitter > packet spacing => reordering
    up.reorder = true;
    let o = transfer(&data, up, link(0.0, 20, 22), Config::default());
    check(&data, &o, "reordering");
}

#[test]
fn tiny_flow_control_window() {
    // Receiver window of 16 KiB: sender must stop and wait for MAX_DATA.
    let data = payload(256 << 10);
    let cfg = Config {
        recv_window: 16 << 10,
        ..Config::default()
    };
    let o = transfer(&data, link(0.05, 10, 31), link(0.05, 10, 32), cfg);
    check(&data, &o, "16 KiB flow window");
}

#[test]
fn deterministic_replay() {
    let data = payload(200 << 10);
    let a = transfer(&data, link(0.1, 10, 5), link(0.1, 10, 6), Config::default());
    let b = transfer(&data, link(0.1, 10, 5), link(0.1, 10, 6), Config::default());
    assert_eq!(a.client.packets_sent, b.client.packets_sent);
    assert_eq!(a.client.packets_lost, b.client.packets_lost);
}

/// Soak test over many seeds and loss patterns. Slow-ish; run with
/// `cargo test --release -- --ignored`.
#[test]
#[ignore]
fn many_seeds() {
    let data = payload(300 << 10);
    let keys = weaklink::crypto::generate_keypair();
    let start: u64 = std::env::var("SEED").map_or(0, |v| v.parse().unwrap());
    for seed in start..3000u64 {
        let loss = [0.0, 0.02, 0.1, 0.2, 0.3][(seed % 5) as usize];
        let mut up = link(loss, 5 + seed % 60, seed * 2);
        let mut down = link(loss, 5 + seed % 60, seed * 2 + 1);
        if seed % 3 == 0 {
            up.burst = Duration::from_millis(5 + seed % 40);
            down.burst = up.burst;
        }
        if seed % 7 == 0 {
            up.jitter = Duration::from_millis(10);
            up.reorder = true;
        }
        let cfg = Config {
            recv_window: if seed % 4 == 0 { 32 << 10 } else { 4 << 20 },
            idle_timeout: Duration::from_secs(60),
            cc: [
                weaklink::CcAlgo::Bbr,
                weaklink::CcAlgo::Cubic,
                weaklink::CcAlgo::Reno,
            ][(seed % 3) as usize],
            fec: [
                weaklink::conn::FecMode::Adaptive,
                weaklink::conn::FecMode::Off,
                weaklink::conn::FecMode::Fixed { k: 8, m: 2 },
                weaklink::conn::FecMode::Fixed { k: 1, m: 1 },
            ][(seed / 3 % 4) as usize],
            server_private_key: (seed % 2 == 0).then_some(keys.0),
            server_public_key: (seed % 2 == 0).then_some(keys.1),
            ..Config::default()
        };
        let o = transfer(&data, up, down, cfg);
        assert!(o.received == data, "seed {seed}");
    }
}

#[test]
fn queue_overflow_is_classified_as_congestion() {
    // No random loss, but a small bottleneck queue: every loss is a real
    // congestion loss, and the RTT climbs before it. The classifier must
    // not call these "random", or loss-tolerant CUBIC would never back off.
    let data = payload(8 << 20);
    let mk = |seed| LinkConfig {
        delay: Duration::from_millis(20),
        rate_bps: Some(20_000_000),
        queue_bytes: 30 * 1200,
        seed,
        ..Default::default()
    };
    let cfg = Config {
        cc: weaklink::CcAlgo::Cubic,
        loss_tolerant: true,
        ..Config::default()
    };
    let o = transfer(&data, mk(1), mk(2), cfg);
    check(&data, &o, "cubic+lt, congestion only");
    assert!(o.client.congestion_events > 0);
    assert_eq!(o.client.random_loss_events, 0);
}

#[test]
fn fec_rebuilds_lost_packets() {
    let data = payload(2 << 20);
    let cfg = Config {
        cc: weaklink::CcAlgo::Cubic,
        fec: weaklink::conn::FecMode::Fixed { k: 16, m: 4 },
        ..Config::default()
    };
    // Unlimited bandwidth: every loss is random, none from queue overflow.
    let mk = |seed| LinkConfig {
        loss: 0.05,
        delay: Duration::from_millis(25),
        seed,
        ..Default::default()
    };
    let o = transfer(&data, mk(41), mk(42), cfg);
    check(&data, &o, "5% loss, FEC 16+4");
    // Most losses are repaired at the receiver, so few are retransmitted.
    assert!(
        o.server.fec_recovered > 50,
        "recovered {}",
        o.server.fec_recovered
    );
    assert!(o.client.packets_lost * 3 < o.server.fec_recovered);
}

#[test]
fn adaptive_fec_follows_loss_report() {
    let data = payload(2 << 20);
    let cfg = Config {
        cc: weaklink::CcAlgo::Cubic,
        ..Config::default()
    };
    let mk = |loss, seed| LinkConfig {
        loss,
        delay: Duration::from_millis(25),
        seed,
        ..Default::default()
    };
    let clean = transfer(&data, mk(0.0, 51), mk(0.0, 52), cfg.clone());
    assert_eq!(
        clean.client.fec_repair_sent, 0,
        "no loss => no FEC overhead"
    );
    let lossy = transfer(&data, mk(0.1, 53), mk(0.1, 54), cfg);
    check(&data, &lossy, "10% loss, adaptive FEC");
    assert!(
        lossy.client.peer_loss > 0.05,
        "peer reported {}",
        lossy.client.peer_loss
    );
    assert!(lossy.client.fec_repair_sent > 0);
    assert!(lossy.server.fec_recovered > 0);
}

#[test]
fn survives_wifi_to_4g_switch() {
    let data = payload(4 << 20);
    let o = transfer_ext(
        &data,
        link(0.02, 20, 61),
        link(0.02, 20, 62),
        Config::default(),
        Some(Duration::from_millis(300)),
    );
    check(&data, &o, "migration at 300 ms");
    assert_eq!(o.server.migrations, 1);
}

fn encrypted_config() -> Config {
    let (sk, pk) = weaklink::crypto::generate_keypair();
    Config {
        server_private_key: Some(sk),
        server_public_key: Some(pk),
        ..Config::default()
    }
}

#[test]
fn encrypted_transfer_at_ten_percent_loss() {
    let data = payload(1 << 20);
    let o = transfer(
        &data,
        link(0.10, 25, 71),
        link(0.10, 25, 72),
        encrypted_config(),
    );
    check(&data, &o, "Noise NK encrypted, 10% loss");
}

#[test]
fn bytes_on_the_wire_are_encrypted() {
    // Run a client/server pair by hand and inspect every datagram.
    let cfg = encrypted_config();
    let saddr: SocketAddr = "10.0.0.2:9000".parse().unwrap();
    let caddr: SocketAddr = "10.0.0.1:5000".parse().unwrap();
    let now = Instant::now();
    let mut c = Connection::new_client(9, saddr, now, cfg.clone());
    let secret = b"TOP-SECRET-PAYLOAD-1234567890";
    let first = c.poll_transmit(now).unwrap().data;
    let mut s = Connection::new_server(caddr, now, cfg, &first).unwrap();
    let mut wire = Vec::new();
    for _ in 0..20 {
        if c.is_established() {
            c.write(secret);
        }
        while let Some(t) = c.poll_transmit(now) {
            wire.extend_from_slice(&t.data);
            s.handle_datagram(now, caddr, &t.data);
        }
        while let Some(t) = s.poll_transmit(now) {
            c.handle_datagram(now, saddr, &t.data);
        }
    }
    let mut buf = [0u8; 64];
    assert!(
        matches!(s.read(&mut buf), ReadResult::Data(n) if buf[..n.min(secret.len())] == secret[..n.min(secret.len())])
    );
    assert!(
        !wire.windows(secret.len()).any(|w| w == secret),
        "plaintext visible on the wire"
    );
}

#[test]
fn wrong_server_key_never_connects() {
    let (sk, _) = weaklink::crypto::generate_keypair();
    let (_, other_pk) = weaklink::crypto::generate_keypair();
    let cfg = Config {
        server_private_key: Some(sk),
        server_public_key: Some(other_pk),
        ..Config::default()
    };
    let saddr: SocketAddr = "10.0.0.2:9000".parse().unwrap();
    let caddr: SocketAddr = "10.0.0.1:5000".parse().unwrap();
    let now = Instant::now();
    let mut c = Connection::new_client(9, saddr, now, cfg.clone());
    let first = c.poll_transmit(now).unwrap().data;
    assert!(Connection::new_server(caddr, now, cfg, &first).is_none());
}
