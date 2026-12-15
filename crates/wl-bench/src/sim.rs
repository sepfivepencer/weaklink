//! Run two WeakLink state machines over simulated links with a fake clock.

use std::net::SocketAddr;
use std::time::{Duration, Instant};
use weaklink::{Config, Connection, ReadResult, Stats};
use wl_netsim::{Link, LinkConfig};

pub struct SimResult {
    pub sim_time: Duration,
    pub stats: Stats,
    pub goodput_mbit: f64,
}

/// Send `total` bytes client -> server. Returns once everything is acked,
/// or after `max_time` of simulated time.
pub fn run(
    total: u64,
    up: LinkConfig,
    down: LinkConfig,
    cfg: Config,
    max_time: Duration,
) -> SimResult {
    let caddr: SocketAddr = "10.0.0.1:5000".parse().unwrap();
    let saddr: SocketAddr = "10.0.0.2:9000".parse().unwrap();
    let t0 = Instant::now();
    let mut now = t0;
    let mut up = Link::new(up);
    let mut down = Link::new(down);
    let mut client = Connection::new_client(7, saddr, now, cfg.clone());
    let mut server: Option<Connection> = None;
    let chunk = vec![0x5au8; 64 * 1024];
    let mut written = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    let mut received = 0u64;
    let mut finished = false;

    while now - t0 < max_time {
        if client.is_established() && written < total {
            let n = (total - written).min(chunk.len() as u64) as usize;
            loop {
                let w = client.write(&chunk[..n.min((total - written) as usize)]);
                written += w as u64;
                if w == 0 || written >= total {
                    break;
                }
            }
            if written >= total && !finished {
                client.finish();
                finished = true;
            }
        }
        if let Some(s) = server.as_mut() {
            while let ReadResult::Data(n) = s.read(&mut buf) {
                received += n as u64;
            }
        }
        if finished && client.send_complete() {
            break;
        }
        while let Some(t) = client.poll_transmit(now) {
            up.send(now, t.data);
        }
        if let Some(s) = server.as_mut() {
            while let Some(t) = s.poll_transmit(now) {
                down.send(now, t.data);
            }
        }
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
        if delivered {
            continue;
        }
        let next = [
            client.poll_timeout(),
            server.as_ref().and_then(|s| s.poll_timeout()),
            up.next_arrival(),
            down.next_arrival(),
        ]
        .into_iter()
        .flatten()
        .min();
        let Some(next) = next else { break };
        now = now.max(next);
        if client.poll_timeout().is_some_and(|t| t <= now) {
            client.handle_timeout(now);
        }
        if let Some(s) = server.as_mut() {
            if s.poll_timeout().is_some_and(|t| t <= now) {
                s.handle_timeout(now);
            }
        }
        if client.close_reason().is_some() {
            break;
        }
    }
    let sim_time = now - t0;
    SimResult {
        sim_time,
        stats: client.stats(),
        goodput_mbit: received as f64 * 8.0 / sim_time.as_secs_f64() / 1e6,
    }
}
