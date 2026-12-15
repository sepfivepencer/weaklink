//! A lossy UDP relay built from two [`Link`]s.
//!
//! ```text
//!  client --> [listen] --uplink Link--> [per-client socket] --> upstream
//!  client <-- [listen] <-downlink Link-- [per-client socket] <-- upstream
//! ```
//!
//! Each client address gets its own upstream socket, so replies can be
//! matched back to the right client (like a tiny NAT).

use crate::{Link, LinkConfig};
use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

enum Event {
    Up(SocketAddr, Vec<u8>),
    Down(SocketAddr, Vec<u8>),
}

/// Run the proxy forever. `up` applies to client->server, `down` to
/// server->client traffic.
pub async fn run_proxy(
    listen: SocketAddr,
    upstream: SocketAddr,
    up: LinkConfig,
    down: LinkConfig,
) -> io::Result<()> {
    let front = Arc::new(UdpSocket::bind(listen).await?);
    run_proxy_on(front, upstream, up, down).await
}

/// Like [`run_proxy`] but on an already-bound socket (handy in tests to
/// learn the port first).
pub async fn run_proxy_on(
    front: Arc<UdpSocket>,
    upstream: SocketAddr,
    up: LinkConfig,
    down: LinkConfig,
) -> io::Result<()> {
    let (tx, mut rx) = mpsc::unbounded_channel::<Event>();
    let mut backs: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
    // Each client gets its own Link pair so seeds stay reproducible per flow.
    let mut links: HashMap<SocketAddr, (Link, Link)> = HashMap::new();
    let mut buf = vec![0u8; 65536];

    loop {
        // Deliver everything that is due.
        let now = Instant::now();
        let mut next: Option<Instant> = None;
        for (client, (ul, dl)) in links.iter_mut() {
            while let Some(p) = ul.recv(now) {
                let _ = backs[client].send_to(&p, upstream).await;
            }
            while let Some(p) = dl.recv(now) {
                let _ = front.send_to(&p, client).await;
            }
            for t in [ul.next_arrival(), dl.next_arrival()].into_iter().flatten() {
                next = Some(next.map_or(t, |n| n.min(t)));
            }
        }
        let sleep = async {
            match next {
                Some(t) => tokio::time::sleep_until(t.into()).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            r = front.recv_from(&mut buf) => {
                let (n, client) = r?;
                tx.send(Event::Up(client, buf[..n].to_vec())).ok();
            }
            Some(ev) = rx.recv() => {
                let now = Instant::now();
                match ev {
                    Event::Up(client, pkt) => {
                        if let Entry::Vacant(slot) = backs.entry(client) {
                            let bind: SocketAddr = if upstream.is_ipv4() {
                                "0.0.0.0:0".parse().unwrap()
                            } else {
                                "[::]:0".parse().unwrap()
                            };
                            let back = Arc::new(UdpSocket::bind(bind).await?);
                            let (b2, tx2) = (back.clone(), tx.clone());
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 65536];
                                while let Ok((n, _)) = b2.recv_from(&mut buf).await {
                                    if tx2.send(Event::Down(client, buf[..n].to_vec())).is_err() {
                                        break;
                                    }
                                }
                            });
                            slot.insert(back);
                            let n = links.len() as u64;
                            let mut u = up.clone();
                            let mut d = down.clone();
                            u.seed = u.seed.wrapping_add(n * 2);
                            d.seed = d.seed.wrapping_add(n * 2 + 1);
                            links.insert(client, (Link::new(u), Link::new(d)));
                        }
                        links.get_mut(&client).unwrap().0.send(now, pkt);
                    }
                    Event::Down(client, pkt) => {
                        if let Some(l) = links.get_mut(&client) {
                            l.1.send(now, pkt);
                        }
                    }
                }
            }
            _ = sleep => {}
        }
    }
}
