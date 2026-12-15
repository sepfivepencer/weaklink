//! STUN binding request (RFC 8489): ask a public server "what address do
//! you see me as?". It proves UDP gets out on a high port, and comparing
//! the answer with our own address tells us whether we are behind NAT.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const MAGIC: u32 = 0x2112_a442;

pub fn request(txid: &[u8; 12]) -> Vec<u8> {
    let mut m = vec![0x00, 0x01, 0x00, 0x00];
    m.extend_from_slice(&MAGIC.to_be_bytes());
    m.extend_from_slice(txid);
    m
}

/// Find (XOR-)MAPPED-ADDRESS in a binding success response.
pub fn parse(txid: &[u8; 12], b: &[u8]) -> Option<SocketAddr> {
    if b.len() < 20 || b[0..2] != [0x01, 0x01] || b[8..20] != txid[..] {
        return None;
    }
    let mut i = 20;
    let mut plain = None;
    while i + 4 <= b.len() {
        let ty = u16::from_be_bytes([b[i], b[i + 1]]);
        let len = u16::from_be_bytes([b[i + 2], b[i + 3]]) as usize;
        let v = b.get(i + 4..i + 4 + len)?;
        if (ty == 0x0020 || ty == 0x0001) && len >= 8 && v[1] == 0x01 {
            let mut port = u16::from_be_bytes([v[2], v[3]]);
            let mut ip = u32::from_be_bytes([v[4], v[5], v[6], v[7]]);
            if ty == 0x0020 {
                port ^= (MAGIC >> 16) as u16;
                ip ^= MAGIC;
                return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port));
            }
            plain = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port));
        }
        i += 4 + len.div_ceil(4) * 4;
    }
    plain
}

pub struct Mapping {
    pub server: String,
    pub took: Duration,
    pub mapped: Result<SocketAddr, String>,
}

/// Query each server from the SAME local socket, so we can see whether the
/// NAT keeps one public port for us (friendly) or picks a new one per
/// destination (symmetric NAT).
pub async fn query_all(servers: &[&str]) -> (Option<SocketAddr>, Vec<Mapping>) {
    let sock = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(_) => return (None, vec![]),
    };
    let local = sock.local_addr().ok();
    let mut out = Vec::new();
    for &server in servers {
        let t0 = Instant::now();
        let mapped = async {
            let addr =
                tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host(server))
                    .await
                    .map_err(|_| "DNS timed out".to_string())?
                    .map_err(|e| format!("DNS failed: {e}"))?
                    .find(|a| a.is_ipv4())
                    .ok_or("no IPv4 address")?;
            let txid: [u8; 12] = weaklink::conn::random_bytes();
            let req = request(&txid);
            let mut buf = [0u8; 576];
            for _ in 0..3 {
                sock.send_to(&req, addr).await.map_err(|e| e.to_string())?;
                let wait = tokio::time::sleep(Duration::from_millis(800));
                tokio::pin!(wait);
                loop {
                    tokio::select! {
                        _ = &mut wait => break,
                        r = sock.recv_from(&mut buf) => {
                            let (n, _) = r.map_err(|e| e.to_string())?;
                            if let Some(m) = parse(&txid, &buf[..n]) {
                                return Ok(m);
                            }
                        }
                    }
                }
            }
            Err("no answer (UDP blocked?)".to_string())
        }
        .await;
        out.push(Mapping {
            server: server.to_string(),
            took: t0.elapsed(),
            mapped,
        });
    }
    (local, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_xor_mapped_address() {
        let txid = [9u8; 12];
        let mut r = vec![0x01, 0x01, 0, 12];
        r.extend_from_slice(&MAGIC.to_be_bytes());
        r.extend_from_slice(&txid);
        // XOR-MAPPED-ADDRESS for 203.0.113.7:40000
        let port = 40000u16 ^ 0x2112;
        let ip = u32::from(Ipv4Addr::new(203, 0, 113, 7)) ^ MAGIC;
        r.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01]);
        r.extend_from_slice(&port.to_be_bytes());
        r.extend_from_slice(&ip.to_be_bytes());
        assert_eq!(parse(&txid, &r), Some("203.0.113.7:40000".parse().unwrap()));
        assert_eq!(parse(&[0u8; 12], &r), None);
    }
}
