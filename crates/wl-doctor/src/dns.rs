//! DNS checks: ask the system resolver, then ask public resolvers
//! directly over UDP port 53 with a hand-built query (RFC 1035 section 4).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

pub struct Answer {
    pub took: Duration,
    pub addrs: Result<Vec<IpAddr>, String>,
}

/// The resolver your OS uses (getaddrinfo, via tokio's thread pool).
pub async fn system(host: &str) -> Answer {
    let t0 = Instant::now();
    let r = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host, 0))).await;
    let addrs = match r {
        Err(_) => Err("timed out after 5 s".into()),
        Ok(Err(e)) => Err(e.to_string()),
        Ok(Ok(it)) => {
            let mut v: Vec<IpAddr> = it.map(|a| a.ip()).collect();
            v.sort();
            v.dedup();
            Ok(v)
        }
    };
    Answer {
        took: t0.elapsed(),
        addrs,
    }
}

/// Build a standard query for the A record of `host`.
pub fn build_query(id: u16, host: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(32 + host.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // recursion desired
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // 1 question
    for label in host.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0, 1, 0, 1]); // type A, class IN
    q
}

fn skip_name(b: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *b.get(i)? as usize;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(i + 2); // compression pointer
        }
        i += 1 + len;
    }
}

/// Pull the A records out of a response. Errors carry the RCODE meaning.
pub fn parse_response(id: u16, b: &[u8]) -> Result<Vec<IpAddr>, String> {
    if b.len() < 12 || u16::from_be_bytes([b[0], b[1]]) != id {
        return Err("malformed reply".into());
    }
    match b[3] & 0x0f {
        0 => {}
        3 => return Err("no such name (NXDOMAIN)".into()),
        2 => return Err("server failure (SERVFAIL)".into()),
        5 => return Err("refused".into()),
        c => return Err(format!("error code {c}")),
    }
    let qd = u16::from_be_bytes([b[4], b[5]]);
    let an = u16::from_be_bytes([b[6], b[7]]);
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(b, i).ok_or("truncated")? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        i = skip_name(b, i).ok_or("truncated")?;
        let h = b.get(i..i + 10).ok_or("truncated")?;
        let ty = u16::from_be_bytes([h[0], h[1]]);
        let rdlen = u16::from_be_bytes([h[8], h[9]]) as usize;
        i += 10;
        let rd = b.get(i..i + rdlen).ok_or("truncated")?;
        if ty == 1 && rdlen == 4 {
            out.push(IpAddr::V4(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3])));
        }
        i += rdlen;
    }
    out.sort();
    Ok(out)
}

/// Ask `server` directly. Two tries, one second each.
pub async fn direct(server: SocketAddr, host: &str) -> Answer {
    let t0 = Instant::now();
    let addrs = async {
        let sock = UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| e.to_string())?;
        let id: u16 = u16::from_le_bytes(weaklink::conn::random_bytes());
        let q = build_query(id, host);
        let mut buf = [0u8; 1500];
        for _ in 0..2 {
            sock.send_to(&q, server).await.map_err(|e| e.to_string())?;
            let deadline = tokio::time::sleep(Duration::from_secs(1));
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    r = sock.recv_from(&mut buf) => {
                        let (n, from) = r.map_err(|e| e.to_string())?;
                        if from == server {
                            return parse_response(id, &buf[..n]);
                        }
                    }
                }
            }
        }
        Err("no answer (UDP port 53 blocked?)".to_string())
    }
    .await;
    Answer {
        took: t0.elapsed(),
        addrs,
    }
}

/// A public name answered with a private address smells like a captive
/// portal or DNS hijacking.
pub fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified()
        }
        IpAddr::V6(v) => {
            v.is_loopback() || v.is_unspecified() || (v.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_layout() {
        let q = build_query(0xabcd, "example.com");
        assert_eq!(&q[..2], &[0xab, 0xcd]);
        assert_eq!(&q[12..20], b"\x07example");
        assert_eq!(q.len(), 12 + 13 + 4);
    }

    #[test]
    fn parses_an_answer_with_compression() {
        let mut r = build_query(7, "example.com");
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1; // one answer
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 215, 14]);
        let a = parse_response(7, &r).unwrap();
        assert_eq!(a, vec!["93.184.215.14".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn nxdomain() {
        let mut r = build_query(7, "nope.invalid");
        r[3] = 0x83;
        assert!(parse_response(7, &r).unwrap_err().contains("NXDOMAIN"));
    }
}
