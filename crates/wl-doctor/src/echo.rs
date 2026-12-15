//! The echo service (`wl-doctor serve`) and the probes that use it.
//!
//! UDP request:  "WLDR" | kind u8 | 0 u8 | 0 u16 | session u64 | seq u32 | padding
//! UDP reply:    same header with kind | 0x80, then server_rx u32 (how many
//!               probes of this session the server has seen), padded to the
//!               request size for MTU probes. A reply is never bigger than
//!               the request, so the service cannot be used to amplify floods.
//!
//! The same port also runs a TCP echo, used to spot connection resets.

use crate::analysis::Probe;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub const MAGIC: &[u8; 4] = b"WLDR";
pub const HEADER: usize = 20;
const KIND_PROBE: u8 = 1;
const KIND_MTU: u8 = 2;
const KIND_STATS: u8 = 3;

fn header(kind: u8, session: u64, seq: u32) -> Vec<u8> {
    let mut m = MAGIC.to_vec();
    m.extend_from_slice(&[kind, 0, 0, 0]);
    m.extend_from_slice(&session.to_be_bytes());
    m.extend_from_slice(&seq.to_be_bytes());
    m
}

struct Parsed {
    kind: u8,
    session: u64,
    seq: u32,
}

fn parse(b: &[u8]) -> Option<Parsed> {
    if b.len() < HEADER || &b[..4] != MAGIC {
        return None;
    }
    Some(Parsed {
        kind: b[4],
        session: u64::from_be_bytes(b[8..16].try_into().unwrap()),
        seq: u32::from_be_bytes(b[16..20].try_into().unwrap()),
    })
}

/// Run the UDP + TCP echo service forever.
pub async fn serve(listen: SocketAddr) -> io::Result<()> {
    let udp = UdpSocket::bind(listen).await?;
    set_dont_fragment(&udp);
    let tcp = TcpListener::bind(udp.local_addr()?).await?;
    eprintln!(
        "wl-doctor echo service on {} (UDP and TCP)",
        udp.local_addr()?
    );
    tokio::spawn(async move {
        while let Ok((s, _)) = tcp.accept().await {
            tokio::spawn(tcp_echo(s));
        }
    });
    serve_udp(udp).await
}

pub async fn serve_udp(udp: UdpSocket) -> io::Result<()> {
    let mut seen: HashMap<u64, (u32, Instant)> = HashMap::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let (n, from) = udp.recv_from(&mut buf).await?;
        let Some(p) = parse(&buf[..n]) else { continue };
        let now = Instant::now();
        if seen.len() > 10_000 {
            seen.retain(|_, (_, t)| now.duration_since(*t) < Duration::from_secs(60));
        }
        let e = seen.entry(p.session).or_insert((0, now));
        if p.kind == KIND_PROBE {
            e.0 += 1;
        }
        e.1 = now;
        let mut r = header(p.kind | 0x80, p.session, p.seq);
        r.extend_from_slice(&e.0.to_be_bytes());
        if p.kind == KIND_MTU {
            r.resize(n, 0);
        }
        let _ = udp.send_to(&r, from).await;
    }
}

async fn tcp_echo(mut s: TcpStream) {
    let mut buf = vec![0u8; 16 * 1024];
    let mut total = 0usize;
    while total < 4 << 20 {
        match s.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if s.write_all(&buf[..n]).await.is_err() {
                    return;
                }
                total += n;
            }
        }
    }
}

/// Ask the kernel to set the IPv4 Don't Fragment bit and never fragment
/// locally, so an oversized probe is dropped (or refused) instead of split.
pub fn set_dont_fragment(sock: &UdpSocket) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // PROBE: set DF but ignore the kernel's cached path MTU guess.
        let v: libc::c_int = libc::IP_PMTUDISC_PROBE;
        unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                &v as *const _ as *const libc::c_void,
                std::mem::size_of_val(&v) as libc::socklen_t,
            ) == 0
        }
    }
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    {
        use std::os::fd::AsRawFd;
        let v: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_DONTFRAG,
                &v as *const _ as *const libc::c_void,
                std::mem::size_of_val(&v) as libc::socklen_t,
            ) == 0
        }
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    {
        let _ = sock;
        false
    }
}

pub struct ProbeRun {
    pub probes: Vec<Probe>,
    /// How many probes the server says it got (None if it never told us).
    pub server_rx: Option<u32>,
    /// The kernel said "port unreachable": nothing listens there.
    pub refused: bool,
}

/// Send `count` probes, one every `interval`, and collect replies.
pub async fn probe(server: SocketAddr, count: u32, interval: Duration) -> io::Result<ProbeRun> {
    let sock = Arc::new(UdpSocket::bind(bind_for(server)).await?);
    sock.connect(server).await?;
    let session = u64::from_le_bytes(weaklink::conn::random_bytes());
    let t0 = Instant::now();
    let sender = {
        let sock = sock.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
            for seq in 0..count {
                tick.tick().await;
                let mut m = header(KIND_PROBE, session, seq);
                m.resize(64, 0);
                let _ = sock.send(&m).await;
            }
        })
    };
    let mut probes = vec![
        Probe {
            rtt: None,
            arrival_rank: None
        };
        count as usize
    ];
    let mut server_rx = None;
    let mut refused = false;
    let mut rank = 0;
    let end = t0 + interval * count + Duration::from_secs(1);
    let mut buf = [0u8; 2048];
    loop {
        let r = tokio::time::timeout_at(end.into(), sock.recv(&mut buf)).await;
        match r {
            Err(_) => break,
            Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
                refused = true;
                if sender.is_finished() {
                    break;
                }
            }
            Ok(Err(e)) => return Err(e),
            Ok(Ok(n)) => {
                let Some(p) = parse(&buf[..n]) else { continue };
                if p.kind != KIND_PROBE | 0x80 || p.session != session || p.seq >= count {
                    continue;
                }
                let slot = &mut probes[p.seq as usize];
                if slot.rtt.is_none() {
                    let sent_at = t0 + interval * p.seq;
                    slot.rtt = Some(Instant::now().saturating_duration_since(sent_at));
                    slot.arrival_rank = Some(rank);
                    rank += 1;
                }
                if n >= HEADER + 4 {
                    let rx = u32::from_be_bytes(buf[HEADER..HEADER + 4].try_into().unwrap());
                    server_rx = Some(server_rx.map_or(rx, |s: u32| s.max(rx)));
                }
            }
        }
    }
    let _ = sender.await;
    // Final count, so we can split uplink from downlink loss.
    for _ in 0..3 {
        let _ = sock.send(&header(KIND_STATS, session, 0)).await;
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(500), sock.recv(&mut buf)).await
        {
            if let Some(p) = parse(&buf[..n]) {
                if p.kind == KIND_STATS | 0x80 && p.session == session && n >= HEADER + 4 {
                    let rx = u32::from_be_bytes(buf[HEADER..HEADER + 4].try_into().unwrap());
                    server_rx = Some(server_rx.map_or(rx, |s: u32| s.max(rx)));
                    break;
                }
            }
        }
    }
    Ok(ProbeRun {
        probes,
        server_rx,
        refused,
    })
}

fn bind_for(server: SocketAddr) -> SocketAddr {
    if server.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    }
}

pub struct MtuResult {
    /// Largest IPv4 packet (UDP payload + 28) that made the round trip.
    pub path_mtu: Option<usize>,
    pub df_supported: bool,
    /// The local interface MTU stopped us before the network did.
    pub local_limit: bool,
}

/// Binary search for the biggest probe that gets echoed, with DF set.
pub async fn path_mtu(server: SocketAddr) -> io::Result<MtuResult> {
    let sock = UdpSocket::bind(bind_for(server)).await?;
    sock.connect(server).await?;
    let df = set_dont_fragment(&sock);
    let session = u64::from_le_bytes(weaklink::conn::random_bytes());
    let mut p = MtuProber {
        sock: &sock,
        session,
        seq: 0,
        buf: vec![0u8; 2048],
        local_limit: false,
    };
    // UDP payload sizes; +28 bytes of IPv4/UDP headers gives the packet size.
    let (mut lo, mut hi) = (548 - 28, 1500 - 28);
    if p.try_size(hi).await {
        return Ok(MtuResult {
            path_mtu: Some(hi + 28),
            df_supported: df,
            local_limit: p.local_limit,
        });
    }
    if !p.try_size(lo).await {
        return Ok(MtuResult {
            path_mtu: None,
            df_supported: df,
            local_limit: p.local_limit,
        });
    }
    while hi - lo > 4 {
        let mid = (lo + hi) / 2;
        if p.try_size(mid).await {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Ok(MtuResult {
        path_mtu: Some(lo + 28),
        df_supported: df,
        local_limit: p.local_limit,
    })
}

struct MtuProber<'a> {
    sock: &'a UdpSocket,
    session: u64,
    seq: u32,
    buf: Vec<u8>,
    local_limit: bool,
}

impl MtuProber<'_> {
    /// Does a `size`-byte probe make the round trip? Three tries.
    async fn try_size(&mut self, size: usize) -> bool {
        self.seq += 1;
        let mut m = header(KIND_MTU, self.session, self.seq);
        m.resize(size, 0);
        for _ in 0..3 {
            if let Err(e) = self.sock.send(&m).await {
                // EMSGSIZE: bigger than our own interface allows.
                if e.raw_os_error() == Some(libc::EMSGSIZE) {
                    self.local_limit = true;
                    return false;
                }
            }
            let wait = tokio::time::sleep(Duration::from_millis(400));
            tokio::pin!(wait);
            loop {
                tokio::select! {
                    _ = &mut wait => break,
                    r = self.sock.recv(&mut self.buf) => match r {
                        Ok(n) => {
                            if let Some(p) = parse(&self.buf[..n]) {
                                if p.seq == self.seq && p.session == self.session && n == size {
                                    return true;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        false
    }
}

pub enum TcpOutcome {
    Ok {
        connect: Duration,
        echoed: usize,
    },
    /// RST in answer to SYN: port closed, or a firewall that rejects.
    Refused(Duration),
    /// No answer at all: a firewall silently dropping.
    Timeout,
    /// Connected, then reset part way.
    ResetMidway {
        after: usize,
    },
    Other(String),
}

/// Connect, then push `bytes` through the echo and read them back.
pub async fn tcp_check(addr: SocketAddr, bytes: usize) -> TcpOutcome {
    let t0 = Instant::now();
    let s = match tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(addr)).await {
        Err(_) => return TcpOutcome::Timeout,
        Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
            return TcpOutcome::Refused(t0.elapsed())
        }
        Ok(Err(e)) => return TcpOutcome::Other(e.to_string()),
        Ok(Ok(s)) => s,
    };
    let connect = t0.elapsed();
    if bytes == 0 {
        return TcpOutcome::Ok { connect, echoed: 0 };
    }
    let (mut r, mut w) = s.into_split();
    let writer = tokio::spawn(async move {
        let chunk = vec![0x5au8; 16 * 1024];
        let mut left = bytes;
        while left > 0 {
            let n = left.min(chunk.len());
            w.write_all(&chunk[..n]).await?;
            left -= n;
        }
        io::Result::Ok(w)
    });
    let mut got = 0;
    let mut buf = vec![0u8; 16 * 1024];
    let res = tokio::time::timeout(Duration::from_secs(10), async {
        while got < bytes {
            match r.read(&mut buf).await {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => got += n,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    })
    .await;
    writer.abort();
    match res {
        Ok(Ok(())) => TcpOutcome::Ok {
            connect,
            echoed: got,
        },
        Ok(Err(e))
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof
            ) =>
        {
            TcpOutcome::ResetMidway { after: got }
        }
        Ok(Err(e)) => TcpOutcome::Other(e.to_string()),
        Err(_) => TcpOutcome::Other(format!("stalled after {got} bytes")),
    }
}
