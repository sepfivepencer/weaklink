//! A hand-written epoll event loop driving one WeakLink connection, with
//! no async runtime at all. ~100 lines, Linux only.
//!
//! This is what tokio does for us under the hood ("I/O multiplexing"):
//!
//! 1. Put the socket in non-blocking mode and register it with epoll.
//! 2. Ask the state machine when its next timer fires (`poll_timeout`).
//! 3. `epoll_wait` until the socket is readable OR that timer expires.
//! 4. Read everything (`recvmmsg`), handle timers, send everything
//!    (`sendmmsg`), go to 2.
//!
//! One thread, one blocking call, any number of sockets and timers.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};
use weaklink::sys::{recv_raw, send_raw, BATCH};
use weaklink::{Config, Connection};

pub struct EpollLoop {
    epfd: i32,
    sock: UdpSocket,
    want_write: bool,
}

impl EpollLoop {
    pub fn new(sock: UdpSocket) -> io::Result<Self> {
        sock.set_nonblocking(true)?;
        let epfd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epfd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut ev = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: 0,
        };
        let r = unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, sock.as_raw_fd(), &mut ev) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(EpollLoop {
            epfd,
            sock,
            want_write: false,
        })
    }

    fn set_write_interest(&mut self, on: bool) {
        if on == self.want_write {
            return;
        }
        self.want_write = on;
        let mut ev = libc::epoll_event {
            events: (libc::EPOLLIN | if on { libc::EPOLLOUT } else { 0 }) as u32,
            u64: 0,
        };
        unsafe {
            libc::epoll_ctl(
                self.epfd,
                libc::EPOLL_CTL_MOD,
                self.sock.as_raw_fd(),
                &mut ev,
            )
        };
    }

    /// Run until `app` returns true. `conn` is None on the server side
    /// until the first Initial packet arrives.
    pub fn run(
        &mut self,
        mut conn: Option<Connection>,
        cfg: &Config,
        mut app: impl FnMut(&mut Connection) -> bool,
    ) -> io::Result<Connection> {
        let fd = self.sock.as_raw_fd();
        let mut bufs: Vec<Vec<u8>> = (0..BATCH).map(|_| vec![0u8; 2048]).collect();
        let mut meta = Vec::with_capacity(BATCH);
        let mut out: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 4];
        loop {
            let now = Instant::now();
            if let Some(c) = conn.as_mut() {
                if c.poll_timeout().is_some_and(|t| t <= now) {
                    c.handle_timeout(now);
                }
                if app(c) {
                    return Ok(conn.unwrap());
                }
                if out.is_empty() {
                    while let Some(t) = c.poll_transmit(now) {
                        out.push((t.data, t.dest));
                        if out.len() >= 4 * BATCH {
                            break;
                        }
                    }
                }
            }
            // Send as much as the kernel accepts.
            while !out.is_empty() {
                match send_raw(fd, &out) {
                    Ok(n) => {
                        out.drain(..n.max(1));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        out.remove(0);
                    }
                }
            }
            self.set_write_interest(!out.is_empty());

            // Sleep until readable/writable or the next protocol timer.
            let timeout_ms = match conn.as_ref().and_then(|c| c.poll_timeout()) {
                _ if !out.is_empty() => 10,
                Some(t) => t
                    .saturating_duration_since(Instant::now())
                    .as_micros()
                    .div_ceil(1000)
                    .min(1000) as i32,
                None => 1000,
            };
            let n = unsafe { libc::epoll_wait(self.epfd, events.as_mut_ptr(), 4, timeout_ms) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
            // Drain the socket.
            while recv_raw(fd, &mut bufs, &mut meta).is_ok() {
                let now = Instant::now();
                for (i, &(len, from)) in meta.iter().enumerate() {
                    let d = &bufs[i][..len];
                    match conn.as_mut() {
                        Some(c) => c.handle_datagram(now, from, d),
                        None => conn = Connection::new_server(from, now, cfg.clone(), d),
                    }
                }
                if meta.len() < BATCH {
                    break;
                }
            }
        }
    }
}

/// Loopback throughput with one epoll thread per side.
pub fn loopback(cfg: Config, secs: u64) -> io::Result<(f64, weaklink::Stats)> {
    let srv_sock = UdpSocket::bind("127.0.0.1:0")?;
    let srv_addr = srv_sock.local_addr()?;
    let scfg = cfg.clone();
    let server = std::thread::spawn(move || -> io::Result<()> {
        let mut lp = EpollLoop::new(srv_sock)?;
        let mut buf = vec![0u8; 1 << 20];
        lp.run(None, &scfg, |c| {
            while let weaklink::ReadResult::Data(_) = c.read(&mut buf) {}
            c.is_drained() || c.close_reason().is_some()
        })?;
        Ok(())
    });

    let sock = UdpSocket::bind("127.0.0.1:0")?;
    let mut lp = EpollLoop::new(sock)?;
    let t0 = Instant::now();
    let deadline = t0 + Duration::from_secs(secs);
    let chunk = vec![0u8; 64 * 1024];
    let mut written = 0u64;
    let mut finished = false;
    let mut done_at = None;
    let client = Connection::new_client(
        u64::from_ne_bytes(*b"epoll-lp"),
        srv_addr,
        Instant::now(),
        cfg.clone(),
    );
    let mut c = lp.run(Some(client), &cfg, |c| {
        if !c.is_established() {
            return false;
        }
        if !finished {
            if Instant::now() < deadline {
                loop {
                    let n = c.write(&chunk);
                    written += n as u64;
                    if n < chunk.len() {
                        break;
                    }
                }
            } else {
                c.finish();
                finished = true;
            }
        }
        if finished && c.send_complete() {
            done_at = Some(Instant::now());
            return true;
        }
        c.close_reason().is_some()
    })?;
    let secs = done_at
        .unwrap_or_else(Instant::now)
        .duration_since(t0)
        .as_secs_f64();
    c.close(Instant::now(), 0);
    lp.run(Some(c), &cfg, |c| c.is_drained())
        .map(|c| (written as f64 * 8.0 / secs / 1e6, c.stats()))
        .inspect(|_| {
            let _ = server.join();
        })
}
