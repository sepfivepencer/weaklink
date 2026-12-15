//! Tokio driver: runs [`Connection`] state machines on a real UDP socket.
//!
//! One background task per socket owns the receive loop and all timers:
//!
//! ```text
//!            +-------------------- driver task --------------------+
//!  socket -> | recv_from -> route by connection id -> handle_datagram|
//!            | timers    -> handle_timeout                         |
//!            | poll_transmit -> send_to                            |
//!            +-----------------------------------------------------+
//!                 ^ wake (Notify)            | notify_waiters
//!                 |                          v
//!            application: WlStream::write_all / read / finish
//! ```
//!
//! Routing by *connection id* rather than by source address is what will
//! let a connection survive a Wi-Fi -> 4G switch in Stage 3.

use crate::conn::{CloseReason, Config, Connection, ReadResult, Stats};
use crate::packet::{Header, MAX_DATAGRAM};
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Notify};

struct ConnShared {
    conn: Mutex<Connection>,
    /// Fired by the driver whenever the connection state may have changed.
    changed: Notify,
}

struct EndpointShared {
    /// Swappable so a client can move to a new local address (migration).
    socket: Mutex<Arc<UdpSocket>>,
    conns: Mutex<HashMap<u64, Arc<ConnShared>>>,
    /// Fired by the application after writes/reads so the driver re-polls.
    wake: Notify,
    /// Server: still accepting new connections?
    accepting: AtomicBool,
    cfg: Config,
}

/// A WeakLink connection: a reliable, ordered, bidirectional byte stream.
pub struct WlStream {
    ep: Arc<EndpointShared>,
    cs: Arc<ConnShared>,
}

/// Accepts incoming WeakLink connections on a UDP port.
pub struct WlListener {
    ep: Arc<EndpointShared>,
    incoming: mpsc::Receiver<Arc<ConnShared>>,
}

fn random_conn_id() -> u64 {
    // std's RandomState is seeded from the OS. Good enough to tell
    // connections apart; Stage 4 replaces this with a CSPRNG and crypto.
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(Instant::now().elapsed().as_nanos());
    h.finish()
}

impl WlStream {
    /// Connect to a WeakLink server. Resolves once the handshake finished.
    pub async fn connect(addr: SocketAddr) -> io::Result<WlStream> {
        Self::connect_with(addr, Config::default()).await
    }

    pub async fn connect_with(addr: SocketAddr, cfg: Config) -> io::Result<WlStream> {
        let bind: SocketAddr = if addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let socket = UdpSocket::bind(bind).await?;
        let ep = Arc::new(EndpointShared {
            socket: Mutex::new(Arc::new(socket)),
            conns: Mutex::new(HashMap::new()),
            wake: Notify::new(),
            accepting: AtomicBool::new(false),
            cfg: cfg.clone(),
        });
        let id = random_conn_id();
        let cs = Arc::new(ConnShared {
            conn: Mutex::new(Connection::new_client(id, addr, Instant::now(), cfg)),
            changed: Notify::new(),
        });
        ep.conns.lock().unwrap().insert(id, cs.clone());
        tokio::spawn(drive(ep.clone(), None));
        let s = WlStream { ep, cs };
        s.wait(|c| c.is_established() || c.close_reason().is_some())
            .await;
        let reason = s.cs.conn.lock().unwrap().close_reason();
        match reason {
            None => Ok(s),
            Some(r) => Err(close_error(r)),
        }
    }

    /// Wait until `ready(conn)` is true. Uses the "register, then check"
    /// pattern so a notification between check and await is never lost.
    async fn wait(&self, mut ready: impl FnMut(&Connection) -> bool) {
        loop {
            let notified = self.cs.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let done = ready(&self.cs.conn.lock().unwrap());
            if done {
                return;
            }
            notified.await;
        }
    }

    /// Write all of `data`, waiting for send-buffer space as needed.
    pub async fn write_all(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            // Register for wake-ups *before* trying, so an ACK that frees
            // buffer space between the try and the await is not missed.
            let notified = self.cs.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let (n, closed) = {
                let mut c = self.cs.conn.lock().unwrap();
                (c.write(data), c.close_reason())
            };
            if let Some(r) = closed {
                return Err(close_error(r));
            }
            if n > 0 {
                data = &data[n..];
                self.ep.wake.notify_one();
            } else {
                notified.await; // buffer full: wait for ACKs
            }
        }
        Ok(())
    }

    /// Read some bytes. `Ok(0)` means the peer finished sending.
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let notified = self.cs.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let r = self.cs.conn.lock().unwrap().read(buf);
            match r {
                ReadResult::Data(n) => {
                    self.ep.wake.notify_one(); // may need to send MAX_DATA
                    return Ok(n);
                }
                ReadResult::Fin => return Ok(0),
                ReadResult::Closed(r) => return Err(close_error(r)),
                ReadResult::Blocked => notified.await,
            }
        }
    }

    /// Send FIN and wait until the peer acknowledged every byte.
    pub async fn finish(&mut self) -> io::Result<()> {
        self.cs.conn.lock().unwrap().finish();
        self.ep.wake.notify_one();
        self.wait(|c| c.send_complete() || c.close_reason().is_some())
            .await;
        let c = self.cs.conn.lock().unwrap();
        if c.send_complete() {
            Ok(())
        } else {
            Err(close_error(c.close_reason().unwrap()))
        }
    }

    /// Close the connection and wait until the CLOSE has been sent.
    pub async fn close(&mut self) {
        self.cs.conn.lock().unwrap().close(Instant::now(), 0);
        self.ep.wake.notify_one();
        self.wait(|c| c.is_drained()).await;
    }

    /// Wait until the peer closes (or the connection times out).
    pub async fn closed(&self) -> CloseReason {
        self.wait(|c| c.close_reason().is_some()).await;
        self.cs.conn.lock().unwrap().close_reason().unwrap()
    }

    /// Move this connection to a fresh local UDP socket, as when a phone
    /// switches from Wi-Fi to 4G. The connection survives because the server
    /// finds us by connection ID, not by address. Client side only.
    pub async fn rebind(&mut self) -> io::Result<SocketAddr> {
        let old = self.ep.socket().local_addr()?;
        let bind: SocketAddr = if old.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let new = Arc::new(UdpSocket::bind(bind).await?);
        let addr = new.local_addr()?;
        *self.ep.socket.lock().unwrap() = new;
        self.cs.conn.lock().unwrap().on_local_rebind();
        self.ep.wake.notify_one();
        Ok(addr)
    }

    pub fn stats(&self) -> Stats {
        self.cs.conn.lock().unwrap().stats().clone()
    }

    pub fn rtt(&self) -> crate::rtt::RttEstimator {
        self.cs.conn.lock().unwrap().rtt().clone()
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.cs.conn.lock().unwrap().peer()
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.ep.socket().local_addr()
    }
}

impl Drop for WlStream {
    fn drop(&mut self) {
        if let Ok(mut c) = self.cs.conn.lock() {
            c.close(Instant::now(), 0);
        }
        self.ep.wake.notify_one();
    }
}

impl WlListener {
    pub async fn bind(addr: SocketAddr) -> io::Result<WlListener> {
        Self::bind_with(addr, Config::default()).await
    }

    pub async fn bind_with(addr: SocketAddr, cfg: Config) -> io::Result<WlListener> {
        let socket = UdpSocket::bind(addr).await?;
        let ep = Arc::new(EndpointShared {
            socket: Mutex::new(Arc::new(socket)),
            conns: Mutex::new(HashMap::new()),
            wake: Notify::new(),
            accepting: AtomicBool::new(true),
            cfg,
        });
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(drive(ep.clone(), Some(tx)));
        Ok(WlListener { ep, incoming: rx })
    }

    pub async fn accept(&mut self) -> io::Result<WlStream> {
        let cs = self
            .incoming
            .recv()
            .await
            .ok_or_else(|| io::Error::other("listener closed"))?;
        Ok(WlStream {
            ep: self.ep.clone(),
            cs,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.ep.socket().local_addr()
    }
}

impl Drop for WlListener {
    fn drop(&mut self) {
        self.ep.accepting.store(false, Ordering::Relaxed);
        self.ep.wake.notify_one();
    }
}

impl EndpointShared {
    fn socket(&self) -> Arc<UdpSocket> {
        self.socket.lock().unwrap().clone()
    }
}

fn close_error(r: CloseReason) -> io::Error {
    match r {
        CloseReason::TimedOut => io::Error::new(io::ErrorKind::TimedOut, "weaklink: idle timeout"),
        CloseReason::Local => io::Error::new(io::ErrorKind::NotConnected, "weaklink: closed"),
        CloseReason::Remote(c) => io::Error::new(
            io::ErrorKind::ConnectionReset,
            format!("weaklink: closed by peer (code {c})"),
        ),
        CloseReason::ProtocolError(e) => {
            io::Error::new(io::ErrorKind::InvalidData, format!("weaklink: {e}"))
        }
    }
}

async fn drive(ep: Arc<EndpointShared>, incoming: Option<mpsc::Sender<Arc<ConnShared>>>) {
    let mut bufs: Vec<Vec<u8>> = (0..crate::sys::BATCH).map(|_| vec![0u8; 2048]).collect();
    let mut meta = Vec::with_capacity(crate::sys::BATCH);
    let mut out: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
    loop {
        let socket = ep.socket();
        // 1. Timers + transmit for every connection.
        let now = Instant::now();
        let mut earliest: Option<Instant> = None;
        let conns: Vec<(u64, Arc<ConnShared>)> = ep
            .conns
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        for (id, cs) in &conns {
            {
                let mut c = cs.conn.lock().unwrap();
                if c.poll_timeout().is_some_and(|t| t <= now) {
                    c.handle_timeout(now);
                }
                while let Some(t) = c.poll_transmit(now) {
                    out.push((t.data, t.dest));
                }
                if let Some(t) = c.poll_timeout() {
                    earliest = Some(earliest.map_or(t, |e| e.min(t)));
                }
                if c.is_drained() {
                    ep.conns.lock().unwrap().remove(id);
                }
            }
            cs.changed.notify_waiters();
        }
        // One sendmmsg per 32 packets instead of one sendto each.
        crate::sys::send_all(&socket, &out).await;
        out.clear();

        let empty = ep.conns.lock().unwrap().is_empty();
        if empty && !ep.accepting.load(Ordering::Relaxed) {
            return;
        }

        // 2. Wait for a datagram, a timer, or the application.
        let sleep = async {
            match earliest {
                Some(t) => tokio::time::sleep_until(t.into()).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            r = socket.readable() => {
                if r.is_err() {
                    continue;
                }
                // Drain what is queued, up to 32 datagrams per recvmmsg,
                // before going back to send ACKs and data.
                for _ in 0..8 {
                    match crate::sys::try_recv(&socket, &mut bufs, &mut meta) {
                        Ok(_) => {
                            for (i, &(n, from)) in meta.iter().enumerate() {
                                handle_incoming(&ep, &incoming, &bufs[i][..n], from);
                            }
                            if meta.len() < crate::sys::BATCH && crate::sys::batching_enabled() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
            _ = sleep => {}
            _ = ep.wake.notified() => {}
        }
    }
}

fn handle_incoming(
    ep: &EndpointShared,
    incoming: &Option<mpsc::Sender<Arc<ConnShared>>>,
    data: &[u8],
    from: SocketAddr,
) {
    let Some(id) = Header::peek_conn_id(data) else {
        return;
    };
    if data.len() > MAX_DATAGRAM {
        return;
    }
    let now = Instant::now();
    let existing = ep.conns.lock().unwrap().get(&id).cloned();
    if let Some(cs) = existing {
        cs.conn.lock().unwrap().handle_datagram(now, from, data);
        return;
    }
    let Some(tx) = incoming else { return };
    if !ep.accepting.load(Ordering::Relaxed) {
        return;
    }
    if let Some(conn) = Connection::new_server(from, now, ep.cfg.clone(), data) {
        let cs = Arc::new(ConnShared {
            conn: Mutex::new(conn),
            changed: Notify::new(),
        });
        if tx.try_send(cs.clone()).is_ok() {
            ep.conns.lock().unwrap().insert(id, cs);
        }
    }
}
