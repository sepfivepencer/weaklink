//! The connection state machine, written "sans-IO".
//!
//! `Connection` never touches a socket or a clock. The caller feeds it
//! datagrams (`handle_datagram`) and the current time, and asks it what to
//! send (`poll_transmit`) and when to wake it up next (`poll_timeout`).
//!
//! Why? Because then the *same* code can run on a real tokio socket and in
//! a deterministic simulator with a fake clock (see `tests/sim.rs`), where a
//! 10%-loss run is reproducible bit-for-bit from a seed. quinn and many
//! other QUIC stacks are built this way.

use crate::cc::{self, CcAlgo, CongestionController, LossClassifier, RateSample};
use crate::crypto::{self, CryptoState};
use crate::fec::{self, FecDecoder, FecEncoder};
use crate::packet::{AckFrame, DecodeError, Frame, Frames, Header, PacketType, MAX_DATAGRAM};
use crate::rangeset::RangeSet;
use crate::rtt::RttEstimator;
use crate::stream::{RecvStream, SendStream};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::ops::Range;
use std::time::{Duration, Instant};

/// Reordering threshold never grows past this many packets.
const MAX_REORDER_THRESHOLD: u64 = 64;

/// Upper bound for the probe timeout after backoff.
const MAX_PTO: Duration = Duration::from_secs(5);

/// Forward error correction mode (Stage 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FecMode {
    Off,
    /// k = 16, m chosen from the loss rate the receiver reports.
    Adaptive,
    /// Always k data + m repair packets per block.
    Fixed {
        k: usize,
        m: usize,
    },
}

impl std::str::FromStr for FecMode {
    type Err = String;
    /// `off`, `adaptive`, or `K,M` such as `16,4`.
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "off" => Ok(FecMode::Off),
            "adaptive" => Ok(FecMode::Adaptive),
            km => {
                let bad = || format!("expected off, adaptive or K,M, got {km:?}");
                let (k, m) = km.split_once(',').ok_or_else(bad)?;
                let k: usize = k.trim().parse().map_err(|_| bad())?;
                let m: usize = m.trim().parse().map_err(|_| bad())?;
                if k == 0 || k > crate::fec::MAX_K || m == 0 || m > k {
                    return Err(format!("need 1 <= M <= K <= {}", crate::fec::MAX_K));
                }
                Ok(FecMode::Fixed { k, m })
            }
        }
    }
}

/// Tunables. The defaults are deliberately simple for Stage 1.
#[derive(Debug, Clone)]
pub struct Config {
    /// Congestion control algorithm.
    pub cc: CcAlgo,
    /// Reno/CUBIC: back off only a little when a loss looks random.
    pub loss_tolerant: bool,
    /// Spread packets out over the RTT instead of sending bursts.
    pub pacing: bool,
    /// Forward error correction.
    pub fec: FecMode,
    /// Server: its Noise static private key. `None` = no encryption.
    pub server_private_key: Option<[u8; 32]>,
    /// Client: the server's pinned public key. `None` = no encryption.
    pub server_public_key: Option<[u8; 32]>,
    /// Flow-control window: how many bytes we let the peer send beyond
    /// what our application has read.
    pub recv_window: u64,
    /// Bytes the application may queue before `write` blocks.
    pub send_buffer: usize,
    /// Longest we will sit on an ACK hoping to bundle it.
    pub max_ack_delay: Duration,
    /// ACK at least every N ack-eliciting packets.
    pub ack_every: u32,
    /// Declare a packet lost when a packet this many numbers later is acked
    /// (TCP's "3 duplicate ACKs", RFC 9002 kPacketThreshold).
    pub packet_threshold: u64,
    /// Give up if nothing arrives for this long.
    pub idle_timeout: Duration,
    /// Send a PING after `idle_timeout / 3` of silence, so a quiet but
    /// healthy connection is not timed out (and NAT bindings stay open).
    pub keep_alive: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            cc: CcAlgo::Bbr,
            loss_tolerant: true,
            pacing: true,
            fec: FecMode::Adaptive,
            server_private_key: None,
            server_public_key: None,
            recv_window: 4 << 20,
            send_buffer: 4 << 20,
            max_ack_delay: Duration::from_millis(5),
            ack_every: 2,
            packet_threshold: 3,
            idle_timeout: Duration::from_secs(15),
            keep_alive: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// We called `close`.
    Local,
    /// The peer sent CLOSE with this code.
    Remote(u64),
    /// Nothing heard from the peer for `idle_timeout`.
    TimedOut,
    /// The peer broke the protocol.
    ProtocolError(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Handshaking,
    Established,
    /// We sent CLOSE; answer stray packets with CLOSE until the deadline.
    Closing {
        until: Instant,
    },
    Closed,
}

/// Counters that make the protocol visible. Printed by `wl-send`.
#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub packets_sent: u64,
    pub packets_received: u64,
    pub packets_lost: u64,
    pub bytes_sent: u64,
    pub stream_bytes_retransmitted: u64,
    pub pto_count: u64,
    pub acks_sent: u64,
    /// Losses that started a recovery period (window reduction).
    pub congestion_events: u64,
    /// ...of which the classifier called random.
    pub random_loss_events: u64,
    /// Packets declared lost that later turned out to have arrived.
    pub spurious_losses: u64,
    /// Current congestion window, bytes.
    pub cwnd: u64,
    /// Current reordering threshold (packets).
    pub reorder_threshold: u64,
    /// FEC repair packets we sent.
    pub fec_repair_sent: u64,
    /// Lost packets we rebuilt from repair packets (no retransmission needed).
    pub fec_recovered: u64,
    /// Raw loss rate the peer reports seeing on our packets (0..1).
    pub peer_loss: f64,
    /// Current repair packets per block (0 = FEC idle).
    pub fec_m: u64,
    /// Times the peer's address changed and was validated.
    pub migrations: u64,
}

/// A datagram to send, and where to.
#[derive(Debug)]
pub struct Transmit {
    pub dest: SocketAddr,
    pub data: Vec<u8>,
}

/// A new peer address we are validating (connection migration).
#[derive(Debug, Clone)]
struct PendingPath {
    addr: SocketAddr,
    token: [u8; 8],
    last_sent: Option<Instant>,
    tries: u32,
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS random number generator");
    b
}

/// What we remember about each packet until it is acked or lost.
#[derive(Debug, Clone)]
struct SentPacket {
    time_sent: Instant,
    size: usize,
    ack_eliciting: bool,
    stream: Option<(Range<u64>, bool)>,
    hello: bool,
    max_data: bool,
    // --- delivery-rate sampling (for BBR) ---
    /// Total bytes delivered when this packet was sent.
    delivered: u64,
    /// When `delivered` was last updated, as of sending.
    delivered_time: Instant,
    /// Send time of the newest acked packet when this one was sent.
    first_sent_time: Instant,
    app_limited: bool,
}

pub enum ReadResult {
    Data(usize),
    /// No data right now; wait.
    Blocked,
    /// The peer finished its side of the stream.
    Fin,
    Closed(CloseReason),
}

pub struct Connection {
    side: Side,
    state: State,
    close_reason: Option<CloseReason>,
    conn_id: u64,
    peer: SocketAddr,
    cfg: Config,

    // ---- sending / recovery (RFC 9002 §6) ----
    next_pn: u64,
    sent: BTreeMap<u64, SentPacket>,
    largest_acked: Option<u64>,
    bytes_in_flight: usize,
    time_of_last_ack_eliciting: Option<Instant>,
    loss_time: Option<Instant>,
    pto_count: u32,
    probes_pending: u32,
    rtt: RttEstimator,
    cc: Box<dyn CongestionController>,
    classifier: LossClassifier,
    /// Losses of packets sent before this instant belong to the current
    /// recovery period and do not shrink the window again.
    recovery_start: Option<Instant>,
    delivered: u64,
    delivered_time: Instant,
    first_sent_time: Instant,
    app_limited_until: u64,
    /// Pacer: token bucket in bytes.
    pacer_tokens: f64,
    pacer_last: Instant,
    pacer_wakeup: Option<Instant>,
    /// Recently declared-lost packet numbers, to spot spurious losses.
    lost_recent: BTreeMap<u64, ()>,
    packet_threshold: u64,
    // ---- FEC ----
    fec_enc: FecEncoder,
    fec_dec: FecDecoder,
    repair_queue: std::collections::VecDeque<Vec<u8>>,
    /// Peer has sent us repair packets, so keep payloads for decoding.
    fec_seen: bool,
    /// Loss rate the peer reports (drives our redundancy).
    peer_loss: f64,
    // Receiver-side raw loss estimate, reported to the peer.
    loss_win_start: Option<u64>,
    loss_win_rx: u64,
    loss_win_top: u64,
    loss_ewma: Option<f64>,
    loss_report_pending: bool,
    send: SendStream,
    pending_path: Option<PendingPath>,
    path_responses: std::collections::VecDeque<(SocketAddr, [u8; 8])>,
    /// Destination override for the datagram being built.
    transmit_dest: Option<SocketAddr>,
    need_hello: bool,
    /// Encryption state (None = plaintext).
    crypto: Option<CryptoState>,
    /// Our handshake packet payload, built once and resent byte-for-byte
    /// (a Noise message cannot be regenerated).
    hello_blob: Option<Vec<u8>>,
    /// The peer acknowledged a packet carrying our HELLO.
    hello_acked: bool,
    peer_max_data: u64,
    close_pending: Option<u64>,

    // ---- receiving / ACK generation ----
    recv_pns: RangeSet,
    largest_recv: Option<(u64, Instant)>,
    unacked_eliciting: u32,
    ack_deadline: Option<Instant>,
    ack_now: bool,
    recv: RecvStream,
    local_max_data: u64,
    max_data_pending: bool,

    last_rx: Instant,
    last_keep_alive: Option<Instant>,
    stats: Stats,
}

impl Connection {
    /// The client moved to a new local address (e.g. a new socket after a
    /// Wi-Fi -> 4G switch). Nothing to do in the state machine itself: the
    /// server will see packets from the new address and validate it. We just
    /// make sure something goes out soon so it notices.
    pub fn on_local_rebind(&mut self) {
        if self.is_established() {
            self.probes_pending = self.probes_pending.max(1);
        }
    }

    pub fn new_client(conn_id: u64, peer: SocketAddr, now: Instant, cfg: Config) -> Self {
        let mut c = Self::new(Side::Client, conn_id, peer, now, cfg);
        c.need_hello = true;
        c
    }

    /// Create the server side from the client's first datagram.
    pub fn new_server(peer: SocketAddr, now: Instant, cfg: Config, first: &[u8]) -> Option<Self> {
        let mut b = first;
        let hdr = Header::decode(&mut b).ok()?;
        if hdr.ty != PacketType::Initial {
            return None;
        }
        let mut c = Self::new(Side::Server, hdr.conn_id, peer, now, cfg);
        c.handle_datagram(now, peer, first);
        (c.state == State::Established).then_some(c)
    }

    fn new(side: Side, conn_id: u64, peer: SocketAddr, now: Instant, cfg: Config) -> Self {
        Connection {
            side,
            state: State::Handshaking,
            close_reason: None,
            conn_id,
            peer,
            next_pn: 0,
            sent: BTreeMap::new(),
            largest_acked: None,
            bytes_in_flight: 0,
            time_of_last_ack_eliciting: None,
            loss_time: None,
            pto_count: 0,
            probes_pending: 0,
            rtt: RttEstimator::default(),
            cc: cc::new_controller(cfg.cc, cfg.loss_tolerant),
            classifier: LossClassifier::default(),
            recovery_start: None,
            delivered: 0,
            delivered_time: now,
            first_sent_time: now,
            app_limited_until: 0,
            pacer_tokens: (10 * MAX_DATAGRAM) as f64,
            pacer_last: now,
            pacer_wakeup: None,
            lost_recent: BTreeMap::new(),
            packet_threshold: cfg.packet_threshold,
            fec_enc: FecEncoder::default(),
            fec_dec: FecDecoder::default(),
            repair_queue: Default::default(),
            fec_seen: false,
            peer_loss: 0.0,
            loss_win_start: None,
            loss_win_rx: 0,
            loss_win_top: 0,
            loss_ewma: None,
            loss_report_pending: false,
            send: SendStream::new(cfg.send_buffer),
            pending_path: None,
            path_responses: Default::default(),
            transmit_dest: None,
            need_hello: false,
            crypto: match side {
                Side::Client => cfg.server_public_key.as_ref().map(crypto::client),
                Side::Server => cfg.server_private_key.as_ref().map(crypto::server),
            },
            hello_blob: None,
            hello_acked: false,
            peer_max_data: 0,
            close_pending: None,
            recv_pns: RangeSet::new(),
            largest_recv: None,
            unacked_eliciting: 0,
            ack_deadline: None,
            ack_now: false,
            recv: RecvStream::default(),
            local_max_data: cfg.recv_window,
            max_data_pending: false,
            last_rx: now,
            last_keep_alive: None,
            stats: Stats::default(),
            cfg,
        }
    }

    // ------------------------------------------------------------------
    // Application API
    // ------------------------------------------------------------------

    pub fn conn_id(&self) -> u64 {
        self.conn_id
    }
    pub fn side(&self) -> Side {
        self.side
    }
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }
    pub fn stats(&self) -> Stats {
        let mut s = self.stats.clone();
        s.cwnd = self.cc.window() as u64;
        s.reorder_threshold = self.packet_threshold;
        s.peer_loss = self.peer_loss;
        s.fec_m = self.fec_params().1 as u64;
        s
    }

    /// (k, m) for the next FEC block.
    fn fec_params(&self) -> (usize, usize) {
        match self.cfg.fec {
            FecMode::Off => (0, 0),
            FecMode::Fixed { k, m } => (k.clamp(1, fec::MAX_K), m.min(fec::MAX_K)),
            FecMode::Adaptive => {
                // BBR ignores random loss, so on a short path a plain
                // retransmission is cheaper than 2p of extra bandwidth.
                // FEC still pays off when (a) the controller is loss-based
                // (a repaired loss never shrinks its window) or (b) the RTT
                // is long, because then every hole blocks the receiver's
                // in-order delivery for a whole round trip.
                let useful =
                    self.cfg.cc != CcAlgo::Bbr || self.rtt.smoothed() >= Duration::from_millis(100);
                let m = if useful {
                    fec::adaptive_m(fec::MAX_K, self.peer_loss)
                } else {
                    0
                };
                (fec::MAX_K, m)
            }
        }
    }

    pub fn cc_name(&self) -> &'static str {
        self.cc.name()
    }
    pub fn rtt(&self) -> &RttEstimator {
        &self.rtt
    }
    pub fn is_established(&self) -> bool {
        self.state == State::Established
    }
    /// Fully closed: nothing left to send, the endpoint can forget us.
    pub fn is_drained(&self) -> bool {
        self.state == State::Closed
    }
    pub fn close_reason(&self) -> Option<CloseReason> {
        self.close_reason
    }

    /// Queue bytes for sending. Returns how many were accepted.
    pub fn write(&mut self, data: &[u8]) -> usize {
        if self.close_reason.is_some() {
            return 0;
        }
        self.send.write(data)
    }

    /// No more writes: send a FIN after the last byte.
    pub fn finish(&mut self) {
        self.send.finish();
    }

    /// All our bytes and our FIN are acknowledged by the peer.
    pub fn send_complete(&self) -> bool {
        self.send.is_complete()
    }

    pub fn read(&mut self, out: &mut [u8]) -> ReadResult {
        let n = self.recv.read(out);
        if n > 0 {
            // Slide the flow-control window. Only announce it when a
            // quarter of the window has been used, to avoid one MAX_DATA
            // per read.
            let new_max = self.recv.read_offset() + self.cfg.recv_window;
            if new_max - self.local_max_data >= self.cfg.recv_window / 4 {
                self.local_max_data = new_max;
                self.max_data_pending = true;
            }
            return ReadResult::Data(n);
        }
        if self.recv.is_finished() {
            ReadResult::Fin
        } else if let Some(r) = self.close_reason {
            ReadResult::Closed(r)
        } else {
            ReadResult::Blocked
        }
    }

    /// Close the connection, telling the peer with `code`.
    pub fn close(&mut self, now: Instant, code: u64) {
        if self.close_reason.is_none() {
            self.close_reason = Some(CloseReason::Local);
            self.close_pending = Some(code);
            self.state = State::Closing {
                until: now + self.rtt.pto_base(self.cfg.max_ack_delay) * 3,
            };
        }
    }

    fn fail(&mut self, now: Instant, reason: CloseReason) {
        if self.close_reason.is_none() {
            self.close(now, 1);
            self.close_reason = Some(reason);
        }
    }

    // ------------------------------------------------------------------
    // Receiving
    // ------------------------------------------------------------------

    pub fn handle_datagram(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        let mut buf = data;
        let Ok(hdr) = Header::decode(&mut buf) else {
            return;
        };
        if hdr.conn_id != self.conn_id {
            return;
        }
        match self.state {
            State::Closed => return,
            State::Closing { .. } => {
                // Peer did not get our CLOSE yet: send it again.
                self.close_pending.get_or_insert(0);
                return;
            }
            _ => {}
        }
        if self.recv_pns.contains(hdr.pn) {
            return; // duplicated by the network
        }
        self.stats.packets_received += 1;
        self.last_rx = now;
        if self.state == State::Handshaking && self.side == Side::Server {
            self.peer = from;
        }
        self.note_raw_rx(hdr.pn);

        let header_len = data.len() - buf.len();
        let opened;
        let payload: &[u8] = if hdr.ty == PacketType::Initial {
            if self.crypto.is_some() {
                self.handle_initial_crypto(now, from, hdr.pn, buf);
                return;
            }
            buf
        } else {
            match &self.crypto {
                None => buf,
                Some(c) => match c.open(hdr.pn, &data[..header_len], buf) {
                    Some(p) => {
                        opened = p;
                        &opened
                    }
                    // Forged, corrupted, or keys not ready yet: drop
                    // silently, as if the network had lost it.
                    None => return,
                },
            }
        };
        if hdr.ty == PacketType::Repair {
            self.fec_seen = true;
            self.record_pn(now, hdr.pn);
            if let Ok(rec) = self.fec_dec.on_repair(payload) {
                for (pn, p) in rec {
                    self.process_recovered(now, pn, &p);
                }
            }
            return;
        }
        if !self.process_payload(now, from, hdr.pn, payload) {
            return;
        }
        self.on_packet_from(from);
        if self.fec_seen {
            for (pn, p) in self.fec_dec.on_source(hdr.pn, payload) {
                self.process_recovered(now, pn, &p);
            }
        }
    }

    /// The HELLO frame we send, before any encryption.
    fn hello_frame(&self) -> Vec<u8> {
        let mut h = Vec::new();
        Frame::Hello {
            version: u64::from(crate::packet::VERSION),
            max_data: self.local_max_data,
        }
        .encode(&mut h);
        h
    }

    fn hello_blob(&mut self) -> Option<Vec<u8>> {
        if self.hello_blob.is_none() {
            let h = self.hello_frame();
            let blob = match self.crypto.as_mut() {
                None => h,
                // Client: first Noise message (-> e, es) carrying our HELLO.
                Some(c) => {
                    let msg = c.write_handshake(&h)?;
                    let mut b = Vec::new();
                    Frame::Handshake(&msg).encode(&mut b);
                    b
                }
            };
            self.hello_blob = Some(blob);
        }
        self.hello_blob.clone()
    }

    /// An Initial packet when encryption is on: one Noise handshake message.
    fn handle_initial_crypto(&mut self, now: Instant, from: SocketAddr, pn: u64, payload: &[u8]) {
        let transport = self.crypto.as_ref().is_some_and(|c| c.is_transport());
        if transport {
            // A retransmitted handshake message: the peer did not get our
            // answer. Resend the cached one (server) or ignore (client).
            self.record_pn(now, pn);
            if self.side == Side::Server && !self.hello_acked {
                self.need_hello = true;
            }
            return;
        }
        let Some(Ok(Frame::Handshake(msg))) = Frames::new(payload).next() else {
            return;
        };
        let Some(inner) = self.crypto.as_mut().unwrap().read_handshake(msg) else {
            return; // wrong key or garbage
        };
        if self.side == Side::Server {
            // Answer (<- e, ee) right away; this completes the handshake.
            let h = self.hello_frame();
            let Some(msg2) = self.crypto.as_mut().unwrap().write_handshake(&h) else {
                return;
            };
            let mut b = Vec::new();
            Frame::Handshake(&msg2).encode(&mut b);
            self.hello_blob = Some(b);
        }
        if !self.crypto.as_mut().unwrap().finish() {
            return;
        }
        self.process_payload(now, from, pn, &inner);
    }

    /// A valid packet arrived from `from`. If that is not the address we
    /// send to, the peer may have moved (Wi-Fi -> 4G, or a NAT rebinding).
    ///
    /// We do not switch right away: anyone can spoof a source address, and
    /// blindly following it would let an attacker redirect our traffic at
    /// a victim. Instead we send a PATH_CHALLENGE with 8 random bytes to the
    /// new address and switch only when the matching PATH_RESPONSE comes
    /// back (RFC 9000 §9).
    fn on_packet_from(&mut self, from: SocketAddr) {
        if from == self.peer || self.state != State::Established {
            return;
        }
        if self.pending_path.as_ref().is_some_and(|p| p.addr == from) {
            return;
        }
        self.pending_path = Some(PendingPath {
            addr: from,
            token: random_bytes(),
            last_sent: None,
            tries: 0,
        });
    }

    fn on_path_response(&mut self, token: [u8; 8]) {
        let Some(p) = self.pending_path.as_ref() else {
            return;
        };
        if p.token != token {
            return;
        }
        let new = p.addr;
        self.pending_path = None;
        if new.ip() != self.peer.ip() {
            // A different network: its bandwidth and RTT have nothing to do
            // with the old one, so start congestion control afresh.
            // (Only the port changed = NAT rebinding: keep the state.)
            self.cc = cc::new_controller(self.cfg.cc, self.cfg.loss_tolerant);
            self.rtt = RttEstimator::default();
        }
        self.peer = new;
        self.stats.migrations += 1;
    }

    fn challenge_due(&self, now: Instant) -> Option<Instant> {
        let p = self.pending_path.as_ref()?;
        Some(match p.last_sent {
            None => now,
            Some(t) => t + self.rtt.pto_base(self.cfg.max_ack_delay),
        })
    }

    /// A packet rebuilt by FEC: handle it exactly as if it had arrived.
    fn process_recovered(&mut self, now: Instant, pn: u64, payload: &[u8]) {
        if self.recv_pns.contains(pn) || self.state == State::Closed {
            return;
        }
        self.stats.fec_recovered += 1;
        let peer = self.peer;
        self.process_payload(now, peer, pn, payload);
    }

    /// Receiver-side loss estimate: per window of 128 packet numbers, how
    /// many actually came off the wire (before FEC repair)?
    fn note_raw_rx(&mut self, pn: u64) {
        let start = *self.loss_win_start.get_or_insert(pn);
        if pn < start {
            return;
        }
        self.loss_win_rx += 1;
        self.loss_win_top = self.loss_win_top.max(pn);
        let span = self.loss_win_top - start + 1;
        if span >= 128 {
            let sample = (1.0 - self.loss_win_rx as f64 / span as f64).clamp(0.0, 1.0);
            self.loss_ewma = Some(match self.loss_ewma {
                None => sample,
                Some(e) => 0.75 * e + 0.25 * sample,
            });
            self.loss_win_start = Some(self.loss_win_top + 1);
            self.loss_win_rx = 0;
            self.loss_report_pending = true;
        }
    }

    fn record_pn(&mut self, now: Instant, pn: u64) -> bool {
        let in_order = match self.largest_recv {
            None => true,
            Some((l, _)) => pn == l + 1,
        };
        self.recv_pns.insert(pn..pn + 1);
        self.recv_pns.keep_highest(32);
        if self.largest_recv.is_none_or(|(l, _)| pn > l) {
            self.largest_recv = Some((pn, now));
        }
        in_order
    }

    /// Process the frames of one packet. Returns false if the packet was
    /// malformed or ended the connection.
    fn process_payload(&mut self, now: Instant, from: SocketAddr, pn: u64, payload: &[u8]) -> bool {
        // Parse every frame first so a malformed packet changes nothing.
        let frames: Result<Vec<Frame>, DecodeError> = Frames::new(payload).collect();
        let Ok(frames) = frames else {
            return false;
        };
        let in_order = self.record_pn(now, pn);

        let mut eliciting = false;
        for f in frames {
            eliciting |= f.is_ack_eliciting();
            match f {
                Frame::Padding | Frame::Ping => {}
                // Only meaningful inside an Initial packet with encryption
                // on (handled before we get here); a plaintext peer ignores it.
                Frame::Handshake(_) => {}
                Frame::Hello { version, max_data } => {
                    if version != u64::from(crate::packet::VERSION) {
                        self.fail(now, CloseReason::ProtocolError("version"));
                        return false;
                    }
                    self.peer_max_data = self.peer_max_data.max(max_data);
                    match self.side {
                        // Server: (re)answer every client hello; the
                        // previous answer may have been lost.
                        Side::Server => self.need_hello = true,
                        Side::Client => {
                            // The server's HELLO proves it got ours.
                            self.need_hello = false;
                            self.hello_acked = true;
                        }
                    }
                    if self.state == State::Handshaking {
                        self.state = State::Established;
                    }
                }
                Frame::Ack(ack) => self.on_ack(now, &ack),
                Frame::MaxData(m) => self.peer_max_data = self.peer_max_data.max(m),
                Frame::LossReport(permille) => self.peer_loss = permille as f64 / 1000.0,
                Frame::PathChallenge(token) => {
                    // Answer on the path the challenge came from.
                    if self.path_responses.len() < 8 {
                        self.path_responses.push_back((from, token));
                    }
                }
                Frame::PathResponse(token) => self.on_path_response(token),
                Frame::Stream { offset, fin, data } => {
                    let end = offset + data.len() as u64;
                    if end > self.local_max_data {
                        self.fail(now, CloseReason::ProtocolError("flow control"));
                        return false;
                    }
                    if self.recv.insert(offset, data, fin).is_err() {
                        self.fail(now, CloseReason::ProtocolError("final size"));
                        return false;
                    }
                }
                Frame::Close { code } => {
                    self.close_reason.get_or_insert(CloseReason::Remote(code));
                    self.state = State::Closed;
                    return false;
                }
            }
        }
        if eliciting {
            self.unacked_eliciting += 1;
            if !in_order || self.unacked_eliciting >= self.cfg.ack_every {
                // Out of order means a gap or reordering: tell the sender
                // right away so it can detect loss quickly (RFC 9000 §13.2.1).
                self.ack_now = true;
            } else if self.ack_deadline.is_none() {
                self.ack_deadline = Some(now + self.cfg.max_ack_delay);
            }
        }
        true
    }

    fn on_ack(&mut self, now: Instant, ack: &AckFrame) {
        let largest = ack.largest();
        if largest >= self.next_pn {
            self.fail(now, CloseReason::ProtocolError("ack of unsent packet"));
            return;
        }
        self.largest_acked = Some(self.largest_acked.map_or(largest, |l| l.max(largest)));

        let mut newly_acked = Vec::new();
        for &(lo, hi) in &ack.ranges {
            let pns: Vec<u64> = self.sent.range(lo..=hi).map(|(&pn, _)| pn).collect();
            for pn in pns {
                newly_acked.push((pn, self.sent.remove(&pn).unwrap()));
            }
            // Did the peer get a packet we already declared lost? Then the
            // network reordered, not dropped: be more patient next time
            // (RFC 9002 §6.1.1 lets the threshold adapt).
            let spurious: Vec<u64> = self.lost_recent.range(lo..=hi).map(|(&pn, _)| pn).collect();
            for pn in spurious {
                self.lost_recent.remove(&pn);
                self.stats.spurious_losses += 1;
                let gap = self.largest_acked.unwrap_or(pn).saturating_sub(pn) + 1;
                self.packet_threshold = self.packet_threshold.max(gap).min(MAX_REORDER_THRESHOLD);
            }
        }
        if newly_acked.is_empty() {
            return;
        }

        // RTT sample: only from the *largest* newly acked packet, and only
        // if it was ack-eliciting (otherwise the peer may have delayed the
        // ACK arbitrarily). Because packet numbers are never reused, we know
        // exactly which transmission this ACK is for: no Karn's algorithm.
        if let Some((pn, p)) = newly_acked.iter().max_by_key(|(pn, _)| *pn) {
            if *pn == largest && p.ack_eliciting {
                let sample = now.saturating_duration_since(p.time_sent);
                let delay = if self.is_established() {
                    Duration::from_micros(ack.ack_delay_us)
                } else {
                    Duration::ZERO
                };
                self.rtt.update(sample, delay, self.cfg.max_ack_delay);
            }
        }

        let mut acked_bytes = 0;
        let mut rate_sample: Option<RateSample> = None;
        let mut newest_sent: Option<Instant> = None;
        for (_, p) in &newly_acked {
            if !p.ack_eliciting {
                continue;
            }
            self.bytes_in_flight -= p.size;
            acked_bytes += p.size;
            self.delivered += p.size as u64;
            self.delivered_time = now;
            // Delivery rate = data delivered between this packet's send and
            // its ACK, over the longer of the send and ACK intervals
            // (draft-cheng-iccrg-delivery-rate-estimation).
            let send_elapsed = p.time_sent.saturating_duration_since(p.first_sent_time);
            let ack_elapsed = now.saturating_duration_since(p.delivered_time);
            let interval = send_elapsed.max(ack_elapsed).as_secs_f64();
            if interval > 0.0 && newest_sent.is_none_or(|t| p.time_sent >= t) {
                newest_sent = Some(p.time_sent);
                rate_sample = Some(RateSample {
                    delivery_rate: (self.delivered - p.delivered) as f64 / interval,
                    prior_delivered: p.delivered,
                    app_limited: p.app_limited,
                });
            }
        }
        if let Some(t) = newest_sent {
            self.first_sent_time = t;
        }
        if acked_bytes > 0 {
            self.cc
                .on_ack(now, acked_bytes, self.delivered, rate_sample, &self.rtt);
        }
        for (_, p) in newly_acked {
            if let Some((r, fin)) = p.stream {
                self.send.on_acked(r, fin);
            }
            if p.hello {
                self.hello_acked = true;
            }
        }
        self.detect_lost(now);
        self.pto_count = 0;
        self.probes_pending = 0;
    }

    /// RFC 9002 §6.1: a packet is lost if a *later* packet was acked and
    /// either (a) it is `packet_threshold` numbers behind, or (b) it was
    /// sent more than 9/8 RTT before now.
    fn detect_lost(&mut self, now: Instant) {
        let Some(largest_acked) = self.largest_acked else {
            return;
        };
        let loss_delay = self.rtt.loss_delay();
        // With FEC on, a missing packet may still be rebuilt when its
        // block's repair packets arrive, up to k + m packets later.
        let (k, m) = self.fec_params();
        let threshold = if m > 0 {
            self.packet_threshold.max((k + m + 2) as u64)
        } else {
            self.packet_threshold
        };
        self.loss_time = None;
        let mut lost = Vec::new();
        for (&pn, p) in self.sent.range(..largest_acked) {
            let too_old = now.saturating_duration_since(p.time_sent) >= loss_delay;
            let too_far = largest_acked >= pn + threshold;
            if too_old || too_far {
                lost.push(pn);
            } else {
                let t = p.time_sent + loss_delay;
                self.loss_time = Some(self.loss_time.map_or(t, |l| l.min(t)));
            }
        }
        let mut newest_lost: Option<Instant> = None;
        for pn in lost {
            let p = self.sent.remove(&pn).unwrap();
            if p.ack_eliciting {
                newest_lost = Some(newest_lost.map_or(p.time_sent, |t| t.max(p.time_sent)));
            }
            self.lost_recent.insert(pn, ());
            self.on_packet_lost(p);
        }
        while self.lost_recent.len() > 4096 {
            self.lost_recent.pop_first();
        }
        // One window reduction per round trip: losses of packets sent before
        // the current recovery period started are part of the same event.
        if let Some(t) = newest_lost {
            if self.recovery_start.is_none_or(|r| t > r) {
                self.recovery_start = Some(now);
                let random = self.classifier.is_random(self.cc.window(), &self.rtt);
                self.stats.congestion_events += 1;
                if random {
                    self.stats.random_loss_events += 1;
                }
                self.cc.on_congestion_event(now, random, &self.rtt);
            }
        }
    }

    fn on_packet_lost(&mut self, p: SentPacket) {
        self.stats.packets_lost += 1;
        if p.ack_eliciting {
            self.bytes_in_flight -= p.size;
        }
        if let Some((r, fin)) = p.stream {
            self.stats.stream_bytes_retransmitted += r.end - r.start;
            self.send.on_lost(r, fin);
        }
        // Keep sending HELLO until the peer has acknowledged one. Both
        // sides need this: if only the server's HELLO is lost, the client
        // has nothing left in flight and would otherwise wait forever.
        if p.hello && !self.hello_acked {
            self.need_hello = true;
        }
        if p.max_data {
            self.max_data_pending = true;
        }
    }

    // ------------------------------------------------------------------
    // Timers
    // ------------------------------------------------------------------

    fn pto_deadline(&self) -> Option<Instant> {
        if self.bytes_in_flight == 0 {
            return None;
        }
        let base = self.time_of_last_ack_eliciting?;
        // Back off by 1.5x per consecutive timeout instead of TCP/QUIC's 2x.
        // This is KCP's "fast mode" idea: on a lossy link a lost probe is
        // usually just bad luck, not a sign the network is drowning, so we
        // retry sooner. Capped so a long outage still probes regularly.
        let backoff = 1.5f64.powi(self.pto_count.min(20) as i32);
        let pto = self
            .rtt
            .pto_base(self.cfg.max_ack_delay)
            .mul_f64(backoff)
            .min(MAX_PTO);
        Some(base + pto)
    }

    /// Next keep-alive PING, if one is due: only when established and
    /// nothing is in flight (otherwise the PTO already provokes ACKs).
    fn keep_alive_deadline(&self) -> Option<Instant> {
        if !self.cfg.keep_alive || self.state != State::Established || self.bytes_in_flight > 0 {
            return None;
        }
        let since = match self.last_keep_alive {
            Some(t) => t.max(self.last_rx),
            None => self.last_rx,
        };
        Some(since + self.cfg.idle_timeout / 3)
    }

    /// When should the caller call `handle_timeout` next?
    pub fn poll_timeout(&self) -> Option<Instant> {
        match self.state {
            State::Closed => return None,
            State::Closing { until } => return Some(until),
            _ => {}
        }
        let idle = Some(self.last_rx + self.cfg.idle_timeout);
        let recovery = self.loss_time.or_else(|| self.pto_deadline());
        let challenge = self.pending_path.as_ref().map(|p| match p.last_sent {
            None => self.last_rx,
            Some(t) => t + self.rtt.pto_base(self.cfg.max_ack_delay),
        });
        [
            idle,
            self.keep_alive_deadline(),
            recovery,
            self.ack_deadline,
            self.pacer_wakeup,
            challenge,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        if let State::Closing { until } = self.state {
            if now >= until {
                self.state = State::Closed;
            }
            return;
        }
        if self.state == State::Closed {
            return;
        }
        if now >= self.last_rx + self.cfg.idle_timeout {
            self.close_reason.get_or_insert(CloseReason::TimedOut);
            self.state = State::Closed;
            return;
        }
        if self.keep_alive_deadline().is_some_and(|t| now >= t) {
            self.last_keep_alive = Some(now);
            self.probes_pending = self.probes_pending.max(1);
        }
        if self.loss_time.is_some_and(|t| now >= t) {
            self.detect_lost(now);
        } else if self.pto_deadline().is_some_and(|t| now >= t) {
            // Probe timeout: no ACK for a long time. Send up to two probe
            // packets (ignoring the window) to provoke an ACK, and double
            // the timeout (exponential backoff).
            self.pto_count += 1;
            self.stats.pto_count += 1;
            if self.pto_count == 3 {
                // Persistent congestion: no ACK for several timeouts.
                self.cc.on_persistent_congestion();
            }
            self.probes_pending = 2;
            if !self.hello_acked {
                self.need_hello = true;
            }
        }
        if self.ack_deadline.is_some_and(|t| now >= t) {
            self.ack_now = true;
        }
        if self.pacer_wakeup.is_some_and(|t| now >= t) {
            self.pacer_wakeup = None;
        }
    }

    /// Token-bucket pacer. Returns true if a full packet may go out now;
    /// otherwise arms `pacer_wakeup` for when it can.
    fn pacer_allows(&mut self, now: Instant) -> bool {
        if !self.cfg.pacing {
            return true;
        }
        let rate = self.cc.pacing_rate(&self.rtt).max(1.0);
        // Allow small bursts: timers only fire about once per millisecond.
        let cap = (rate * 0.002).max((10 * MAX_DATAGRAM) as f64);
        let dt = now.saturating_duration_since(self.pacer_last).as_secs_f64();
        self.pacer_tokens = (self.pacer_tokens + rate * dt).min(cap);
        self.pacer_last = now;
        if self.pacer_tokens >= MAX_DATAGRAM as f64 {
            return true;
        }
        let wait = (MAX_DATAGRAM as f64 - self.pacer_tokens) / rate;
        // At least 1 us, or float rounding could make us wake at `now` forever.
        let wait = Duration::from_secs_f64(wait).max(Duration::from_micros(1));
        self.pacer_wakeup = Some(now + wait);
        false
    }

    // ------------------------------------------------------------------
    // Sending
    // ------------------------------------------------------------------

    /// Build the next datagram to send, if any.
    pub fn poll_transmit(&mut self, now: Instant) -> Option<Transmit> {
        let peer = self.peer;
        let mut data = self.poll_transmit_inner(now)?;
        if let Some(c) = &self.crypto {
            let mut b = data.as_slice();
            let hdr = Header::decode(&mut b).expect("we built it");
            if hdr.ty != PacketType::Initial {
                let hl = data.len() - b.len();
                let mut sealed = Vec::with_capacity(data.len() + crypto::TAG_LEN);
                sealed.extend_from_slice(&data[..hl]);
                if !c.seal(hdr.pn, &data[..hl], &data[hl..], &mut sealed) {
                    // Keys not ready (should not happen): never send plaintext.
                    self.transmit_dest = None;
                    return None;
                }
                data = sealed;
            }
        }
        if let Some(dest) = self.transmit_dest.take() {
            return Some(Transmit { dest, data });
        }
        Some(Transmit { dest: peer, data })
    }

    fn poll_transmit_inner(&mut self, now: Instant) -> Option<Vec<u8>> {
        match self.state {
            State::Closed => return None,
            State::Closing { .. } => {
                let code = self.close_pending.take()?;
                return Some(self.build_close(now, code));
            }
            _ => {}
        }
        let established = self.state == State::Established;
        let (fec_k, fec_m) = self.fec_params();
        if established {
            // Path validation traffic goes to the address being tested.
            if let Some((addr, token)) = self.path_responses.pop_front() {
                self.transmit_dest = Some(addr);
                return Some(self.build_path_frame(Frame::PathResponse(token)));
            }
            if self.challenge_due(now).is_some_and(|t| t <= now) {
                let p = self.pending_path.as_mut().unwrap();
                p.tries += 1;
                if p.tries > 5 {
                    self.pending_path = None; // address never answered
                } else {
                    p.last_sent = Some(now);
                    let (addr, token) = (p.addr, p.token);
                    self.transmit_dest = Some(addr);
                    return Some(self.build_path_frame(Frame::PathChallenge(token)));
                }
            }
            // Repair packets go out right after the block they protect.
            if let Some(body) = self.repair_queue.pop_front() {
                return Some(self.build_repair(body));
            }
            // Tail protection: the stream ran dry with a partial block
            // buffered. Losing the last packets is the worst case (only a
            // timeout can detect it), so protect them now.
            if self.fec_enc.pending() > 0 && !self.send.has_pending() {
                let m = if self.cfg.fec == FecMode::Off {
                    0
                } else {
                    fec_m.max(1)
                };
                self.repair_queue.extend(self.fec_enc.flush(m));
                if let Some(body) = self.repair_queue.pop_front() {
                    return Some(self.build_repair(body));
                }
            }
        }
        let ack_pending = self.unacked_eliciting > 0 || self.ack_now;
        let send_ack = self.ack_now || (ack_pending && self.ack_deadline.is_some_and(|t| now >= t));

        let is_probe = self.probes_pending > 0;
        let window = self.cc.window();
        let window_open = self.bytes_in_flight + MAX_DATAGRAM <= window;

        if is_probe && established && !self.send.has_retransmit() {
            // Re-send the oldest outstanding data as the probe, if any.
            self.send.requeue_oldest(MAX_DATAGRAM);
        }
        let mut can_send_data = established && (window_open || is_probe) && self.send.has_pending();
        let mut has_data = can_send_data && self.send_would_produce();
        if has_data && !is_probe && !self.pacer_allows(now) {
            can_send_data = false;
            has_data = false;
        }
        if established && window_open && !self.send.has_pending() {
            // Nothing to send although the window is open: rate samples
            // taken now say more about the app than about the network.
            self.app_limited_until = self.delivered + self.bytes_in_flight as u64;
        }
        let send_max_data = established && self.max_data_pending;

        if !(send_ack || self.need_hello || has_data || send_max_data || is_probe) {
            return None;
        }

        if self.need_hello {
            self.need_hello = false;
            if let Some(blob) = self.hello_blob() {
                return Some(self.build_initial(now, blob));
            }
        }
        let pn = self.next_pn;
        self.next_pn += 1;
        let ty = PacketType::Data;
        let mut out = Vec::with_capacity(MAX_DATAGRAM);
        Header {
            ty,
            conn_id: self.conn_id,
            pn,
        }
        .encode(&mut out);
        let header_len = out.len();

        let mut sp = SentPacket {
            time_sent: now,
            size: 0,
            ack_eliciting: false,
            stream: None,
            hello: false,
            max_data: false,
            delivered: self.delivered,
            delivered_time: self.delivered_time,
            first_sent_time: self.first_sent_time,
            app_limited: self.delivered < self.app_limited_until,
        };

        // ACK: send one if owed, and piggyback one on every ack-eliciting
        // packet. ACKs are tiny, and if the peer's last ACK-only packet was
        // lost this is how it finally learns what we have.
        let will_elicit = has_data || send_max_data || is_probe;
        if (ack_pending || will_elicit) && !self.recv_pns.is_empty() {
            self.write_ack(now, &mut out);
        }
        if send_max_data {
            Frame::MaxData(self.local_max_data).encode(&mut out);
            self.max_data_pending = false;
            sp.max_data = true;
            sp.ack_eliciting = true;
        }
        if can_send_data {
            // Leave room for the STREAM frame header (worst case 1+8+2),
            // and for FEC metadata so a repair packet still fits.
            let reserve = if fec_m > 0 { fec::RESERVE } else { 0 };
            let room = MAX_DATAGRAM.saturating_sub(out.len() + 11 + reserve + crypto::TAG_LEN);
            if let Some((r, fin)) = self.send.next_chunk(room, self.peer_max_data) {
                // Write the frame header, then copy the bytes straight from
                // the send buffer into the packet: one copy, no temporary.
                Frame::encode_stream_header(r.start, (r.end - r.start) as usize, fin, &mut out);
                self.send.copy_range(&r, &mut out);
                sp.stream = Some((r, fin));
                sp.ack_eliciting = true;
            }
        }
        if is_probe && !sp.ack_eliciting {
            Frame::Ping.encode(&mut out);
            sp.ack_eliciting = true;
        }
        if is_probe {
            self.probes_pending -= 1;
        }

        if sp.stream.is_some() && fec_m > 0 {
            if self.fec_enc.add(pn, &out[header_len..]) >= fec_k {
                self.repair_queue.extend(self.fec_enc.flush(fec_m));
            }
        } else if fec_m == 0 && self.fec_enc.pending() > 0 {
            self.fec_enc.flush(0); // FEC switched off: drop the partial block
        }

        sp.size = out.len();
        self.stats.packets_sent += 1;
        self.stats.bytes_sent += out.len() as u64;
        if sp.ack_eliciting {
            if self.cfg.pacing {
                self.pacer_tokens -= sp.size as f64;
            }
            if self.bytes_in_flight == 0 {
                // Restarting after idle: rate samples start fresh.
                self.first_sent_time = now;
                self.delivered_time = now;
                sp.first_sent_time = now;
                sp.delivered_time = now;
            }
            self.bytes_in_flight += sp.size;
            self.time_of_last_ack_eliciting = Some(now);
            self.sent.insert(pn, sp);
        } else {
            // ACK-only packets are not tracked: nobody acks them,
            // and if one is lost the next ACK covers the same ranges.
        }
        Some(out)
    }

    /// Would `next_chunk` produce anything, given flow control?
    fn send_would_produce(&self) -> bool {
        self.send.has_retransmit()
            || self.send.next() < self.send.end().min(self.peer_max_data)
            || self.send.fin_unsent()
    }

    fn write_ack(&mut self, now: Instant, out: &mut Vec<u8>) {
        let ranges: Vec<(u64, u64)> = self
            .recv_pns
            .iter_rev()
            .take(32)
            .map(|r| (r.start, r.end - 1))
            .collect();
        let delay = self
            .largest_recv
            .map_or(Duration::ZERO, |(_, t)| now.saturating_duration_since(t));
        Frame::Ack(AckFrame {
            ack_delay_us: delay.as_micros() as u64,
            ranges,
        })
        .encode(out);
        if self.loss_report_pending {
            let permille = (self.loss_ewma.unwrap_or(0.0) * 1000.0).round() as u64;
            Frame::LossReport(permille).encode(out);
            self.loss_report_pending = false;
        }
        self.unacked_eliciting = 0;
        self.ack_deadline = None;
        self.ack_now = false;
        self.stats.acks_sent += 1;
    }

    /// The handshake packet: our cached HELLO / Noise message, nothing else.
    fn build_initial(&mut self, now: Instant, blob: Vec<u8>) -> Vec<u8> {
        let pn = self.next_pn;
        self.next_pn += 1;
        let mut out = Vec::with_capacity(64 + blob.len());
        Header {
            ty: PacketType::Initial,
            conn_id: self.conn_id,
            pn,
        }
        .encode(&mut out);
        out.extend_from_slice(&blob);
        self.stats.packets_sent += 1;
        self.stats.bytes_sent += out.len() as u64;
        self.bytes_in_flight += out.len();
        self.time_of_last_ack_eliciting = Some(now);
        self.sent.insert(
            pn,
            SentPacket {
                time_sent: now,
                size: out.len(),
                ack_eliciting: true,
                stream: None,
                hello: true,
                max_data: false,
                delivered: self.delivered,
                delivered_time: self.delivered_time,
                first_sent_time: self.first_sent_time,
                app_limited: true,
            },
        );
        out
    }

    fn build_path_frame(&mut self, f: Frame) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        let pn = self.next_pn;
        self.next_pn += 1;
        Header {
            ty: PacketType::Data,
            conn_id: self.conn_id,
            pn,
        }
        .encode(&mut out);
        f.encode(&mut out);
        self.stats.packets_sent += 1;
        self.stats.bytes_sent += out.len() as u64;
        out
    }

    fn build_repair(&mut self, body: Vec<u8>) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAX_DATAGRAM);
        let pn = self.next_pn;
        self.next_pn += 1;
        Header {
            ty: PacketType::Repair,
            conn_id: self.conn_id,
            pn,
        }
        .encode(&mut out);
        out.extend_from_slice(&body);
        debug_assert!(
            out.len() <= MAX_DATAGRAM,
            "repair packet {} bytes",
            out.len()
        );
        if self.cfg.pacing {
            self.pacer_tokens -= out.len() as f64;
        }
        self.stats.packets_sent += 1;
        self.stats.bytes_sent += out.len() as u64;
        self.stats.fec_repair_sent += 1;
        out
    }

    fn build_close(&mut self, now: Instant, code: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(32);
        let pn = self.next_pn;
        self.next_pn += 1;
        Header {
            ty: PacketType::Data,
            conn_id: self.conn_id,
            pn,
        }
        .encode(&mut out);
        // Carry a final ACK: if the peer is waiting for our ACK of its FIN,
        // this packet proves the FIN arrived before we closed.
        if !self.recv_pns.is_empty() {
            self.write_ack(now, &mut out);
        }
        Frame::Close { code }.encode(&mut out);
        self.stats.packets_sent += 1;
        out
    }

    /// Is there unread data or a FIN/close the application should see?
    pub fn readable(&self) -> bool {
        self.recv.has_data() || self.recv.is_finished() || self.close_reason.is_some()
    }

    /// Bytes currently in flight (for debugging / stats).
    pub fn bytes_in_flight(&self) -> usize {
        self.bytes_in_flight
    }
}
