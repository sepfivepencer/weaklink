//! Pluggable congestion control.
//!
//! Flow control protects the *receiver*. Congestion control protects the
//! *network*: it guesses how much data the path can hold and keeps about
//! that much in flight. Three classic answers:
//!
//! * [`Reno`]  – AIMD. Grow by one packet per RTT, halve on loss.
//! * [`Cubic`] – grow along a cubic curve centred on the last loss point,
//!   so it climbs back fast after a loss (Linux's default, RFC 9438).
//! * [`Bbr`]   – stop treating loss as the signal. Measure the bottleneck
//!   bandwidth and the minimum RTT, and send at exactly that rate
//!   (simplified BBRv1).
//!
//! Reno and CUBIC can also run "loss tolerant": a [`LossClassifier`] looks
//! at the RTT when a loss happens. A loss with no queue built up is probably
//! random (radio noise), not congestion, so the window is barely reduced.

use crate::rtt::RttEstimator;
use std::time::{Duration, Instant};

/// Maximum segment size we account in (bytes per full packet).
pub const MSS: usize = crate::packet::MAX_DATAGRAM;
const INITIAL_WINDOW: usize = 10 * MSS;
const MIN_WINDOW: usize = 2 * MSS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CcAlgo {
    Reno,
    Cubic,
    Bbr,
}

impl std::str::FromStr for CcAlgo {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "reno" => Ok(CcAlgo::Reno),
            "cubic" => Ok(CcAlgo::Cubic),
            "bbr" => Ok(CcAlgo::Bbr),
            o => Err(format!("unknown congestion control {o:?} (reno|cubic|bbr)")),
        }
    }
}

/// One delivery-rate measurement, taken when a packet is acknowledged.
#[derive(Debug, Clone, Copy)]
pub struct RateSample {
    /// Bytes/s delivered over the sampling interval.
    pub delivery_rate: f64,
    /// Total bytes delivered when the acked packet was sent.
    pub prior_delivered: u64,
    /// Was the sender short of data when the packet was sent?
    pub app_limited: bool,
}

/// What the connection tells a controller.
pub trait CongestionController: Send {
    fn name(&self) -> &'static str;
    /// Bytes acknowledged. `delivered` is the running total of all
    /// delivered bytes; `rs` is a rate sample if one could be taken.
    fn on_ack(
        &mut self,
        now: Instant,
        acked_bytes: usize,
        delivered: u64,
        rs: Option<RateSample>,
        rtt: &RttEstimator,
    );
    /// A loss that starts a new recovery period (at most once per RTT).
    /// `random` is the classifier's verdict.
    fn on_congestion_event(&mut self, now: Instant, random: bool, rtt: &RttEstimator);
    /// Many probe timeouts in a row: the path may be gone; start over.
    fn on_persistent_congestion(&mut self);
    /// Congestion window in bytes.
    fn window(&self) -> usize;
    /// Sending rate in bytes/s, if the controller wants to pace.
    fn pacing_rate(&self, rtt: &RttEstimator) -> f64 {
        // Default: spread one window over 4/5 of an RTT (1.25x), like Linux fq.
        1.25 * self.window() as f64 / rtt.smoothed().as_secs_f64().max(1e-4)
    }
    fn in_slow_start(&self) -> bool {
        false
    }
}

pub fn new_controller(algo: CcAlgo, loss_tolerant: bool) -> Box<dyn CongestionController> {
    match algo {
        CcAlgo::Reno => Box::new(Reno::new(loss_tolerant)),
        CcAlgo::Cubic => Box::new(Cubic::new(loss_tolerant)),
        CcAlgo::Bbr => Box::new(Bbr::new()),
    }
}

// ---------------------------------------------------------------------------
// Random-loss vs congestion-loss classifier
// ---------------------------------------------------------------------------

/// Veno-style classifier (Fu & Liew, 2003).
///
/// With window W and base RTT `min_rtt`, a sender that sees RTT `rtt` has
/// about `backlog = W * (1 - min_rtt / rtt)` bytes sitting in router queues
/// (that is Vegas' "expected minus actual rate, times base RTT"). If a loss
/// happens while the backlog is tiny, the queue cannot have overflowed, so
/// the loss was probably random.
#[derive(Debug, Clone)]
pub struct LossClassifier {
    /// Backlog (in packets) below which a loss is called random.
    pub threshold_pkts: f64,
}

impl Default for LossClassifier {
    fn default() -> Self {
        LossClassifier {
            threshold_pkts: 3.0,
        }
    }
}

impl LossClassifier {
    pub fn backlog_pkts(&self, window: usize, rtt: &RttEstimator) -> f64 {
        let cur = rtt.smoothed().as_secs_f64();
        if cur <= 0.0 {
            return 0.0;
        }
        let base = rtt.min().as_secs_f64();
        (window as f64 / MSS as f64) * (1.0 - base / cur).max(0.0)
    }

    pub fn is_random(&self, window: usize, rtt: &RttEstimator) -> bool {
        rtt.has_sample() && self.backlog_pkts(window, rtt) < self.threshold_pkts
    }
}

// ---------------------------------------------------------------------------
// Reno (RFC 5681 / RFC 9002 §7)
// ---------------------------------------------------------------------------

pub struct Reno {
    cwnd: usize,
    ssthresh: usize,
    /// Bytes acked since the last +1 MSS in congestion avoidance.
    acked_acc: usize,
    loss_tolerant: bool,
}

impl Reno {
    pub fn new(loss_tolerant: bool) -> Self {
        Reno {
            cwnd: INITIAL_WINDOW,
            ssthresh: usize::MAX,
            acked_acc: 0,
            loss_tolerant,
        }
    }
}

impl CongestionController for Reno {
    fn name(&self) -> &'static str {
        if self.loss_tolerant {
            "reno+lt"
        } else {
            "reno"
        }
    }

    fn on_ack(
        &mut self,
        _: Instant,
        acked: usize,
        _: u64,
        _: Option<RateSample>,
        _: &RttEstimator,
    ) {
        if self.cwnd < self.ssthresh {
            // Slow start: +1 MSS per MSS acked => doubles every RTT.
            self.cwnd += acked;
        } else {
            // Congestion avoidance: +1 MSS per window acked => +1 per RTT.
            self.acked_acc += acked;
            if self.acked_acc >= self.cwnd {
                self.acked_acc -= self.cwnd;
                self.cwnd += MSS;
            }
        }
    }

    fn on_congestion_event(&mut self, _: Instant, random: bool, _: &RttEstimator) {
        // A loss with no queue behind it says nothing about congestion:
        // keep the window. If the classifier is wrong, the queue grows, the
        // RTT rises, and the next loss is classified as congestion. So the
        // mistake corrects itself within a few round trips.
        if self.loss_tolerant && random {
            return;
        }
        // Multiplicative decrease.
        self.cwnd = ((self.cwnd as f64 * 0.5) as usize).max(MIN_WINDOW);
        self.ssthresh = self.cwnd;
        self.acked_acc = 0;
    }

    fn on_persistent_congestion(&mut self) {
        self.cwnd = MIN_WINDOW;
    }

    fn window(&self) -> usize {
        self.cwnd
    }

    fn in_slow_start(&self) -> bool {
        self.cwnd < self.ssthresh
    }
}

// ---------------------------------------------------------------------------
// CUBIC (RFC 9438)
// ---------------------------------------------------------------------------

pub struct Cubic {
    cwnd: usize,
    ssthresh: usize,
    /// Window (in MSS) just before the last reduction.
    w_max: f64,
    /// Time to climb back to w_max, seconds.
    k: f64,
    epoch_start: Option<Instant>,
    /// Reno-friendly estimate (in MSS), so CUBIC is never slower than Reno.
    w_est: f64,
    loss_tolerant: bool,
}

const CUBIC_C: f64 = 0.4;
const CUBIC_BETA: f64 = 0.7;

impl Cubic {
    pub fn new(loss_tolerant: bool) -> Self {
        Cubic {
            cwnd: INITIAL_WINDOW,
            ssthresh: usize::MAX,
            w_max: 0.0,
            k: 0.0,
            epoch_start: None,
            w_est: 0.0,
            loss_tolerant,
        }
    }

    /// W_cubic(t) = C (t - K)^3 + W_max   (in MSS)
    fn w_cubic(&self, t: f64) -> f64 {
        CUBIC_C * (t - self.k).powi(3) + self.w_max
    }
}

impl CongestionController for Cubic {
    fn name(&self) -> &'static str {
        if self.loss_tolerant {
            "cubic+lt"
        } else {
            "cubic"
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        acked: usize,
        _: u64,
        _: Option<RateSample>,
        rtt: &RttEstimator,
    ) {
        if self.cwnd < self.ssthresh {
            self.cwnd += acked;
            return;
        }
        let cwnd_mss = self.cwnd as f64 / MSS as f64;
        let start = *self.epoch_start.get_or_insert_with(|| {
            // First ACK after a reduction (or after slow start).
            if self.w_max < cwnd_mss {
                self.w_max = cwnd_mss;
            }
            now
        });
        if self.w_est == 0.0 {
            self.w_est = cwnd_mss;
        }
        let t = now.duration_since(start).as_secs_f64();
        let rtt_s = rtt.smoothed().as_secs_f64();
        let target = self.w_cubic(t + rtt_s).clamp(cwnd_mss, 1.5 * cwnd_mss);

        // Reno-friendly region: alpha = 3(1-beta)/(1+beta) MSS per RTT.
        let alpha = 3.0 * (1.0 - CUBIC_BETA) / (1.0 + CUBIC_BETA);
        self.w_est += alpha * (acked as f64 / MSS as f64) / cwnd_mss;

        let acked_mss = acked as f64 / MSS as f64;
        let new_mss = if self.w_est > target {
            cwnd_mss + (self.w_est - cwnd_mss) * acked_mss / cwnd_mss
        } else {
            cwnd_mss + (target - cwnd_mss) * acked_mss / cwnd_mss
        };
        self.cwnd = (new_mss * MSS as f64) as usize;
    }

    fn on_congestion_event(&mut self, _: Instant, random: bool, _: &RttEstimator) {
        if self.loss_tolerant && random {
            return; // see Reno::on_congestion_event
        }
        let cwnd_mss = self.cwnd as f64 / MSS as f64;
        let beta = CUBIC_BETA;
        // Fast convergence: if we lost before reaching the old max, another
        // flow probably joined; give up a bit more room.
        self.w_max = if cwnd_mss < self.w_max {
            cwnd_mss * (1.0 + beta) / 2.0
        } else {
            cwnd_mss
        };
        self.cwnd = ((self.cwnd as f64 * beta) as usize).max(MIN_WINDOW);
        self.ssthresh = self.cwnd;
        self.k = (self.w_max * (1.0 - beta) / CUBIC_C).cbrt();
        self.epoch_start = None;
        self.w_est = self.cwnd as f64 / MSS as f64;
    }

    fn on_persistent_congestion(&mut self) {
        self.cwnd = MIN_WINDOW;
        self.epoch_start = None;
    }

    fn window(&self) -> usize {
        self.cwnd
    }

    fn in_slow_start(&self) -> bool {
        self.cwnd < self.ssthresh
    }
}

// ---------------------------------------------------------------------------
// BBR (simplified v1, Cardwell et al. 2016)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbrMode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

/// 2 / ln 2: the smallest gain that still doubles the sending rate per RTT.
const BBR_HIGH_GAIN: f64 = 2.885;
const BBR_CYCLE: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
const BW_WINDOW_ROUNDS: u64 = 10;
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);

pub struct Bbr {
    mode: BbrMode,
    /// Windowed max of delivery rate: (round, bytes/s) samples.
    bw_samples: Vec<(u64, f64)>,
    min_rtt: Option<(Duration, Instant)>,
    round: u64,
    next_round_delivered: u64,
    full_bw: f64,
    full_bw_rounds: u32,
    cycle_idx: usize,
    cycle_start: Option<Instant>,
    probe_rtt_done: Option<Instant>,
    pacing_gain: f64,
    cwnd_gain: f64,
    cwnd: usize,
}

impl Bbr {
    pub fn new() -> Self {
        Bbr {
            mode: BbrMode::Startup,
            bw_samples: Vec::new(),
            min_rtt: None,
            round: 0,
            next_round_delivered: 0,
            full_bw: 0.0,
            full_bw_rounds: 0,
            cycle_idx: 0,
            cycle_start: None,
            probe_rtt_done: None,
            pacing_gain: BBR_HIGH_GAIN,
            cwnd_gain: BBR_HIGH_GAIN,
            cwnd: INITIAL_WINDOW,
        }
    }

    pub fn mode(&self) -> BbrMode {
        self.mode
    }

    /// Bottleneck bandwidth estimate: max delivery rate over ~10 rounds.
    pub fn btl_bw(&self) -> f64 {
        self.bw_samples.iter().map(|s| s.1).fold(0.0, f64::max)
    }

    fn bdp(&self) -> Option<f64> {
        let (rtt, _) = self.min_rtt?;
        let bw = self.btl_bw();
        (bw > 0.0).then_some(bw * rtt.as_secs_f64())
    }

    fn update_cwnd(&mut self) {
        self.cwnd = match self.mode {
            BbrMode::ProbeRtt => 4 * MSS,
            _ => match self.bdp() {
                Some(bdp) => ((self.cwnd_gain * bdp) as usize + 3 * MSS).max(4 * MSS),
                None => self.cwnd.max(INITIAL_WINDOW),
            },
        };
    }
}

impl Default for Bbr {
    fn default() -> Self {
        Self::new()
    }
}

impl CongestionController for Bbr {
    fn name(&self) -> &'static str {
        "bbr"
    }

    fn on_ack(
        &mut self,
        now: Instant,
        _acked: usize,
        delivered: u64,
        rs: Option<RateSample>,
        rtt: &RttEstimator,
    ) {
        // Round counting: a round ends when a packet sent after the
        // previous round's end is acknowledged.
        let mut round_start = false;
        if let Some(rs) = rs {
            if rs.prior_delivered >= self.next_round_delivered {
                self.next_round_delivered = delivered;
                self.round += 1;
                round_start = true;
            }
            // App-limited samples only count if they raise the estimate.
            if !rs.app_limited || rs.delivery_rate > self.btl_bw() {
                self.bw_samples.push((self.round, rs.delivery_rate));
            }
            let oldest = self.round.saturating_sub(BW_WINDOW_ROUNDS);
            self.bw_samples.retain(|s| s.0 > oldest);
        }

        // min RTT with a 10 s expiry.
        let latest = rtt.latest();
        let expired = self
            .min_rtt
            .is_some_and(|(_, t)| now.duration_since(t) > MIN_RTT_WINDOW);
        if self.min_rtt.is_none_or(|(m, _)| latest <= m) || expired {
            self.min_rtt = Some((latest, now));
            if expired && self.mode != BbrMode::ProbeRtt && self.mode != BbrMode::Startup {
                self.mode = BbrMode::ProbeRtt;
                self.pacing_gain = 1.0;
                self.probe_rtt_done = Some(now + PROBE_RTT_TIME);
            }
        }

        match self.mode {
            BbrMode::Startup => {
                // Pipe is full once bandwidth stops growing 25% for 3 rounds.
                if round_start {
                    let bw = self.btl_bw();
                    if bw >= self.full_bw * 1.25 {
                        self.full_bw = bw;
                        self.full_bw_rounds = 0;
                    } else {
                        self.full_bw_rounds += 1;
                    }
                    if self.full_bw_rounds >= 3 {
                        self.mode = BbrMode::Drain;
                        self.pacing_gain = 1.0 / BBR_HIGH_GAIN;
                        self.cwnd_gain = BBR_HIGH_GAIN;
                    }
                }
            }
            BbrMode::Drain => {
                // Leave Drain once the queue we built in Startup is gone,
                // approximated as "one round spent draining".
                if round_start {
                    self.mode = BbrMode::ProbeBw;
                    self.cycle_idx = 2;
                    self.cycle_start = Some(now);
                    self.pacing_gain = BBR_CYCLE[self.cycle_idx];
                    self.cwnd_gain = 2.0;
                }
            }
            BbrMode::ProbeBw => {
                let min_rtt = self.min_rtt.map_or(Duration::from_millis(100), |m| m.0);
                if self
                    .cycle_start
                    .is_none_or(|t| now.duration_since(t) >= min_rtt)
                {
                    self.cycle_idx = (self.cycle_idx + 1) % BBR_CYCLE.len();
                    self.cycle_start = Some(now);
                    self.pacing_gain = BBR_CYCLE[self.cycle_idx];
                }
            }
            BbrMode::ProbeRtt => {
                if self.probe_rtt_done.is_some_and(|t| now >= t) {
                    self.mode = BbrMode::ProbeBw;
                    self.cycle_start = Some(now);
                    self.pacing_gain = BBR_CYCLE[self.cycle_idx];
                    self.cwnd_gain = 2.0;
                }
            }
        }
        self.update_cwnd();
    }

    fn on_congestion_event(&mut self, _: Instant, _random: bool, _: &RttEstimator) {
        // BBRv1 does not use loss as a signal at all. That is exactly why it
        // shines on randomly lossy links (and why BBRv2/v3 added some loss
        // response back for fairness).
    }

    fn on_persistent_congestion(&mut self) {
        self.cwnd = 4 * MSS;
    }

    fn window(&self) -> usize {
        self.cwnd
    }

    fn pacing_rate(&self, rtt: &RttEstimator) -> f64 {
        let bw = self.btl_bw();
        if bw > 0.0 {
            self.pacing_gain * bw
        } else {
            BBR_HIGH_GAIN * INITIAL_WINDOW as f64 / rtt.smoothed().as_secs_f64().max(1e-4)
        }
    }

    fn in_slow_start(&self) -> bool {
        self.mode == BbrMode::Startup
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rtt(ms: u64) -> RttEstimator {
        let mut r = RttEstimator::default();
        r.update(Duration::from_millis(ms), Duration::ZERO, Duration::ZERO);
        r
    }

    #[test]
    fn reno_aimd() {
        let mut r = Reno::new(false);
        let t = Instant::now();
        let est = rtt(50);
        r.on_congestion_event(t, false, &est); // leave slow start at 5 MSS
        assert_eq!(r.window(), 5 * MSS);
        // One window of ACKs => +1 MSS.
        for _ in 0..5 {
            r.on_ack(t, MSS, 0, None, &est);
        }
        assert_eq!(r.window(), 6 * MSS);
        r.on_congestion_event(t, false, &est);
        assert_eq!(r.window(), 3 * MSS);
    }

    #[test]
    fn loss_tolerant_reno_barely_backs_off_on_random_loss() {
        let mut r = Reno::new(true);
        let est = rtt(50);
        let before = r.window();
        r.on_congestion_event(Instant::now(), true, &est);
        assert_eq!(r.window(), before);
        r.on_congestion_event(Instant::now(), false, &est);
        assert_eq!(r.window(), before / 2);
    }

    #[test]
    fn cubic_recovers_toward_w_max() {
        // Long RTT, so the cubic curve (not the Reno-friendly line) rules.
        let mut c = Cubic::new(false);
        let est = rtt(200);
        let t0 = Instant::now();
        c.cwnd = 100 * MSS;
        c.ssthresh = 0;
        c.on_congestion_event(t0, false, &est);
        assert_eq!(c.window(), 70 * MSS);
        // K = cbrt(100 * 0.3 / 0.4) = 4.2 s. After K seconds we are near 100.
        let mut t = t0;
        while t < t0 + Duration::from_millis(4300) {
            t += Duration::from_millis(200);
            for _ in 0..(c.window() / MSS) {
                c.on_ack(t, MSS, 0, None, &est);
            }
        }
        let w = c.window() / MSS;
        assert!((95..=115).contains(&w), "cwnd {w}");
    }

    #[test]
    fn veno_classifier() {
        let cl = LossClassifier::default();
        let mut r = RttEstimator::default();
        r.update(Duration::from_millis(40), Duration::ZERO, Duration::ZERO);
        // RTT == min RTT: no queue => random.
        assert!(cl.is_random(100 * MSS, &r));
        // RTT doubled with 100 packets in flight => ~50 packets queued.
        for _ in 0..50 {
            r.update(Duration::from_millis(80), Duration::ZERO, Duration::ZERO);
        }
        assert!(!cl.is_random(100 * MSS, &r));
    }

    #[test]
    fn bbr_estimates_bandwidth_and_leaves_startup() {
        let mut b = Bbr::new();
        let est = rtt(40);
        let t0 = Instant::now();
        let mut delivered = 0u64;
        for i in 0..200u64 {
            let now = t0 + Duration::from_millis(10 * i);
            let prior = delivered;
            delivered += 12_500; // 1.25 MB/s = 10 Mbit/s every 10 ms
            b.on_ack(
                now,
                12_500,
                delivered,
                Some(RateSample {
                    delivery_rate: 1_250_000.0,
                    prior_delivered: prior,
                    app_limited: false,
                }),
                &est,
            );
        }
        assert_ne!(b.mode(), BbrMode::Startup);
        assert!((b.btl_bw() - 1_250_000.0).abs() < 1.0);
        // cwnd ~= 2 * BDP = 2 * 1.25 MB/s * 40 ms = 100 KB (+3 MSS)
        assert!((100_000..110_000).contains(&b.window()), "{}", b.window());
    }
}
