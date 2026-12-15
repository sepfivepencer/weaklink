//! A tiny bad-network simulator.
//!
//! * [`Link`] is a deterministic, clock-free model of one direction of a
//!   path (loss, burst loss, delay, jitter, bandwidth). Tests drive it with
//!   a fake clock, so a run is reproducible from its seed.
//! * [`run_proxy`] wraps two `Link`s around a real UDP relay, so you can put
//!   it between `wl-send` and `wl-recv` without root (unlike `tc netem`).

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::time::{Duration, Instant};

/// Small, fast, seedable PRNG (SplitMix64). Not for cryptography.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    /// Uniform in [0, 1).
    pub fn f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
}

#[derive(Debug, Clone)]
pub struct LinkConfig {
    /// Average fraction of packets dropped, 0.0..1.0.
    pub loss: f64,
    /// Mean length of a loss burst. Zero = independent (random) loss.
    /// Non-zero uses a time-based Gilbert-Elliott two-state model: the link
    /// flips between Good (no loss) and Bad (drop everything), spending a
    /// fraction `loss` of the time in Bad. This looks like Wi-Fi fading or
    /// a train entering a tunnel.
    pub burst: Duration,
    /// One-way propagation delay.
    pub delay: Duration,
    /// Extra random delay, uniform in [0, jitter].
    pub jitter: Duration,
    /// Let jitter reorder packets. Off by default: on real paths jitter
    /// mostly comes from queues, which keep order. (`tc netem` *does*
    /// reorder when you add jitter, a classic surprise.)
    pub reorder: bool,
    /// Bottleneck bandwidth in bits/s (None = infinite).
    pub rate_bps: Option<u64>,
    /// Max bytes queued at the bottleneck before tail-drop.
    pub queue_bytes: usize,
    pub seed: u64,
}

impl Default for LinkConfig {
    fn default() -> Self {
        LinkConfig {
            loss: 0.0,
            burst: Duration::ZERO,
            delay: Duration::ZERO,
            jitter: Duration::ZERO,
            reorder: false,
            rate_bps: None,
            queue_bytes: 256 * 1024,
            seed: 1,
        }
    }
}

/// Counters for one direction.
#[derive(Debug, Clone, Default)]
pub struct LinkStats {
    pub sent: u64,
    pub dropped_random: u64,
    pub dropped_queue: u64,
}

pub struct Link {
    cfg: LinkConfig,
    rng: Rng,
    in_bad_state: bool,
    next_switch: Option<Instant>,
    /// When the bottleneck finishes serialising the current queue.
    busy_until: Option<Instant>,
    queued_bytes: usize,
    heap: BinaryHeap<Reverse<(Instant, u64, Vec<u8>)>>,
    last_arrival: Option<Instant>,
    seq: u64,
    pub stats: LinkStats,
}

impl Link {
    pub fn new(cfg: LinkConfig) -> Self {
        Link {
            rng: Rng::new(cfg.seed),
            cfg,
            in_bad_state: false,
            next_switch: None,
            busy_until: None,
            queued_bytes: 0,
            heap: BinaryHeap::new(),
            last_arrival: None,
            seq: 0,
            stats: LinkStats::default(),
        }
    }

    /// Exponentially distributed duration with the given mean.
    fn exp(&mut self, mean: Duration) -> Duration {
        mean.mul_f64(-(1.0 - self.rng.f64()).ln())
    }

    fn should_drop(&mut self, now: Instant) -> bool {
        let p = self.cfg.loss;
        if p <= 0.0 {
            return false;
        }
        if self.cfg.burst.is_zero() || p >= 1.0 {
            return self.rng.f64() < p;
        }
        // Mean Bad time = burst; mean Good time chosen so Bad is a
        // fraction p of all time:  B / (B + G) = p  =>  G = B (1-p) / p.
        let bad = self.cfg.burst;
        let good = bad.mul_f64((1.0 - p) / p);
        let mut t = match self.next_switch {
            Some(t) => t,
            None => now + self.exp(good),
        };
        while now >= t {
            self.in_bad_state = !self.in_bad_state;
            t += self.exp(if self.in_bad_state { bad } else { good });
        }
        self.next_switch = Some(t);
        self.in_bad_state
    }

    /// Offer a packet to the link at time `now`.
    pub fn send(&mut self, now: Instant, pkt: Vec<u8>) {
        self.stats.sent += 1;
        if self.should_drop(now) {
            self.stats.dropped_random += 1;
            return;
        }
        let mut depart = now;
        if let Some(rate) = self.cfg.rate_bps {
            let start = self.busy_until.filter(|b| *b > now).unwrap_or(now);
            // bytes still queued ahead of us
            let backlog = start.saturating_duration_since(now).as_secs_f64() * rate as f64 / 8.0;
            self.queued_bytes = backlog as usize;
            if self.queued_bytes + pkt.len() > self.cfg.queue_bytes {
                self.stats.dropped_queue += 1;
                return;
            }
            let tx = Duration::from_secs_f64(pkt.len() as f64 * 8.0 / rate as f64);
            depart = start + tx;
            self.busy_until = Some(depart);
        }
        let jitter = self.cfg.jitter.mul_f64(self.rng.f64());
        let mut arrive = depart + self.cfg.delay + jitter;
        if !self.cfg.reorder {
            arrive = arrive.max(self.last_arrival.unwrap_or(arrive));
            self.last_arrival = Some(arrive);
        }
        self.seq += 1;
        self.heap.push(Reverse((arrive, self.seq, pkt)));
    }

    /// Next packet that has arrived by `now`.
    pub fn recv(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.heap.peek().is_some_and(|Reverse((t, _, _))| *t <= now) {
            return self.heap.pop().map(|Reverse((_, _, p))| p);
        }
        None
    }

    /// When the next packet will arrive.
    pub fn next_arrival(&self) -> Option<Instant> {
        self.heap.peek().map(|Reverse((t, _, _))| *t)
    }
}

mod proxy;
pub use proxy::{run_proxy, run_proxy_on};

#[cfg(test)]
mod tests {
    use super::*;

    fn loss_rate(cfg: LinkConfig) -> f64 {
        let mut l = Link::new(cfg);
        let mut now = Instant::now();
        for _ in 0..200_000 {
            now += Duration::from_micros(100);
            l.send(now, vec![0; 10]);
        }
        l.stats.dropped_random as f64 / l.stats.sent as f64
    }

    #[test]
    fn random_loss_rate() {
        let r = loss_rate(LinkConfig {
            loss: 0.1,
            ..Default::default()
        });
        assert!((r - 0.1).abs() < 0.01, "{r}");
    }

    #[test]
    fn burst_loss_keeps_average() {
        let r = loss_rate(LinkConfig {
            loss: 0.1,
            burst: Duration::from_millis(20),
            ..Default::default()
        });
        assert!((r - 0.1).abs() < 0.015, "{r}");
    }

    #[test]
    fn bandwidth_spaces_packets() {
        let mut l = Link::new(LinkConfig {
            rate_bps: Some(8_000_000), // 1 MB/s -> 1000 B takes 1 ms
            ..Default::default()
        });
        let t0 = Instant::now();
        l.send(t0, vec![0; 1000]);
        l.send(t0, vec![0; 1000]);
        let a = l.next_arrival().unwrap();
        l.recv(a).unwrap();
        let b = l.next_arrival().unwrap();
        assert_eq!(a - t0, Duration::from_millis(1));
        assert_eq!(b - t0, Duration::from_millis(2));
    }
}
