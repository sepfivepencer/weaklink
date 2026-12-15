//! Round-trip time estimation, following RFC 9002 §5.
//!
//! We keep three numbers:
//!
//! * `min_rtt`     – the smallest RTT ever seen (the "speed of light" of the path),
//! * `smoothed`    – an exponentially weighted moving average (EWMA) of samples,
//! * `rttvar`      – how much the samples jump around (mean deviation).
//!
//! The update rule is the classic one from Jacobson (1988) / RFC 6298:
//!
//! ```text
//! rttvar   = 3/4 * rttvar   + 1/4 * |smoothed - sample|
//! smoothed = 7/8 * smoothed + 1/8 * sample
//! ```
//!
//! An EWMA is a low-pass filter: one weird sample moves the average only
//! 1/8 of the way, so a single delayed packet does not wreck the estimate.

use std::time::Duration;

/// Before we have any sample, assume this RTT (RFC 9002 recommends 333 ms).
pub const INITIAL_RTT: Duration = Duration::from_millis(333);

/// Timer granularity: never arm a loss timer shorter than this.
pub const GRANULARITY: Duration = Duration::from_millis(1);

#[derive(Debug, Clone)]
pub struct RttEstimator {
    latest: Duration,
    smoothed: Duration,
    rttvar: Duration,
    min: Duration,
    has_sample: bool,
}

impl Default for RttEstimator {
    fn default() -> Self {
        RttEstimator {
            latest: INITIAL_RTT,
            smoothed: INITIAL_RTT,
            rttvar: INITIAL_RTT / 2,
            min: INITIAL_RTT,
            has_sample: false,
        }
    }
}

impl RttEstimator {
    /// Feed one RTT sample.
    ///
    /// `ack_delay` is how long the peer *says* it sat on the ACK. We only
    /// subtract it if that would not push the sample below `min_rtt`
    /// (a lying or buggy peer must not make the path look faster than light).
    pub fn update(&mut self, sample: Duration, ack_delay: Duration, max_ack_delay: Duration) {
        self.latest = sample;
        if !self.has_sample {
            self.has_sample = true;
            self.min = sample;
            self.smoothed = sample;
            self.rttvar = sample / 2;
            return;
        }
        self.min = self.min.min(sample);
        let ack_delay = ack_delay.min(max_ack_delay);
        let adjusted = if sample >= self.min + ack_delay {
            sample - ack_delay
        } else {
            sample
        };
        let diff = self.smoothed.abs_diff(adjusted);
        self.rttvar = (self.rttvar * 3 + diff) / 4;
        self.smoothed = (self.smoothed * 7 + adjusted) / 8;
    }

    pub fn smoothed(&self) -> Duration {
        self.smoothed
    }
    pub fn rttvar(&self) -> Duration {
        self.rttvar
    }
    pub fn min(&self) -> Duration {
        self.min
    }
    pub fn latest(&self) -> Duration {
        self.latest
    }
    pub fn has_sample(&self) -> bool {
        self.has_sample
    }

    /// Probe timeout (RFC 9002 §6.2.1): how long to wait for *any* ACK
    /// before sending a probe.  `smoothed + 4*rttvar` is "the RTT plus four
    /// standard-ish deviations", so a timeout almost never fires early.
    pub fn pto_base(&self, max_ack_delay: Duration) -> Duration {
        self.smoothed + (self.rttvar * 4).max(GRANULARITY) + max_ack_delay
    }

    /// Time threshold for declaring a packet lost (RFC 9002 §6.1.2):
    /// 9/8 of an RTT. The extra 1/8 tolerates a little reordering.
    pub fn loss_delay(&self) -> Duration {
        (self.smoothed.max(self.latest) * 9 / 8).max(GRANULARITY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: fn(u64) -> Duration = Duration::from_millis;

    #[test]
    fn first_sample_initialises() {
        let mut r = RttEstimator::default();
        r.update(MS(100), MS(0), MS(25));
        assert_eq!(r.smoothed(), MS(100));
        assert_eq!(r.rttvar(), MS(50));
        assert_eq!(r.min(), MS(100));
    }

    #[test]
    fn ewma_moves_one_eighth() {
        let mut r = RttEstimator::default();
        r.update(MS(100), MS(0), MS(25));
        r.update(MS(180), MS(0), MS(25));
        // smoothed = 7/8*100 + 1/8*180 = 110
        assert_eq!(r.smoothed(), MS(110));
        // rttvar = 3/4*50 + 1/4*|100-180| = 37.5 + 20 = 57.5
        assert_eq!(r.rttvar(), Duration::from_micros(57_500));
    }

    #[test]
    fn ack_delay_is_subtracted_but_not_below_min() {
        let mut r = RttEstimator::default();
        r.update(MS(100), MS(0), MS(25));
        // sample 120 with 20 ms ack delay -> adjusted 100, smoothed stays 100
        r.update(MS(120), MS(20), MS(25));
        assert_eq!(r.smoothed(), MS(100));
        // sample 105 with 20 ms delay would go below min -> not subtracted
        r.update(MS(105), MS(20), MS(25));
        assert!(r.smoothed() > MS(100));
    }

    #[test]
    fn converges_to_stable_path() {
        let mut r = RttEstimator::default();
        for _ in 0..200 {
            r.update(MS(50), MS(0), MS(25));
        }
        assert!(r.smoothed().abs_diff(MS(50)) < MS(1));
        assert!(r.rttvar() < MS(1));
    }
}
