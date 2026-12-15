//! Pure functions that turn raw probe results into numbers a human can
//! read: loss, how "bursty" it is, RTT spread, jitter and reordering.
//! No I/O here, so it is easy to unit test.

use std::time::Duration;

/// One probe: did a reply come back, and after how long.
#[derive(Debug, Clone, Copy)]
pub struct Probe {
    pub rtt: Option<Duration>,
    /// Position in which the reply arrived (for reordering), if it did.
    pub arrival_rank: Option<usize>,
}

#[derive(Debug, Clone, Default)]
pub struct LossPattern {
    pub sent: usize,
    pub lost: usize,
    /// Mean length of runs of consecutive losses.
    pub mean_burst: f64,
    pub longest_burst: usize,
    /// What `mean_burst` would be if losses were independent coin flips.
    pub expected_random_burst: f64,
    pub bursty: bool,
}

impl LossPattern {
    pub fn rate(&self) -> f64 {
        if self.sent == 0 {
            0.0
        } else {
            self.lost as f64 / self.sent as f64
        }
    }
}

/// Independent loss with probability p gives runs of length k with
/// probability p^(k-1)(1-p), so the mean run is 1/(1-p). Clustered loss
/// (Wi-Fi fading, a radio handover, a full queue) has much longer runs.
pub fn loss_pattern(received: &[bool]) -> LossPattern {
    let sent = received.len();
    let lost = received.iter().filter(|r| !**r).count();
    let mut runs = Vec::new();
    let mut cur = 0;
    for &r in received {
        if r {
            if cur > 0 {
                runs.push(cur);
            }
            cur = 0;
        } else {
            cur += 1;
        }
    }
    if cur > 0 {
        runs.push(cur);
    }
    let mean_burst = if runs.is_empty() {
        0.0
    } else {
        runs.iter().sum::<usize>() as f64 / runs.len() as f64
    };
    let p = if sent == 0 {
        0.0
    } else {
        lost as f64 / sent as f64
    };
    let expected = 1.0 / (1.0 - p.min(0.99));
    LossPattern {
        sent,
        lost,
        mean_burst,
        longest_burst: runs.iter().copied().max().unwrap_or(0),
        expected_random_burst: expected,
        // Need a few losses before calling it a pattern.
        bursty: lost >= 4 && mean_burst >= 2.0 && mean_burst > 1.8 * expected,
    }
}

#[derive(Debug, Clone, Default)]
pub struct RttStats {
    pub min: Duration,
    pub median: Duration,
    pub p95: Duration,
    pub max: Duration,
    /// Mean |rtt[i] - rtt[i-1]| over consecutive replies (RFC 3550 style).
    pub jitter: Duration,
}

pub fn rtt_stats(probes: &[Probe]) -> Option<RttStats> {
    let seq: Vec<Duration> = probes.iter().filter_map(|p| p.rtt).collect();
    if seq.is_empty() {
        return None;
    }
    let mut sorted = seq.clone();
    sorted.sort();
    let pct = |q: f64| sorted[((sorted.len() - 1) as f64 * q).round() as usize];
    let jitter = if seq.len() < 2 {
        Duration::ZERO
    } else {
        let total: Duration = seq.windows(2).map(|w| w[1].abs_diff(w[0])).sum();
        total / (seq.len() - 1) as u32
    };
    Some(RttStats {
        min: sorted[0],
        median: pct(0.5),
        p95: pct(0.95),
        max: *sorted.last().unwrap(),
        jitter,
    })
}

/// Replies that arrived after a reply to a later probe.
pub fn reordered(probes: &[Probe]) -> usize {
    let mut max_rank = None;
    let mut n = 0;
    for r in probes.iter().filter_map(|p| p.arrival_rank) {
        match max_rank {
            Some(m) if r < m => n += 1,
            _ => max_rank = Some(r),
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rx(pattern: &str) -> Vec<bool> {
        pattern.chars().map(|c| c == '.').collect()
    }

    #[test]
    fn random_looking_loss_is_not_bursty() {
        let p = loss_pattern(&rx("....x.....x......x....x.....x...x......"));
        assert_eq!(p.lost, 6);
        assert_eq!(p.mean_burst, 1.0);
        assert!(!p.bursty);
    }

    #[test]
    fn clustered_loss_is_bursty() {
        let p = loss_pattern(&rx("..........xxxxxx..............xxxxx......."));
        assert_eq!(p.longest_burst, 6);
        assert!(p.bursty, "{p:?}");
    }

    #[test]
    fn no_loss() {
        let p = loss_pattern(&rx("......"));
        assert_eq!(p.rate(), 0.0);
        assert!(!p.bursty);
    }

    #[test]
    fn rtt_numbers() {
        let ms = |v: u64| Probe {
            rtt: Some(Duration::from_millis(v)),
            arrival_rank: None,
        };
        let s = rtt_stats(&[ms(10), ms(20), ms(10), ms(30)]).unwrap();
        assert_eq!(s.min, Duration::from_millis(10));
        assert_eq!(s.max, Duration::from_millis(30));
        // |20-10| + |10-20| + |30-10| = 40, over 3 gaps.
        assert_eq!(s.jitter.as_micros(), 13_333);
    }

    #[test]
    fn counts_reordering() {
        let at = |r| Probe {
            rtt: Some(Duration::ZERO),
            arrival_rank: Some(r),
        };
        assert_eq!(reordered(&[at(0), at(2), at(1), at(3)]), 1);
        assert_eq!(reordered(&[at(0), at(1), at(2)]), 0);
    }
}
