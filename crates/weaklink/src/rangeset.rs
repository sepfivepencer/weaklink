//! A set of `u64` numbers stored as non-overlapping half-open ranges
//! `[start, end)`. Used for three jobs:
//!
//! * which packet numbers we received (to build ACK frames),
//! * which stream bytes the peer has acknowledged,
//! * which stream bytes must be retransmitted.
//!
//! Storing ranges instead of single numbers keeps memory small: receiving
//! a million packets in order is still one range.

use std::collections::BTreeMap;
use std::ops::Range;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RangeSet {
    /// start -> end. Invariant: ranges never overlap or touch.
    map: BTreeMap<u64, u64>,
}

impl RangeSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Number of separate ranges (not number of elements).
    pub fn range_count(&self) -> usize {
        self.map.len()
    }

    pub fn contains(&self, x: u64) -> bool {
        self.map
            .range(..=x)
            .next_back()
            .is_some_and(|(_, &end)| x < end)
    }

    /// Insert `r`, merging with any neighbours. Returns true if at least
    /// one new element was added.
    pub fn insert(&mut self, r: Range<u64>) -> bool {
        if r.is_empty() {
            return false;
        }
        let (mut start, mut end) = (r.start, r.end);
        if self.covers(start..end) {
            return false;
        }
        // Merge with a range that starts at or before `start` and reaches it.
        if let Some((&s, &e)) = self.map.range(..=start).next_back() {
            if e >= start {
                start = s;
                end = end.max(e);
                self.map.remove(&s);
            }
        }
        // Swallow every range that starts inside [start, end].
        while let Some((&s, &e)) = self.map.range(start..=end).next() {
            end = end.max(e);
            self.map.remove(&s);
        }
        self.map.insert(start, end);
        true
    }

    /// Is every element of `r` already in the set?
    pub fn covers(&self, r: Range<u64>) -> bool {
        r.is_empty()
            || self
                .map
                .range(..=r.start)
                .next_back()
                .is_some_and(|(_, &e)| e >= r.end)
    }

    /// Remove every element of `r`.
    pub fn remove(&mut self, r: Range<u64>) {
        if r.is_empty() {
            return;
        }
        // Split a range that starts before r.start and overlaps it.
        if let Some((&s, &e)) = self.map.range(..r.start).next_back() {
            if e > r.start {
                self.map.insert(s, r.start);
                if e > r.end {
                    self.map.insert(r.end, e);
                }
            }
        }
        while let Some((&s, &e)) = self.map.range(r.start..r.end).next() {
            self.map.remove(&s);
            if e > r.end {
                self.map.insert(r.end, e);
            }
        }
    }

    /// Smallest element, if any.
    pub fn min(&self) -> Option<u64> {
        self.map.keys().next().copied()
    }

    /// One past the largest element, if any.
    pub fn max_end(&self) -> Option<u64> {
        self.map.values().next_back().copied()
    }

    /// Take up to `max_len` elements from the front of the lowest range.
    pub fn pop_front(&mut self, max_len: u64) -> Option<Range<u64>> {
        let (&s, &e) = self.map.iter().next()?;
        let end = e.min(s.saturating_add(max_len));
        self.map.remove(&s);
        if end < e {
            self.map.insert(end, e);
        }
        Some(s..end)
    }

    /// Drop the lowest ranges until at most `n` remain.
    pub fn keep_highest(&mut self, n: usize) {
        while self.map.len() > n {
            self.map.pop_first();
        }
    }

    /// Iterate ranges from highest to lowest.
    pub fn iter_rev(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        self.map.iter().rev().map(|(&s, &e)| s..e)
    }

    pub fn iter(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        self.map.iter().map(|(&s, &e)| s..e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ranges(s: &RangeSet) -> Vec<Range<u64>> {
        s.iter().collect()
    }

    #[test]
    fn insert_merges() {
        let mut s = RangeSet::new();
        assert!(s.insert(10..20));
        assert!(s.insert(30..40));
        assert!(s.insert(20..30)); // bridges both
        assert_eq!(ranges(&s), vec![10..40]);
        assert!(!s.insert(15..25)); // nothing new
        assert!(s.insert(0..5));
        assert!(s.insert(5..6)); // touches 0..5
        assert_eq!(ranges(&s), vec![0..6, 10..40]);
        assert!(s.insert(3..100));
        assert_eq!(ranges(&s), vec![0..100]);
    }

    #[test]
    fn contains_and_covers() {
        let mut s = RangeSet::new();
        s.insert(10..20);
        assert!(s.contains(10) && s.contains(19));
        assert!(!s.contains(20) && !s.contains(9));
        assert!(s.covers(12..20));
        assert!(!s.covers(12..21));
    }

    #[test]
    fn remove_splits() {
        let mut s = RangeSet::new();
        s.insert(0..100);
        s.remove(10..20);
        s.remove(50..60);
        assert_eq!(ranges(&s), vec![0..10, 20..50, 60..100]);
        s.remove(5..65);
        assert_eq!(ranges(&s), vec![0..5, 65..100]);
        s.remove(0..1000);
        assert!(s.is_empty());
    }

    #[test]
    fn pop_front_chunks() {
        let mut s = RangeSet::new();
        s.insert(0..10);
        s.insert(20..22);
        assert_eq!(s.pop_front(4), Some(0..4));
        assert_eq!(s.pop_front(100), Some(4..10));
        assert_eq!(s.pop_front(100), Some(20..22));
        assert_eq!(s.pop_front(1), None);
    }

    #[test]
    fn matches_naive_model() {
        // Tiny property test with a fixed LCG: compare against a Vec<bool>.
        let mut seed = 12345u64;
        let mut rnd = |m: u64| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) % m
        };
        let mut s = RangeSet::new();
        let mut naive = [false; 200];
        for _ in 0..2000 {
            let a = rnd(200);
            let b = (a + rnd(20)).min(200);
            if rnd(3) == 0 {
                s.remove(a..b);
                naive[a as usize..b as usize].fill(false);
            } else {
                s.insert(a..b);
                naive[a as usize..b as usize].fill(true);
            }
            for (i, &v) in naive.iter().enumerate() {
                assert_eq!(s.contains(i as u64), v);
            }
        }
    }
}
