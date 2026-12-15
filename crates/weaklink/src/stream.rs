//! Byte-stream buffers on each side of the connection.
//!
//! **Sending side** – a sliding window over the byte stream:
//!
//! ```text
//!          base                 next                 end
//!           |  sent, not acked   |  written, unsent   |
//! ----------+--------------------+--------------------+---------
//!  acked &  |<------ in flight / retransmittable --->|  free buffer
//!  dropped  |                                        |  space
//! ```
//!
//! `base` only moves forward when *all* bytes below it are acknowledged,
//! then the buffer drops them. That is the left edge of the window sliding.
//!
//! **Receiving side** – a reassembly buffer. Segments can arrive in any
//! order; we park out-of-order ones in a `BTreeMap` and hand bytes to the
//! application only when they are contiguous.

use crate::rangeset::RangeSet;
use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;

#[derive(Debug)]
pub struct SendStream {
    buf: VecDeque<u8>,
    /// Stream offset of `buf[0]`; everything below is acknowledged.
    base: u64,
    /// First offset never sent.
    next: u64,
    /// Acknowledged ranges at or above `base`.
    acked: RangeSet,
    /// Ranges declared lost that must be sent again.
    retx: RangeSet,
    capacity: usize,
    fin_requested: bool,
    fin_sent: bool,
    fin_acked: bool,
    fin_lost: bool,
}

impl SendStream {
    pub fn new(capacity: usize) -> Self {
        SendStream {
            buf: VecDeque::new(),
            base: 0,
            next: 0,
            acked: RangeSet::new(),
            retx: RangeSet::new(),
            capacity,
            fin_requested: false,
            fin_sent: false,
            fin_acked: false,
            fin_lost: false,
        }
    }

    /// One past the last byte the application wrote.
    pub fn end(&self) -> u64 {
        self.base + self.buf.len() as u64
    }

    pub fn next(&self) -> u64 {
        self.next
    }

    /// Copy as much of `data` as fits in the send buffer.
    pub fn write(&mut self, data: &[u8]) -> usize {
        if self.fin_requested {
            return 0;
        }
        let n = data.len().min(self.capacity - self.buf.len());
        self.buf.extend(&data[..n]);
        n
    }

    pub fn finish(&mut self) {
        self.fin_requested = true;
    }

    pub fn is_finished(&self) -> bool {
        self.fin_requested
    }

    /// Everything written, including the FIN, has been acknowledged.
    pub fn is_complete(&self) -> bool {
        self.fin_acked && self.buf.is_empty()
    }

    /// FIN requested, all data sent, FIN itself not sent yet.
    pub fn fin_unsent(&self) -> bool {
        self.fin_requested && !self.fin_sent && self.next == self.end()
    }

    pub fn has_retransmit(&self) -> bool {
        !self.retx.is_empty() || self.fin_lost
    }

    /// Is there anything (new or lost) waiting to be sent?
    pub fn has_pending(&self) -> bool {
        self.has_retransmit() || self.next < self.end() || (self.fin_requested && !self.fin_sent)
    }

    /// Pick the next chunk to send: lost data first (it is blocking the
    /// receiver from delivering), then new data up to `flow_limit`.
    /// Returns `(range, fin)`.
    pub fn next_chunk(&mut self, max_len: usize, flow_limit: u64) -> Option<(Range<u64>, bool)> {
        let end = self.end();
        if let Some(r) = self.retx.pop_front(max_len as u64) {
            let fin = self.fin_requested && self.fin_sent && r.end == end;
            if fin {
                self.fin_lost = false;
            }
            return Some((r, fin));
        }
        if self.fin_lost {
            self.fin_lost = false;
            return Some((end..end, true));
        }
        let limit = end.min(flow_limit).min(self.next + max_len as u64);
        let fin_now = self.fin_requested && !self.fin_sent && limit == end;
        if limit > self.next || fin_now {
            let r = self.next..limit;
            self.next = limit;
            if fin_now {
                self.fin_sent = true;
            }
            return Some((r, fin_now));
        }
        None
    }

    /// Copy the bytes of `r` (which must still be buffered) into `out`.
    pub fn copy_range(&self, r: &Range<u64>, out: &mut Vec<u8>) {
        let start = (r.start - self.base) as usize;
        let end = (r.end - self.base) as usize;
        let (a, b) = self.buf.as_slices();
        if end <= a.len() {
            out.extend_from_slice(&a[start..end]);
        } else if start >= a.len() {
            out.extend_from_slice(&b[start - a.len()..end - a.len()]);
        } else {
            out.extend_from_slice(&a[start..]);
            out.extend_from_slice(&b[..end - a.len()]);
        }
    }

    pub fn on_acked(&mut self, r: Range<u64>, fin: bool) {
        if fin {
            self.fin_acked = true;
            self.fin_lost = false;
        }
        let r = r.start.max(self.base)..r.end;
        if r.is_empty() {
            return;
        }
        self.retx.remove(r.clone());
        self.acked.insert(r);
        // Slide the left edge of the window.
        if self.acked.min() == Some(self.base) {
            let new_base = self.acked.pop_front(u64::MAX).unwrap().end;
            self.buf.drain(..(new_base - self.base) as usize);
            self.base = new_base;
        }
    }

    pub fn on_lost(&mut self, r: Range<u64>, fin: bool) {
        if fin && !self.fin_acked {
            self.fin_lost = true;
        }
        let r = r.start.max(self.base)..r.end;
        if r.is_empty() {
            return;
        }
        self.retx.insert(r.clone());
        // Do not resend bytes that some *other* packet already got acked.
        for a in self.acked.iter().collect::<Vec<_>>() {
            if a.start < r.end && a.end > r.start {
                self.retx.remove(a);
            }
        }
    }

    /// For probe packets: queue the oldest unacknowledged bytes again
    /// without declaring them lost.
    pub fn requeue_oldest(&mut self, max_len: usize) -> bool {
        let mut start = self.base;
        let mut lim = self.next;
        for a in self.acked.iter() {
            if a.start <= start {
                start = start.max(a.end);
            } else {
                lim = lim.min(a.start);
                break;
            }
        }
        let end = lim.min(start + max_len as u64);
        if start < end {
            self.retx.insert(start..end);
            true
        } else if self.fin_sent && !self.fin_acked {
            self.fin_lost = true;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Default)]
pub struct RecvStream {
    /// Contiguous bytes ready for the application.
    ready: VecDeque<u8>,
    /// Offset of `ready[0]`.
    read_off: u64,
    /// Out-of-order segments, keyed by offset.
    segments: BTreeMap<u64, Vec<u8>>,
    fin_offset: Option<u64>,
    /// Highest offset seen in any frame (for flow-control checks).
    highest: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum StreamError {
    FinChanged,
    BeyondFin,
}

impl RecvStream {
    /// Offset one past the last contiguous byte we have.
    fn assembled(&self) -> u64 {
        self.read_off + self.ready.len() as u64
    }

    pub fn highest(&self) -> u64 {
        self.highest
    }

    /// Bytes the application has consumed.
    pub fn read_offset(&self) -> u64 {
        self.read_off
    }

    pub fn insert(&mut self, offset: u64, data: &[u8], fin: bool) -> Result<(), StreamError> {
        let end = offset + data.len() as u64;
        if fin {
            if self.fin_offset.is_some_and(|f| f != end) || self.highest > end {
                return Err(StreamError::FinChanged);
            }
            self.fin_offset = Some(end);
        } else if self.fin_offset.is_some_and(|f| end > f) {
            return Err(StreamError::BeyondFin);
        }
        self.highest = self.highest.max(end);

        let assembled = self.assembled();
        if end <= assembled {
            return Ok(()); // pure duplicate
        }
        if offset <= assembled {
            let skip = (assembled - offset) as usize;
            self.ready.extend(&data[skip..]);
            self.drain_segments();
        } else {
            let slot = self.segments.entry(offset).or_default();
            if data.len() > slot.len() {
                *slot = data.to_vec();
            }
        }
        Ok(())
    }

    fn drain_segments(&mut self) {
        loop {
            let assembled = self.read_off + self.ready.len() as u64;
            let Some(entry) = self.segments.first_entry() else {
                break;
            };
            let off = *entry.key();
            if off > assembled {
                break;
            }
            let seg = entry.remove();
            let end = off + seg.len() as u64;
            if end > assembled {
                self.ready.extend(&seg[(assembled - off) as usize..]);
            }
        }
    }

    pub fn read(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.ready.len());
        // A VecDeque is a ring buffer: its contents are at most two
        // contiguous slices. Copy them with memcpy instead of byte by byte.
        let (a, b) = self.ready.as_slices();
        let na = n.min(a.len());
        out[..na].copy_from_slice(&a[..na]);
        out[na..n].copy_from_slice(&b[..n - na]);
        self.ready.drain(..n);
        self.read_off += n as u64;
        n
    }

    pub fn is_finished(&self) -> bool {
        self.fin_offset == Some(self.read_off)
    }

    pub fn has_data(&self) -> bool {
        !self.ready.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_slides_window_on_ack() {
        let mut s = SendStream::new(100);
        assert_eq!(s.write(&[7; 150]), 100);
        let (a, _) = s.next_chunk(40, u64::MAX).unwrap();
        let (b, _) = s.next_chunk(40, u64::MAX).unwrap();
        assert_eq!((a.clone(), b.clone()), (0..40, 40..80));
        s.on_acked(b, false); // out of order ack: window cannot slide yet
        assert_eq!(s.end(), 100);
        assert_eq!(s.write(&[1; 10]), 0);
        s.on_acked(a, false);
        assert_eq!(s.write(&[1; 100]), 80); // 80 bytes freed
    }

    #[test]
    fn lost_data_goes_first_and_skips_acked() {
        let mut s = SendStream::new(1000);
        s.write(&[0; 300]);
        s.next_chunk(300, u64::MAX).unwrap();
        s.on_acked(100..200, false);
        s.on_lost(0..300, false);
        assert_eq!(s.next_chunk(1000, u64::MAX).unwrap().0, 0..100);
        assert_eq!(s.next_chunk(1000, u64::MAX).unwrap().0, 200..300);
        assert!(s.next_chunk(1000, u64::MAX).is_none());
    }

    #[test]
    fn flow_limit_respected_and_fin() {
        let mut s = SendStream::new(1000);
        s.write(&[0; 50]);
        s.finish();
        assert_eq!(s.next_chunk(100, 20), Some((0..20, false)));
        assert_eq!(s.next_chunk(100, 20), None);
        assert_eq!(s.next_chunk(100, 50), Some((20..50, true)));
        s.on_acked(0..50, true);
        assert!(s.is_complete());
    }

    #[test]
    fn recv_reassembles_out_of_order() {
        let mut r = RecvStream::default();
        r.insert(10, b"klmno", true).unwrap();
        r.insert(5, b"fghij", false).unwrap();
        let mut out = [0u8; 32];
        assert_eq!(r.read(&mut out), 0);
        r.insert(0, b"abcdefg", false).unwrap(); // overlaps 5..7
        assert_eq!(r.read(&mut out), 15);
        assert_eq!(&out[..15], b"abcdefghijklmno");
        assert!(r.is_finished());
    }

    #[test]
    fn recv_rejects_data_past_fin() {
        let mut r = RecvStream::default();
        r.insert(0, b"abc", true).unwrap();
        assert_eq!(r.insert(3, b"d", false), Err(StreamError::BeyondFin));
    }
}
