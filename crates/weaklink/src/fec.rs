//! Forward error correction for packets.
//!
//! The sender groups `k` data packets into a block and sends `m` extra
//! *repair* packets computed with Reed-Solomon. If at most `m` packets of
//! the block are lost, the receiver rebuilds them **without waiting a round
//! trip** for a retransmission, and the loss never reaches congestion control.
//!
//! What gets protected is the packet *payload* (the frames, before
//! encryption), prefixed with its 2-byte length and zero-padded so all
//! shards in a block have the same size:
//!
//! ```text
//! shard = len (u16) | frames ... | 0 0 0 ...
//! ```
//!
//! A repair packet's body (after the normal header) is:
//!
//! ```text
//! block_id | k | m | index | first_pn | k-1 pn deltas | parity bytes
//! (all varints except the parity)
//! ```
//!
//! The receiver learns the packet numbers of the block from the repair
//! packet, so it knows exactly which ones are missing (an *erasure*).

use crate::packet::DecodeError;
use crate::rs::ReedSolomon;
use crate::varint;
use std::collections::{BTreeMap, HashMap};

/// Largest block size we use.
pub const MAX_K: usize = 16;
/// Bytes a source packet leaves free so the repair packet (header +
/// block metadata + parity of the same size) still fits in one datagram.
pub const RESERVE: usize = 2 + 8 + 2 + 2 + 2 + 4 + 2 * (MAX_K - 1);

/// How many repair packets per block of `k`, given the loss rate `p`
/// that the receiver reports.
///
/// With n = k + m packets each lost with probability p, we expect n*p
/// losses. `m = ceil(2 k p)` covers about twice the average, which
/// recovers most blocks while costing only ~2p extra bandwidth. Below
/// 0.5% loss FEC is switched off: plain retransmission is cheaper.
pub fn adaptive_m(k: usize, p: f64) -> usize {
    if p < 0.005 {
        return 0;
    }
    ((2.0 * k as f64 * p).ceil() as usize).clamp(1, k / 2)
}

fn to_shard(payload: &[u8], len: usize) -> Vec<u8> {
    let mut s = Vec::with_capacity(len);
    s.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    s.extend_from_slice(payload);
    s.resize(len, 0);
    s
}

#[derive(Default)]
pub struct FecEncoder {
    next_block: u64,
    pending: Vec<(u64, Vec<u8>)>,
}

impl FecEncoder {
    /// Remember a protected packet's payload. Returns the number buffered.
    pub fn add(&mut self, pn: u64, payload: &[u8]) -> usize {
        self.pending.push((pn, payload.to_vec()));
        self.pending.len()
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Close the current block and build `m` repair bodies for it.
    pub fn flush(&mut self, m: usize) -> Vec<Vec<u8>> {
        let block = std::mem::take(&mut self.pending);
        if block.is_empty() || m == 0 {
            return Vec::new();
        }
        let k = block.len();
        let shard_len = block.iter().map(|(_, p)| p.len() + 2).max().unwrap();
        let shards: Vec<Vec<u8>> = block.iter().map(|(_, p)| to_shard(p, shard_len)).collect();
        let refs: Vec<&[u8]> = shards.iter().map(|s| s.as_slice()).collect();
        let parity = ReedSolomon::new(k, m).encode(&refs);
        let id = self.next_block;
        self.next_block += 1;
        parity
            .into_iter()
            .enumerate()
            .map(|(idx, par)| {
                let mut b = Vec::with_capacity(shard_len + 40);
                varint::write(&mut b, id);
                varint::write(&mut b, k as u64);
                varint::write(&mut b, m as u64);
                varint::write(&mut b, idx as u64);
                varint::write(&mut b, block[0].0);
                for w in block.windows(2) {
                    varint::write(&mut b, w[1].0 - w[0].0);
                }
                b.extend_from_slice(&par);
                b
            })
            .collect()
    }
}

struct Block {
    k: usize,
    m: usize,
    pns: Vec<u64>,
    repairs: Vec<(usize, Vec<u8>)>,
    done: bool,
}

#[derive(Default)]
pub struct FecDecoder {
    /// Recently received payloads by packet number.
    received: BTreeMap<u64, Vec<u8>>,
    blocks: HashMap<u64, Block>,
    newest_block: u64,
}

const KEEP_PACKETS: usize = 4096;
const KEEP_BLOCKS: u64 = 256;

impl FecDecoder {
    /// A normal packet arrived. Returns packets it helped recover.
    pub fn on_source(&mut self, pn: u64, payload: &[u8]) -> Vec<(u64, Vec<u8>)> {
        self.received.insert(pn, payload.to_vec());
        while self.received.len() > KEEP_PACKETS {
            self.received.pop_first();
        }
        let ids: Vec<u64> = self
            .blocks
            .iter()
            .filter(|(_, b)| !b.done && !b.repairs.is_empty() && b.pns.contains(&pn))
            .map(|(id, _)| *id)
            .collect();
        ids.into_iter().flat_map(|id| self.try_decode(id)).collect()
    }

    /// A repair packet arrived (its body after the header).
    pub fn on_repair(&mut self, body: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, DecodeError> {
        let mut b = body;
        let id = varint::read(&mut b)?;
        let k = varint::read(&mut b)? as usize;
        let m = varint::read(&mut b)? as usize;
        let idx = varint::read(&mut b)? as usize;
        if k == 0 || k > MAX_K || m == 0 || m > MAX_K || idx >= m {
            return Err(DecodeError::Invalid("fec parameters"));
        }
        let mut pn = varint::read(&mut b)?;
        let mut pns = vec![pn];
        for _ in 1..k {
            pn = pn
                .checked_add(varint::read(&mut b)?)
                .ok_or(DecodeError::Invalid("fec pn"))?;
            pns.push(pn);
        }
        if b.len() < 2 {
            return Err(DecodeError::Truncated);
        }
        let parity = b.to_vec();
        if id + KEEP_BLOCKS < self.newest_block {
            return Ok(Vec::new()); // ancient
        }
        self.newest_block = self.newest_block.max(id);
        let blk = self.blocks.entry(id).or_insert(Block {
            k,
            m,
            pns,
            repairs: Vec::new(),
            done: false,
        });
        if blk.k != k || blk.m != m || blk.done {
            return Ok(Vec::new());
        }
        if !blk.repairs.iter().any(|(i, _)| *i == idx) {
            blk.repairs.push((idx, parity));
        }
        let out = self.try_decode(id);
        let newest = self.newest_block;
        self.blocks.retain(|&bid, _| bid + KEEP_BLOCKS >= newest);
        Ok(out)
    }

    fn try_decode(&mut self, id: u64) -> Vec<(u64, Vec<u8>)> {
        let Some(blk) = self.blocks.get_mut(&id) else {
            return Vec::new();
        };
        let missing: Vec<usize> = (0..blk.k)
            .filter(|&i| !self.received.contains_key(&blk.pns[i]))
            .collect();
        if missing.is_empty() {
            blk.done = true;
            return Vec::new();
        }
        if missing.len() > blk.repairs.len() {
            return Vec::new(); // not enough yet
        }
        let shard_len = blk.repairs[0].1.len();
        if blk.repairs.iter().any(|(_, p)| p.len() != shard_len) {
            blk.done = true;
            return Vec::new();
        }
        let mut shards: Vec<Option<Vec<u8>>> = vec![None; blk.k + blk.m];
        for (i, pn) in blk.pns.iter().enumerate() {
            if let Some(p) = self.received.get(pn) {
                if p.len() + 2 > shard_len {
                    blk.done = true; // inconsistent block; give up
                    return Vec::new();
                }
                shards[i] = Some(to_shard(p, shard_len));
            }
        }
        for (idx, par) in &blk.repairs {
            shards[blk.k + idx] = Some(par.clone());
        }
        blk.done = true;
        if ReedSolomon::new(blk.k, blk.m)
            .reconstruct(&mut shards)
            .is_err()
        {
            return Vec::new();
        }
        let mut out = Vec::new();
        for i in missing {
            let s = shards[i].take().unwrap();
            let len = u16::from_be_bytes([s[0], s[1]]) as usize;
            if len + 2 > s.len() {
                continue;
            }
            let payload = s[2..2 + len].to_vec();
            self.received.insert(blk.pns[i], payload.clone());
            out.push((blk.pns[i], payload));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_redundancy() {
        assert_eq!(adaptive_m(16, 0.0), 0);
        assert_eq!(adaptive_m(16, 0.01), 1);
        assert_eq!(adaptive_m(16, 0.10), 4);
        assert_eq!(adaptive_m(16, 0.40), 8);
    }

    #[test]
    fn recovers_lost_packets_of_different_sizes() {
        let mut enc = FecEncoder::default();
        let pkts: Vec<(u64, Vec<u8>)> = (0..8)
            .map(|i| (100 + i * 2, vec![i as u8; 50 + i as usize * 10]))
            .collect();
        for (pn, p) in &pkts {
            enc.add(*pn, p);
        }
        let repairs = enc.flush(3);
        assert_eq!(repairs.len(), 3);

        let mut dec = FecDecoder::default();
        // Lose packets 1, 4 and 7.
        for (i, (pn, p)) in pkts.iter().enumerate() {
            if ![1, 4, 7].contains(&i) {
                assert!(dec.on_source(*pn, p).is_empty());
            }
        }
        let mut got = dec.on_repair(&repairs[0]).unwrap();
        assert!(got.is_empty(), "1 repair cannot fix 3 losses");
        got.extend(dec.on_repair(&repairs[2]).unwrap());
        assert!(got.is_empty());
        got.extend(dec.on_repair(&repairs[1]).unwrap());
        got.sort();
        let want: Vec<_> = [1, 4, 7].iter().map(|&i| pkts[i].clone()).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn repair_before_sources() {
        let mut enc = FecEncoder::default();
        for pn in 0..4u64 {
            enc.add(pn, &[pn as u8; 30]);
        }
        let r = enc.flush(1);
        let mut dec = FecDecoder::default();
        assert!(dec.on_repair(&r[0]).unwrap().is_empty());
        dec.on_source(0, &[0; 30]);
        dec.on_source(1, &[1; 30]);
        let got = dec.on_source(3, &[3; 30]);
        assert_eq!(got, vec![(2, vec![2u8; 30])]);
    }
}
