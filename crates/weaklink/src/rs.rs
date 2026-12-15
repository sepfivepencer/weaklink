//! Systematic Reed-Solomon erasure code over GF(256).
//!
//! We have `k` data shards (packets). We add `m` parity shards so that
//! **any** `k` of the `k + m` shards are enough to rebuild all the data.
//!
//! Construction (the one used by Backblaze, klauspost/reedsolomon, ...):
//!
//! 1. Build an (k+m) x k Vandermonde matrix V. Any k rows are invertible.
//! 2. Multiply by the inverse of its top k x k block: G = V * (V_top)^-1.
//!    The top of G is now the identity, so encoding leaves the data shards
//!    unchanged ("systematic"), and the bottom m rows say how to mix data
//!    shards into parity. Any k rows of G are still invertible.
//! 3. Encode: parity_j = sum_i G[k+j][i] * data_i   (all in GF(256)).
//! 4. Decode: take any k shards that survived, select the same k rows of G,
//!    invert that k x k matrix, and multiply by the shards to get the data.
//!
//! Erasure (we know *which* packets are missing, thanks to packet numbers)
//! is much easier than error correction: m parity shards fix m losses.

use crate::gf256::{mul_add_slice, Matrix};

#[derive(Debug, Clone)]
pub struct ReedSolomon {
    k: usize,
    m: usize,
    gen: Matrix,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RsError {
    TooFewShards,
    BadShardSize,
}

impl ReedSolomon {
    pub fn new(k: usize, m: usize) -> Self {
        assert!(k > 0 && k + m <= 256, "k={k} m={m}");
        let v = Matrix::vandermonde(k + m, k);
        let top: Vec<usize> = (0..k).collect();
        let top_inv = v
            .select_rows(&top)
            .invert()
            .expect("vandermonde top is invertible");
        ReedSolomon {
            k,
            m,
            gen: v.mul(&top_inv),
        }
    }

    pub fn k(&self) -> usize {
        self.k
    }
    pub fn m(&self) -> usize {
        self.m
    }

    /// Compute `m` parity shards from `k` equal-length data shards.
    pub fn encode(&self, data: &[&[u8]]) -> Vec<Vec<u8>> {
        assert_eq!(data.len(), self.k);
        let len = data[0].len();
        (0..self.m)
            .map(|j| {
                let mut p = vec![0u8; len];
                for (i, d) in data.iter().enumerate() {
                    mul_add_slice(&mut p, d, self.gen.get(self.k + j, i));
                }
                p
            })
            .collect()
    }

    /// `shards` has k + m slots (data first, then parity); `None` = lost.
    /// On success every data slot is filled in.
    pub fn reconstruct(&self, shards: &mut [Option<Vec<u8>>]) -> Result<(), RsError> {
        assert_eq!(shards.len(), self.k + self.m);
        if shards[..self.k].iter().all(Option::is_some) {
            return Ok(());
        }
        let present: Vec<usize> = (0..shards.len())
            .filter(|&i| shards[i].is_some())
            .take(self.k)
            .collect();
        if present.len() < self.k {
            return Err(RsError::TooFewShards);
        }
        let len = shards[present[0]].as_ref().unwrap().len();
        if present
            .iter()
            .any(|&i| shards[i].as_ref().unwrap().len() != len)
        {
            return Err(RsError::BadShardSize);
        }
        // sub * data = received  =>  data = sub^-1 * received
        let sub = self.gen.select_rows(&present);
        let dec = sub.invert().expect("any k rows are invertible");
        for d in 0..self.k {
            if shards[d].is_some() {
                continue;
            }
            let mut out = vec![0u8; len];
            for (col, &src) in present.iter().enumerate() {
                mul_add_slice(&mut out, shards[src].as_ref().unwrap(), dec.get(d, col));
            }
            shards[d] = Some(out);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shards(k: usize, len: usize) -> Vec<Vec<u8>> {
        (0..k)
            .map(|i| (0..len).map(|j| (i * 37 + j * 11) as u8).collect())
            .collect()
    }

    #[test]
    fn generator_is_systematic() {
        let rs = ReedSolomon::new(4, 2);
        for r in 0..4 {
            for c in 0..4 {
                assert_eq!(rs.gen.get(r, c), u8::from(r == c));
            }
        }
    }

    #[test]
    fn recovers_any_m_erasures() {
        let (k, m) = (6, 3);
        let rs = ReedSolomon::new(k, m);
        let data = shards(k, 100);
        let refs: Vec<&[u8]> = data.iter().map(|v| v.as_slice()).collect();
        let parity = rs.encode(&refs);
        // Try every way of losing exactly m of the k+m shards.
        let n = k + m;
        for mask in 0u32..(1 << n) {
            if mask.count_ones() as usize != m {
                continue;
            }
            let mut s: Vec<Option<Vec<u8>>> = data
                .iter()
                .chain(parity.iter())
                .enumerate()
                .map(|(i, v)| (mask & (1 << i) == 0).then(|| v.clone()))
                .collect();
            rs.reconstruct(&mut s).unwrap();
            for i in 0..k {
                assert_eq!(s[i].as_ref().unwrap(), &data[i], "mask {mask:b}");
            }
        }
    }

    #[test]
    fn too_many_losses() {
        let rs = ReedSolomon::new(3, 1);
        let mut s = vec![None, None, Some(vec![1]), Some(vec![2])];
        assert_eq!(rs.reconstruct(&mut s), Err(RsError::TooFewShards));
    }
}
