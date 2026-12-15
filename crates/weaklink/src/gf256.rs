//! Arithmetic in the finite field GF(2^8), the 256-element field that
//! Reed-Solomon codes (RAID-6, QR codes, CDs, ...) work in.
//!
//! * Elements are bytes.
//! * Addition is XOR (so a + a = 0 and subtraction is also XOR).
//! * Multiplication is polynomial multiplication modulo the irreducible
//!   polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
//!
//! Because 2 (the polynomial x) generates every non-zero element, we can
//! multiply with log/exp tables:  a * b = exp[log a + log b].
//! Every non-zero element has an inverse, so we can divide, and so we can
//! run Gaussian elimination exactly like with real numbers, with no
//! rounding errors at all.

const POLY: u16 = 0x11d;

struct Tables {
    exp: [u8; 512],
    log: [u8; 256],
}

const fn build() -> Tables {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= POLY;
        }
        i += 1;
    }
    // Duplicate so exp[log a + log b] never needs a "mod 255".
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    Tables { exp, log }
}

static T: Tables = build();

#[inline]
pub fn add(a: u8, b: u8) -> u8 {
    a ^ b
}

#[inline]
pub fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        T.exp[T.log[a as usize] as usize + T.log[b as usize] as usize]
    }
}

#[inline]
pub fn inv(a: u8) -> u8 {
    assert!(a != 0, "0 has no inverse");
    T.exp[255 - T.log[a as usize] as usize]
}

#[inline]
pub fn div(a: u8, b: u8) -> u8 {
    mul(a, inv(b))
}

/// a^n
pub fn pow(a: u8, n: usize) -> u8 {
    if n == 0 {
        return 1;
    }
    if a == 0 {
        return 0;
    }
    T.exp[(T.log[a as usize] as usize * n) % 255]
}

/// dst[i] ^= c * src[i]  — the inner loop of both encoding and decoding.
pub fn mul_add_slice(dst: &mut [u8], src: &[u8], c: u8) {
    if c == 0 {
        return;
    }
    if c == 1 {
        for (d, s) in dst.iter_mut().zip(src) {
            *d ^= s;
        }
        return;
    }
    // Precompute c * x for all x: one table lookup per byte afterwards.
    let mut table = [0u8; 256];
    for (x, t) in table.iter_mut().enumerate() {
        *t = mul(c, x as u8);
    }
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= table[*s as usize];
    }
}

/// A small dense matrix over GF(256).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Matrix {
    pub rows: usize,
    pub cols: usize,
    data: Vec<u8>,
}

impl Matrix {
    pub fn zero(rows: usize, cols: usize) -> Self {
        Matrix {
            rows,
            cols,
            data: vec![0; rows * cols],
        }
    }

    pub fn identity(n: usize) -> Self {
        let mut m = Self::zero(n, n);
        for i in 0..n {
            m.set(i, i, 1);
        }
        m
    }

    /// Vandermonde matrix: row i is [1, x_i, x_i^2, ..., x_i^(cols-1)]
    /// with x_i = i. Any `cols` of its rows form an invertible matrix
    /// (its determinant is the product of (x_j - x_i), never zero for
    /// distinct x's), which is exactly the "any k of n" property we need.
    pub fn vandermonde(rows: usize, cols: usize) -> Self {
        let mut m = Self::zero(rows, cols);
        for r in 0..rows {
            for c in 0..cols {
                m.set(r, c, pow(r as u8, c));
            }
        }
        m
    }

    pub fn get(&self, r: usize, c: usize) -> u8 {
        self.data[r * self.cols + c]
    }

    pub fn set(&mut self, r: usize, c: usize, v: u8) {
        self.data[r * self.cols + c] = v;
    }

    pub fn row(&self, r: usize) -> &[u8] {
        &self.data[r * self.cols..(r + 1) * self.cols]
    }

    pub fn mul(&self, other: &Matrix) -> Matrix {
        assert_eq!(self.cols, other.rows);
        let mut out = Matrix::zero(self.rows, other.cols);
        for r in 0..self.rows {
            for c in 0..other.cols {
                let mut acc = 0u8;
                for k in 0..self.cols {
                    acc ^= mul(self.get(r, k), other.get(k, c));
                }
                out.set(r, c, acc);
            }
        }
        out
    }

    /// Rows `rows` as a new matrix.
    pub fn select_rows(&self, rows: &[usize]) -> Matrix {
        let mut out = Matrix::zero(rows.len(), self.cols);
        for (i, &r) in rows.iter().enumerate() {
            out.data[i * self.cols..(i + 1) * self.cols].copy_from_slice(self.row(r));
        }
        out
    }

    /// Gauss-Jordan elimination: [A | I] -> [I | A^-1].
    pub fn invert(&self) -> Option<Matrix> {
        assert_eq!(self.rows, self.cols);
        let n = self.rows;
        let mut a = self.clone();
        let mut b = Matrix::identity(n);
        for col in 0..n {
            // Find a pivot (any non-zero; no "largest pivot" needed: no rounding).
            let p = (col..n).find(|&r| a.get(r, col) != 0)?;
            if p != col {
                for c in 0..n {
                    let (x, y) = (a.get(p, c), a.get(col, c));
                    a.set(p, c, y);
                    a.set(col, c, x);
                    let (x, y) = (b.get(p, c), b.get(col, c));
                    b.set(p, c, y);
                    b.set(col, c, x);
                }
            }
            // Scale the pivot row to make the pivot 1.
            let s = inv(a.get(col, col));
            for c in 0..n {
                a.set(col, c, mul(a.get(col, c), s));
                b.set(col, c, mul(b.get(col, c), s));
            }
            // Eliminate this column from every other row.
            for r in 0..n {
                let f = a.get(r, col);
                if r != col && f != 0 {
                    for c in 0..n {
                        a.set(r, c, add(a.get(r, c), mul(f, a.get(col, c))));
                        b.set(r, c, add(b.get(r, c), mul(f, b.get(col, c))));
                    }
                }
            }
        }
        Some(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_axioms() {
        for a in 0..=255u8 {
            assert_eq!(add(a, a), 0);
            assert_eq!(mul(a, 1), a);
            if a != 0 {
                assert_eq!(mul(a, inv(a)), 1);
            }
            for b in [0u8, 1, 2, 3, 0x53, 0xca, 255] {
                assert_eq!(mul(a, b), mul(b, a));
                if b != 0 {
                    assert_eq!(mul(div(a, b), b), a);
                }
            }
        }
        // Distributive law on a sample.
        for (a, b, c) in [(3u8, 7u8, 200u8), (0x53, 0xca, 0x11)] {
            assert_eq!(mul(a, add(b, c)), add(mul(a, b), mul(a, c)));
        }
    }

    #[test]
    fn known_product() {
        // In GF(2^8) with 0x11d: 0x80 * 2 = 0x100 ^ 0x11d = 0x1d.
        assert_eq!(mul(0x80, 2), 0x1d);
    }

    #[test]
    fn matrix_inverse() {
        let v = Matrix::vandermonde(5, 5);
        let inv = v.invert().unwrap();
        assert_eq!(v.mul(&inv), Matrix::identity(5));
    }
}
