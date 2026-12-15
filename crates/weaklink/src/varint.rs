//! Variable-length integers, borrowed from QUIC (RFC 9000 §16).
//!
//! The two high bits of the first byte say how long the number is:
//!
//! | prefix | bytes | usable bits | max value            |
//! |--------|-------|-------------|----------------------|
//! | `00`   | 1     | 6           | 63                   |
//! | `01`   | 2     | 14          | 16_383               |
//! | `10`   | 4     | 30          | 1_073_741_823        |
//! | `11`   | 8     | 62          | 4_611_686_018_427_387_903 |
//!
//! Small numbers (most ACK gaps, frame lengths) cost one or two bytes instead
//! of eight, which matters when every header byte is stolen from payload.

use crate::packet::DecodeError;

/// Largest value a varint can hold (2^62 - 1).
pub const MAX: u64 = (1 << 62) - 1;

/// How many bytes `v` takes on the wire.
pub fn len(v: u64) -> usize {
    match v {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=1_073_741_823 => 4,
        _ => 8,
    }
}

/// Append `v` to `out`. Panics if `v > MAX` (a programming error, not a wire error).
pub fn write(out: &mut Vec<u8>, v: u64) {
    assert!(v <= MAX, "varint overflow: {v}");
    match len(v) {
        1 => out.push(v as u8),
        2 => out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes()),
        4 => out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Read a varint from the front of `buf`, advancing it.
pub fn read(buf: &mut &[u8]) -> Result<u64, DecodeError> {
    let first = *buf.first().ok_or(DecodeError::Truncated)?;
    let n = 1usize << (first >> 6);
    if buf.len() < n {
        return Err(DecodeError::Truncated);
    }
    let mut v = u64::from(first & 0x3f);
    for b in &buf[1..n] {
        v = (v << 8) | u64::from(*b);
    }
    *buf = &buf[n..];
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_boundaries() {
        for v in [0, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, MAX] {
            let mut out = Vec::new();
            write(&mut out, v);
            assert_eq!(out.len(), len(v));
            let mut s = out.as_slice();
            assert_eq!(read(&mut s).unwrap(), v);
            assert!(s.is_empty());
        }
    }

    #[test]
    fn rfc9000_examples() {
        // Examples from RFC 9000 Appendix A.1.
        let cases: [(&[u8], u64); 4] = [
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
                151_288_809_941_952_652,
            ),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0x7b, 0xbd], 15_293),
            (&[0x25], 37),
        ];
        for (bytes, v) in cases {
            let mut s = bytes;
            assert_eq!(read(&mut s).unwrap(), v);
        }
    }

    #[test]
    fn truncated() {
        let mut s: &[u8] = &[0x40];
        assert!(read(&mut s).is_err());
    }
}
