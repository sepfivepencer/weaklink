//! Wire format.
//!
//! Every UDP datagram carries exactly one WeakLink packet:
//!
//! ```text
//! +--------+----------------+-------------------+---------------------+
//! | flags  | connection id  | packet number     | frames ...          |
//! | 1 byte | 8 bytes        | varint (1-8 B)    | until end of packet |
//! +--------+----------------+-------------------+---------------------+
//! flags = version (high 4 bits) | packet type (low 4 bits)
//! ```
//!
//! Like QUIC, a packet is just an envelope: the useful content lives in
//! *frames* (ACK, STREAM, ...), and one packet can carry several frames.
//! That lets an ACK ride along with data for free ("piggybacking").
//!
//! Packet numbers go up by one for **every** packet sent and are never
//! reused, even for retransmissions. Data has its own numbering: the byte
//! *offset* in the stream. Splitting the two is the key QUIC trick that
//! removes "retransmission ambiguity" (see `docs/stage1-concepts.md`).

use crate::varint;
use std::fmt;

/// Protocol version carried in the high nibble of the first byte.
pub const VERSION: u8 = 1;

/// Largest datagram we ever send. 1200 bytes is QUIC's minimum and fits
/// through almost every real path (IPv6 min MTU is 1280, minus IP+UDP headers).
/// Stage 5's `wl-doctor` will probe the real path MTU.
pub const MAX_DATAGRAM: usize = 1200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    Truncated,
    BadVersion(u8),
    BadPacketType(u8),
    BadFrameType(u64),
    Invalid(&'static str),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for DecodeError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketType {
    /// Handshake packets (carry HELLO frames).
    Initial = 0,
    /// Everything after the handshake.
    Data = 1,
    /// FEC repair packet (Stage 3). Body is not frames, see `fec.rs`.
    Repair = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub ty: PacketType,
    pub conn_id: u64,
    pub pn: u64,
}

impl Header {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push((VERSION << 4) | self.ty as u8);
        out.extend_from_slice(&self.conn_id.to_be_bytes());
        varint::write(out, self.pn);
    }

    pub fn decode(buf: &mut &[u8]) -> Result<Header, DecodeError> {
        if buf.len() < 9 {
            return Err(DecodeError::Truncated);
        }
        let flags = buf[0];
        if flags >> 4 != VERSION {
            return Err(DecodeError::BadVersion(flags >> 4));
        }
        let ty = match flags & 0x0f {
            0 => PacketType::Initial,
            1 => PacketType::Data,
            2 => PacketType::Repair,
            t => return Err(DecodeError::BadPacketType(t)),
        };
        let conn_id = u64::from_be_bytes(buf[1..9].try_into().unwrap());
        *buf = &buf[9..];
        let pn = varint::read(buf)?;
        Ok(Header { ty, conn_id, pn })
    }

    /// Peek only the connection id, used by the endpoint to route a datagram.
    pub fn peek_conn_id(buf: &[u8]) -> Option<u64> {
        buf.get(1..9)
            .map(|b| u64::from_be_bytes(b.try_into().unwrap()))
    }
}

mod frame_type {
    pub const PADDING: u64 = 0x00;
    pub const PING: u64 = 0x01;
    pub const ACK: u64 = 0x02;
    pub const MAX_DATA: u64 = 0x03;
    pub const STREAM: u64 = 0x08;
    pub const STREAM_FIN: u64 = 0x09;
    pub const HELLO: u64 = 0x10;
    pub const HANDSHAKE: u64 = 0x11;
    pub const PATH_CHALLENGE: u64 = 0x1a;
    pub const PATH_RESPONSE: u64 = 0x1b;
    pub const LOSS_REPORT: u64 = 0x20;
    pub const CLOSE: u64 = 0x1c;
}

/// An ACK frame: "here are the packet numbers I have received".
///
/// `ranges` are inclusive `(low, high)` pairs sorted from the highest
/// packet number down, so `ranges[0].1` is the largest acknowledged.
/// Ranges let one ACK describe holes, which is what makes *selective*
/// repeat possible: the sender learns exactly which packets went missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckFrame {
    /// How long the receiver held this ACK before sending it, in microseconds.
    /// The sender subtracts it from the RTT sample (RFC 9002 §5.3).
    pub ack_delay_us: u64,
    pub ranges: Vec<(u64, u64)>,
}

impl AckFrame {
    pub fn largest(&self) -> u64 {
        self.ranges[0].1
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame<'a> {
    Padding,
    Ping,
    Ack(AckFrame),
    /// Flow control: "you may send stream bytes up to this offset".
    MaxData(u64),
    Stream {
        offset: u64,
        fin: bool,
        data: &'a [u8],
    },
    /// Handshake hello. `max_data` is the initial flow-control credit.
    Hello {
        version: u64,
        max_data: u64,
    },
    Close {
        code: u64,
    },
    /// A Noise handshake message (Stage 4); its payload is a HELLO frame.
    Handshake(&'a [u8]),
    /// "Can you hear me at this address?" (RFC 9000 §8.2). 8 random bytes.
    PathChallenge([u8; 8]),
    /// Echo of a PATH_CHALLENGE, proving the sender owns the address.
    PathResponse([u8; 8]),
    /// Receiver's view of the raw packet loss rate, in 1/1000.
    /// Drives the sender's FEC redundancy (Stage 3).
    LossReport(u64),
}

impl Frame<'_> {
    /// Does receiving this frame oblige the peer to send an ACK?
    /// (ACK-only packets are not ACKed, otherwise two peers would
    /// ACK each other's ACKs forever.)
    pub fn is_ack_eliciting(&self) -> bool {
        !matches!(
            self,
            Frame::Ack(_) | Frame::Padding | Frame::Close { .. } | Frame::LossReport(_)
        )
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Frame::Padding => out.push(0),
            Frame::Ping => varint::write(out, frame_type::PING),
            Frame::Ack(ack) => encode_ack(ack, out),
            Frame::MaxData(m) => {
                varint::write(out, frame_type::MAX_DATA);
                varint::write(out, *m);
            }
            Frame::Stream { offset, fin, data } => {
                Frame::encode_stream_header(*offset, data.len(), *fin, out);
                out.extend_from_slice(data);
            }
            Frame::Hello { version, max_data } => {
                varint::write(out, frame_type::HELLO);
                varint::write(out, *version);
                varint::write(out, *max_data);
            }
            Frame::Close { code } => {
                varint::write(out, frame_type::CLOSE);
                varint::write(out, *code);
            }
            Frame::Handshake(m) => {
                varint::write(out, frame_type::HANDSHAKE);
                varint::write(out, m.len() as u64);
                out.extend_from_slice(m);
            }
            Frame::PathChallenge(d) => {
                varint::write(out, frame_type::PATH_CHALLENGE);
                out.extend_from_slice(d);
            }
            Frame::PathResponse(d) => {
                varint::write(out, frame_type::PATH_RESPONSE);
                out.extend_from_slice(d);
            }
            Frame::LossReport(p) => {
                varint::write(out, frame_type::LOSS_REPORT);
                varint::write(out, *p);
            }
        }
    }

    /// Write only the header of a STREAM frame; the caller appends `len`
    /// data bytes. Lets the sender copy data directly into the packet.
    pub fn encode_stream_header(offset: u64, len: usize, fin: bool, out: &mut Vec<u8>) {
        let ty = if fin {
            frame_type::STREAM_FIN
        } else {
            frame_type::STREAM
        };
        varint::write(out, ty);
        varint::write(out, offset);
        varint::write(out, len as u64);
    }

    /// Bytes a STREAM frame header takes (type + offset + length), so the
    /// packet builder can work out how much payload still fits.
    pub fn stream_overhead(offset: u64, len: usize) -> usize {
        1 + varint::len(offset) + varint::len(len as u64)
    }
}

/// ACK encoding follows RFC 9000 §19.3:
/// Largest, Delay, RangeCount, FirstRange, then (Gap, RangeLen) pairs.
fn encode_ack(ack: &AckFrame, out: &mut Vec<u8>) {
    let (first_lo, first_hi) = ack.ranges[0];
    varint::write(out, frame_type::ACK);
    varint::write(out, first_hi);
    varint::write(out, ack.ack_delay_us);
    varint::write(out, (ack.ranges.len() - 1) as u64);
    varint::write(out, first_hi - first_lo);
    let mut prev_lo = first_lo;
    for &(lo, hi) in &ack.ranges[1..] {
        // gap = number of missing packets between ranges, minus one
        varint::write(out, prev_lo - hi - 2);
        varint::write(out, hi - lo);
        prev_lo = lo;
    }
}

fn decode_ack(buf: &mut &[u8]) -> Result<AckFrame, DecodeError> {
    let largest = varint::read(buf)?;
    let ack_delay_us = varint::read(buf)?;
    let count = varint::read(buf)?;
    let first = varint::read(buf)?;
    if first > largest {
        return Err(DecodeError::Invalid("ack range below zero"));
    }
    if count > 256 {
        return Err(DecodeError::Invalid("too many ack ranges"));
    }
    let mut ranges = Vec::with_capacity(count as usize + 1);
    let mut lo = largest - first;
    ranges.push((lo, largest));
    for _ in 0..count {
        let gap = varint::read(buf)?;
        let len = varint::read(buf)?;
        let hi = lo
            .checked_sub(gap + 2)
            .ok_or(DecodeError::Invalid("ack gap below zero"))?;
        lo = hi
            .checked_sub(len)
            .ok_or(DecodeError::Invalid("ack range below zero"))?;
        ranges.push((lo, hi));
    }
    Ok(AckFrame {
        ack_delay_us,
        ranges,
    })
}

/// Iterator over the frames of a packet payload. Frames borrow from the
/// datagram buffer, so STREAM data is not copied until it is reassembled.
pub struct Frames<'a> {
    buf: &'a [u8],
}

impl<'a> Frames<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Frames { buf }
    }
}

impl<'a> Iterator for Frames<'a> {
    type Item = Result<Frame<'a>, DecodeError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.is_empty() {
            return None;
        }
        let r = decode_frame(&mut self.buf);
        if r.is_err() {
            self.buf = &[];
        }
        Some(r)
    }
}

fn decode_frame<'a>(buf: &mut &'a [u8]) -> Result<Frame<'a>, DecodeError> {
    let ty = varint::read(buf)?;
    Ok(match ty {
        frame_type::PADDING => Frame::Padding,
        frame_type::PING => Frame::Ping,
        frame_type::ACK => Frame::Ack(decode_ack(buf)?),
        frame_type::MAX_DATA => Frame::MaxData(varint::read(buf)?),
        frame_type::STREAM | frame_type::STREAM_FIN => {
            let offset = varint::read(buf)?;
            let len = varint::read(buf)? as usize;
            if buf.len() < len {
                return Err(DecodeError::Truncated);
            }
            let (data, rest) = buf.split_at(len);
            *buf = rest;
            if offset
                .checked_add(len as u64)
                .is_none_or(|end| end > varint::MAX)
            {
                return Err(DecodeError::Invalid("stream offset overflow"));
            }
            Frame::Stream {
                offset,
                fin: ty == frame_type::STREAM_FIN,
                data,
            }
        }
        frame_type::HELLO => Frame::Hello {
            version: varint::read(buf)?,
            max_data: varint::read(buf)?,
        },
        frame_type::CLOSE => Frame::Close {
            code: varint::read(buf)?,
        },
        frame_type::HANDSHAKE => {
            let len = varint::read(buf)? as usize;
            if buf.len() < len {
                return Err(DecodeError::Truncated);
            }
            let (m, rest) = buf.split_at(len);
            *buf = rest;
            Frame::Handshake(m)
        }
        frame_type::PATH_CHALLENGE | frame_type::PATH_RESPONSE => {
            if buf.len() < 8 {
                return Err(DecodeError::Truncated);
            }
            let d: [u8; 8] = buf[..8].try_into().unwrap();
            *buf = &buf[8..];
            if ty == frame_type::PATH_CHALLENGE {
                Frame::PathChallenge(d)
            } else {
                Frame::PathResponse(d)
            }
        }
        frame_type::LOSS_REPORT => Frame::LossReport(varint::read(buf)?.min(1000)),
        other => return Err(DecodeError::BadFrameType(other)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let h = Header {
            ty: PacketType::Data,
            conn_id: 0xdead_beef_0123_4567,
            pn: 300,
        };
        let mut out = Vec::new();
        h.encode(&mut out);
        assert_eq!(Header::peek_conn_id(&out), Some(h.conn_id));
        let mut s = out.as_slice();
        assert_eq!(Header::decode(&mut s).unwrap(), h);
        assert!(s.is_empty());
    }

    #[test]
    fn frames_roundtrip() {
        let data = b"hello weak link";
        let frames = vec![
            Frame::Hello {
                version: 1,
                max_data: 1 << 20,
            },
            Frame::Ack(AckFrame {
                ack_delay_us: 1234,
                ranges: vec![(90, 100), (50, 80), (0, 0)],
            }),
            Frame::Stream {
                offset: 70_000,
                fin: true,
                data,
            },
            Frame::MaxData(42),
            Frame::Ping,
            Frame::Close { code: 7 },
            Frame::LossReport(42),
            Frame::Handshake(b"noise message"),
            Frame::PathChallenge([1, 2, 3, 4, 5, 6, 7, 8]),
            Frame::PathResponse([8, 7, 6, 5, 4, 3, 2, 1]),
            Frame::Padding,
        ];
        let mut out = Vec::new();
        for f in &frames {
            f.encode(&mut out);
        }
        let decoded: Vec<_> = Frames::new(&out).collect::<Result<_, _>>().unwrap();
        assert_eq!(decoded, frames);
    }

    #[test]
    fn rejects_garbage_ack() {
        // largest=1, first range=5 would go below zero
        let mut out = Vec::new();
        for v in [frame_type::ACK, 1, 0, 0, 5] {
            varint::write(&mut out, v);
        }
        assert!(Frames::new(&out).next().unwrap().is_err());
    }

    #[test]
    fn stream_overhead_matches_encoding() {
        let mut out = Vec::new();
        let data = [0u8; 1000];
        Frame::Stream {
            offset: 1 << 20,
            fin: false,
            data: &data,
        }
        .encode(&mut out);
        assert_eq!(out.len(), Frame::stream_overhead(1 << 20, 1000) + 1000);
    }
}
