//! # WeakLink
//!
//! A reliable byte stream over UDP, designed for lossy links.
//!
//! * [`conn::Connection`] is the protocol state machine (no I/O, no clock).
//! * [`endpoint`] drives it on a tokio UDP socket: [`WlStream`] and [`WlListener`].
//!
//! See `docs/stage1-concepts.md` for a walk-through of the ideas.

pub mod cc;
pub mod conn;
pub mod crypto;
pub mod endpoint;
pub mod fec;
pub mod gf256;
pub mod packet;
pub mod rangeset;
pub mod rs;
pub mod rtt;
pub mod stream;
pub mod sys;
pub mod varint;

pub use cc::CcAlgo;
pub use conn::{CloseReason, Config, Connection, ReadResult, Stats};
pub use endpoint::{WlListener, WlStream};
