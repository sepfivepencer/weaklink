//! wl-doctor: find out why a network path is slow or broken, and say so
//! in plain words. See `wl-doctor check --help`.

pub mod analysis;
pub mod check;
pub mod dns;
pub mod echo;
pub mod report;
pub mod stun;
