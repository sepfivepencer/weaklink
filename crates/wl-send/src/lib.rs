//! Shared bits of the `wl-send` / `wl-recv` file transfer tools.
//!
//! Stage 1 wire format on top of the WeakLink stream (sender -> receiver):
//!
//! ```text
//! "WLS1" | name_len: u16 | name | size: u64 | file bytes ...  FIN
//! ```
//!
//! The receiver answers with the SHA-256 of what it wrote (32 bytes) so
//! the sender can prove end-to-end integrity. Stage 5 adds resume.

pub const MAGIC: &[u8; 4] = b"WLS1";

pub fn human_bytes(n: f64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.2} {}", UNITS[i])
}

pub fn print_stats(label: &str, s: &weaklink::Stats, rtt: &weaklink::rtt::RttEstimator) {
    let loss = if s.packets_sent > 0 {
        100.0 * s.packets_lost as f64 / s.packets_sent as f64
    } else {
        0.0
    };
    eprintln!(
        "{label}: sent {} pkts, recv {} pkts, declared lost {} ({loss:.1}%), \
         retransmitted {}, probes {}, srtt {:.1} ms, rttvar {:.1} ms, min_rtt {:.1} ms",
        s.packets_sent,
        s.packets_received,
        s.packets_lost,
        human_bytes(s.stream_bytes_retransmitted as f64),
        s.pto_count,
        rtt.smoothed().as_secs_f64() * 1e3,
        rtt.rttvar().as_secs_f64() * 1e3,
        rtt.min().as_secs_f64() * 1e3,
    );
}
