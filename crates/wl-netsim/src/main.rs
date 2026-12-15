//! `wl-netsim`: put a bad network between two UDP programs, no root needed.
//!
//! ```text
//! wl-netsim --listen 127.0.0.1:9001 --upstream 127.0.0.1:9000 --loss 10 --delay 20ms
//! ```

use clap::Parser;
use std::net::SocketAddr;
use std::time::Duration;
use wl_netsim::LinkConfig;

#[derive(Parser)]
#[command(version, about = "Lossy UDP relay for testing WeakLink")]
struct Args {
    /// Address clients send to.
    #[arg(long)]
    listen: SocketAddr,
    /// Real server address.
    #[arg(long)]
    upstream: SocketAddr,
    /// Loss rate in percent, applied in each direction.
    #[arg(long, default_value_t = 0.0)]
    loss: f64,
    /// Mean loss burst duration, e.g. 50ms (0 = independent random loss).
    #[arg(long, value_parser = parse_dur, default_value = "0ms")]
    burst: Duration,
    /// One-way delay, e.g. 20ms.
    #[arg(long, value_parser = parse_dur, default_value = "0ms")]
    delay: Duration,
    /// Extra random one-way delay in [0, jitter].
    #[arg(long, value_parser = parse_dur, default_value = "0ms")]
    jitter: Duration,
    /// Allow jitter to reorder packets (like tc netem).
    #[arg(long)]
    reorder: bool,
    /// Bottleneck rate in Mbit/s (each direction).
    #[arg(long)]
    rate_mbit: Option<f64>,
    #[arg(long, default_value_t = 1)]
    seed: u64,
}

fn parse_dur(s: &str) -> Result<Duration, String> {
    let (num, mul) = if let Some(n) = s.strip_suffix("ms") {
        (n, 1e-3)
    } else if let Some(n) = s.strip_suffix("us") {
        (n, 1e-6)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1.0)
    } else {
        (s, 1e-3)
    };
    num.parse::<f64>()
        .map(|v| Duration::from_secs_f64(v * mul))
        .map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let a = Args::parse();
    let link = LinkConfig {
        loss: a.loss / 100.0,
        burst: a.burst,
        delay: a.delay,
        jitter: a.jitter,
        reorder: a.reorder,
        rate_bps: a.rate_mbit.map(|m| (m * 1e6) as u64),
        seed: a.seed,
        ..Default::default()
    };
    eprintln!(
        "wl-netsim: {} -> {}  loss={}% burst={:?} delay={:?} jitter={:?} rate={:?} Mbit/s",
        a.listen, a.upstream, a.loss, a.burst, a.delay, a.jitter, a.rate_mbit
    );
    let mut down = link.clone();
    down.seed = a.seed.wrapping_add(1_000_003);
    wl_netsim::run_proxy(a.listen, a.upstream, link, down).await?;
    Ok(())
}
