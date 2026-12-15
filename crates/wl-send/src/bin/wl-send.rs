//! Send a file over WeakLink: `wl-send <file> <host:port> [--server-pub KEY] [--retry N]`.

use anyhow::Context;
use clap::Parser;
use std::path::PathBuf;
use std::time::Duration;
use wl_send::{human_bytes, load_key, send_file, NetOpts, SendOpts};

#[derive(Parser)]
#[command(version, about = "Send a file over WeakLink (resumes after a drop)")]
struct Args {
    file: PathBuf,
    /// Receiver address, e.g. 127.0.0.1:9000 or host.example:9000
    addr: String,
    /// Receiver's public key (hex, or a file holding it). Turns on
    /// encryption; must match the receiver's --key.
    #[arg(long)]
    server_pub: Option<String>,
    /// Reconnect and resume up to N times after the connection drops.
    #[arg(long, default_value_t = 5)]
    retry: u32,
    #[command(flatten)]
    net: NetOpts,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let a = Args::parse();
    let addr = tokio::net::lookup_host(&a.addr)
        .await?
        .next()
        .context("could not resolve address")?;
    let mut config = a.net.config();
    if let Some(k) = &a.server_pub {
        config.server_public_key = Some(load_key(k)?);
    }
    let opts = SendOpts {
        config,
        retries: a.retry,
        backoff: Duration::from_secs(1),
    };
    let r = send_file(addr, &a.file, &opts).await?;
    let moved = r.size - r.resumed_from;
    let secs = r.elapsed.as_secs_f64();
    let resumed = if r.resumed_from > 0 {
        format!(" (resumed at {})", human_bytes(r.resumed_from as f64))
    } else {
        String::new()
    };
    println!(
        "sent {}: {} in {secs:.2}s = {:.2} Mbit/s{resumed}, {} attempt(s), sha256 ok",
        r.name,
        human_bytes(r.size as f64),
        moved as f64 * 8.0 / secs / 1e6,
        r.attempts,
    );
    Ok(())
}
