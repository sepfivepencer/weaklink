//! `wl-doctor serve` runs the echo service; `wl-doctor check` diagnoses.

use clap::{Parser, Subcommand};
use std::io::IsTerminal;
use std::net::SocketAddr;
use std::time::Duration;
use wl_doctor::check::{run, CheckOpts};
use wl_doctor::report::Level;

#[derive(Parser)]
#[command(
    version,
    about = "Explain, in plain words, why a network path is slow or broken"
)]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the echo service other machines check against (UDP + TCP).
    Serve {
        #[arg(long, default_value = "0.0.0.0:9100")]
        listen: SocketAddr,
    },
    /// Check DNS, UDP egress, NAT, loss, jitter, MTU and resets.
    Check {
        /// Host name to resolve and reach over TCP (default: example.com for DNS).
        host: Option<String>,
        /// TCP port to try on HOST.
        #[arg(long, default_value_t = 443)]
        tcp_port: u16,
        /// A `wl-doctor serve` address, e.g. myserver:9100. Enables the
        /// loss, jitter, MTU and reset checks.
        #[arg(long)]
        echo: Option<String>,
        /// TCP echo address, if different from --echo.
        #[arg(long)]
        tcp_echo: Option<String>,
        /// Number of UDP probes.
        #[arg(long, default_value_t = 500)]
        probes: u32,
        /// Milliseconds between probes.
        #[arg(long, default_value_t = 10)]
        interval_ms: u64,
        /// Also try a real WeakLink handshake with this server (wl-recv).
        #[arg(long)]
        weaklink: Option<String>,
        /// The WeakLink server's public key, if it encrypts.
        #[arg(long)]
        server_pub: Option<String>,
        /// Skip checks that need the public internet (DNS, STUN).
        #[arg(long)]
        offline: bool,
        /// Colors: auto, always or never.
        #[arg(long, default_value = "auto")]
        color: String,
    },
}

fn parse_key(s: &str) -> anyhow::Result<[u8; 32]> {
    let s = s.trim();
    anyhow::ensure!(s.len() == 64, "a key is 64 hex characters");
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)?;
    }
    Ok(k)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match Args::parse().cmd {
        Cmd::Serve { listen } => wl_doctor::echo::serve(listen).await?,
        Cmd::Check {
            host,
            tcp_port,
            echo,
            tcp_echo,
            probes,
            interval_ms,
            weaklink,
            server_pub,
            offline,
            color,
        } => {
            let opts = CheckOpts {
                host,
                tcp_port,
                echo,
                tcp_echo,
                probes,
                interval: Duration::from_millis(interval_ms),
                weaklink,
                server_pub: server_pub.as_deref().map(parse_key).transpose()?,
                offline,
            };
            eprintln!(
                "checking... (about {} s)",
                5 + probes as u64 * interval_ms / 1000
            );
            let report = run(&opts).await;
            let color = match color.as_str() {
                "always" => true,
                "never" => false,
                _ => std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
            };
            print!("{}", report.render(color));
            if report.worst() == Level::Bad {
                std::process::exit(2);
            }
        }
    }
    Ok(())
}
