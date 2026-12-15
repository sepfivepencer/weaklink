//! Receive files over WeakLink: `wl-recv --listen 0.0.0.0:9000 --dir ./inbox`.

use anyhow::Context;
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use weaklink::crypto;
use weaklink::WlListener;
use wl_send::{human_bytes, load_key, to_hex, Inbox, NetOpts};

#[derive(Parser)]
#[command(version, about = "Receive files over WeakLink")]
struct Args {
    #[arg(long, default_value = "0.0.0.0:9000")]
    listen: SocketAddr,
    /// Directory to save files into. Unfinished files wait there as
    /// `<name>.wlpart` until the sender reconnects.
    #[arg(long, default_value = ".")]
    dir: PathBuf,
    /// Exit after receiving one file.
    #[arg(long)]
    once: bool,
    /// Private key (hex, or a file holding it). Turns on encryption:
    /// senders then need the matching --server-pub.
    #[arg(long)]
    key: Option<String>,
    /// Print a fresh key pair and exit.
    #[arg(long)]
    gen_key: bool,
    #[command(flatten)]
    net: NetOpts,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let a = Args::parse();
    if a.gen_key {
        let (private, public) = crypto::generate_keypair();
        println!("private: {}", to_hex(&private));
        println!("public:  {}", to_hex(&public));
        eprintln!("keep the private key secret: wl-recv --key <private>");
        eprintln!("give senders the public one: wl-send --server-pub <public>");
        return Ok(());
    }
    let mut cfg = a.net.config();
    if let Some(k) = &a.key {
        let private = load_key(k)?;
        cfg.server_private_key = Some(private);
        eprintln!(
            "encryption on; senders use --server-pub {}",
            to_hex(&crypto::public_from_private(&private))
        );
    }
    tokio::fs::create_dir_all(&a.dir).await?;
    let mut l = WlListener::bind_with(a.listen, cfg)
        .await
        .with_context(|| format!("bind {}", a.listen))?;
    eprintln!("wl-recv listening on {}", l.local_addr()?);
    let inbox = Inbox::default();
    loop {
        let s = l.accept().await?;
        let (inbox, dir) = (inbox.clone(), a.dir.clone());
        let task = async move {
            match inbox.receive(s, &dir).await {
                Ok(r) => {
                    let resumed = if r.resumed_from > 0 {
                        format!(", resumed at {}", human_bytes(r.resumed_from as f64))
                    } else {
                        String::new()
                    };
                    eprintln!(
                        "received {} ({}) from {}{resumed}",
                        r.path.display(),
                        human_bytes(r.size as f64),
                        r.peer
                    );
                    true
                }
                Err(e) => {
                    eprintln!("transfer failed: {e:#}");
                    false
                }
            }
        };
        if a.once {
            if task.await {
                return Ok(());
            }
        } else {
            tokio::spawn(task);
        }
    }
}
