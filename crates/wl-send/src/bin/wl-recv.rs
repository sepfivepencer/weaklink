//! Receive files over WeakLink: `wl-recv --listen 0.0.0.0:9000 --dir ./inbox`.

use anyhow::{bail, Context};
use clap::Parser;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;
use weaklink::{WlListener, WlStream};
use wl_send::{human_bytes, print_stats, MAGIC};

#[derive(Parser)]
#[command(version, about = "Receive files over WeakLink")]
struct Args {
    #[arg(long, default_value = "0.0.0.0:9000")]
    listen: SocketAddr,
    /// Directory to save files into.
    #[arg(long, default_value = ".")]
    dir: PathBuf,
    /// Exit after receiving one file.
    #[arg(long)]
    once: bool,
}

async fn read_exact(s: &mut WlStream, buf: &mut [u8]) -> anyhow::Result<()> {
    let mut got = 0;
    while got < buf.len() {
        let n = s.read(&mut buf[got..]).await?;
        if n == 0 {
            bail!("unexpected end of stream");
        }
        got += n;
    }
    Ok(())
}

async fn receive(mut s: WlStream, dir: &Path) -> anyhow::Result<()> {
    let mut magic = [0u8; 4];
    read_exact(&mut s, &mut magic).await?;
    if &magic != MAGIC {
        bail!("not a wl-send stream");
    }
    let mut len = [0u8; 2];
    read_exact(&mut s, &mut len).await?;
    let mut name = vec![0u8; u16::from_be_bytes(len) as usize];
    read_exact(&mut s, &mut name).await?;
    let name = String::from_utf8(name)?;
    // Never let the sender pick a path outside `dir`.
    let name = Path::new(&name)
        .file_name()
        .context("bad file name")?
        .to_owned();
    let mut size = [0u8; 8];
    read_exact(&mut s, &mut size).await?;
    let size = u64::from_be_bytes(size);

    let path = dir.join(&name);
    let mut f = tokio::fs::File::create(&path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let n = s.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        f.write_all(&buf[..n]).await?;
        total += n as u64;
    }
    f.flush().await?;
    if total != size {
        bail!("expected {size} bytes, got {total}");
    }
    let digest: [u8; 32] = hasher.finalize().into();
    s.write_all(&digest).await?;
    s.finish().await?;
    print_stats("receiver", &s.stats(), &s.rtt());
    eprintln!(
        "received {} ({}) from {}",
        path.display(),
        human_bytes(total as f64),
        s.peer_addr()
    );
    // Linger until the sender closes, so our final ACKs can be repeated.
    s.closed().await;
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let a = Args::parse();
    tokio::fs::create_dir_all(&a.dir).await?;
    let mut l = WlListener::bind(a.listen).await?;
    eprintln!("wl-recv listening on {}", l.local_addr()?);
    loop {
        let s = l.accept().await?;
        if a.once {
            return receive(s, &a.dir).await;
        }
        let dir = a.dir.clone();
        tokio::spawn(async move {
            if let Err(e) = receive(s, &dir).await {
                eprintln!("transfer failed: {e:#}");
            }
        });
    }
}
