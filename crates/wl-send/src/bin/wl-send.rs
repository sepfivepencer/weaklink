//! Send a file over WeakLink: `wl-send <file> <host:port>`.

use anyhow::{bail, Context};
use clap::Parser;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::time::Instant;
use tokio::io::AsyncReadExt;
use weaklink::WlStream;
use wl_send::{human_bytes, print_stats, MAGIC};

#[derive(Parser)]
#[command(version, about = "Send a file over WeakLink")]
struct Args {
    file: PathBuf,
    /// Receiver address, e.g. 127.0.0.1:9000
    addr: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let a = Args::parse();
    let addr = tokio::net::lookup_host(&a.addr)
        .await?
        .next()
        .context("could not resolve address")?;
    let mut file = tokio::fs::File::open(&a.file)
        .await
        .with_context(|| format!("open {}", a.file.display()))?;
    let size = file.metadata().await?.len();
    let name = a
        .file
        .file_name()
        .context("not a file")?
        .to_string_lossy()
        .into_owned();

    let t0 = Instant::now();
    let mut s = WlStream::connect(addr).await.context("handshake failed")?;
    eprintln!("connected to {addr} in {:?}", t0.elapsed());

    let mut header = MAGIC.to_vec();
    header.extend_from_slice(&(name.len() as u16).to_be_bytes());
    header.extend_from_slice(name.as_bytes());
    header.extend_from_slice(&size.to_be_bytes());
    s.write_all(&header).await?;

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let t1 = Instant::now();
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        s.write_all(&buf[..n]).await?;
    }
    s.finish().await?;
    let elapsed = t1.elapsed().as_secs_f64();

    let mut theirs = [0u8; 32];
    let mut got = 0;
    while got < 32 {
        let n = s.read(&mut theirs[got..]).await?;
        if n == 0 {
            bail!("receiver closed before sending checksum");
        }
        got += n;
    }
    // Read to EOF so our ACK of the receiver's FIN goes out before we close.
    while s.read(&mut buf).await? > 0 {}
    let ours: [u8; 32] = hasher.finalize().into();
    print_stats("sender", &s.stats(), &s.rtt());
    s.close().await;
    if ours != theirs {
        bail!("CHECKSUM MISMATCH: transfer corrupted");
    }
    println!(
        "sent {name}: {} in {elapsed:.2}s = {}/s ({:.2} Mbit/s), sha256 ok",
        human_bytes(size as f64),
        human_bytes(size as f64 / elapsed),
        size as f64 * 8.0 / elapsed / 1e6
    );
    Ok(())
}
