//! File transfer over WeakLink, with resume.
//!
//! Wire format (Stage 5, "WLS2"), on one WeakLink stream:
//!
//! ```text
//! sender   -> receiver: "WLS2" | name_len u16 | name | size u64 | file_sha256 [32]
//! receiver -> sender  : have u64 | sha256(first `have` bytes) [32]
//! sender   -> receiver: start u64   (= have if the prefix hashes match, else 0)
//! sender   -> receiver: file[start..size]  FIN
//! receiver -> sender  : sha256(whole file) [32]  FIN
//! ```
//!
//! The receiver writes into `<name>.wlpart` and remembers which file it is
//! in `<name>.wlpart.id` (size + SHA-256). It calls `fsync` every
//! [`CHUNK`] bytes and only ever offers whole, synced chunks for resume, so
//! a crash or power cut cannot make it offer bytes that never hit the disk.
//! The sender still checks the receiver's prefix hash before trusting it:
//! if the sender's file changed, or the partial file is damaged, the
//! transfer quietly starts over from 0. When everything is in, the
//! receiver renames the `.wlpart` to the real name.
//!
//! The idea is the same as HTTP range requests or `rsync --partial`: name
//! the content by its hash, resume by offset, verify end to end.

use anyhow::{bail, Context};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use weaklink::conn::FecMode;
use weaklink::{CcAlgo, Config, WlStream};

pub const MAGIC: &[u8; 4] = b"WLS2";
/// Resume granularity: the receiver syncs to disk every CHUNK bytes.
pub const CHUNK: u64 = 1 << 20;
const IO_BUF: usize = 256 * 1024;

/// Transport options shared by `wl-send` and `wl-recv`.
#[derive(clap::Args, Debug, Clone)]
pub struct NetOpts {
    /// Congestion control: reno, cubic or bbr.
    #[arg(long, default_value = "bbr")]
    pub cc: CcAlgo,
    /// Treat every loss as congestion (classic TCP behaviour).
    #[arg(long)]
    pub no_loss_tolerant: bool,
    /// Forward error correction: off, adaptive, or K,M (e.g. 16,4).
    #[arg(long, default_value = "adaptive")]
    pub fec: FecMode,
    /// Give up on a silent connection after this many seconds.
    #[arg(long, default_value_t = 15.0)]
    pub idle_timeout: f64,
}

impl NetOpts {
    pub fn config(&self) -> Config {
        Config {
            cc: self.cc,
            loss_tolerant: !self.no_loss_tolerant,
            fec: self.fec,
            idle_timeout: Duration::from_secs_f64(self.idle_timeout),
            ..Config::default()
        }
    }
}

pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn parse_key(s: &str) -> anyhow::Result<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        bail!("a key is 64 hex characters, got {}", s.len());
    }
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).context("key is not hex")?;
    }
    Ok(k)
}

/// Read a key from a file if `s` names one, else parse `s` as hex.
pub fn load_key(s: &str) -> anyhow::Result<[u8; 32]> {
    match std::fs::read_to_string(s) {
        Ok(text) => parse_key(&text).with_context(|| format!("key file {s}")),
        Err(_) => parse_key(s),
    }
}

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
         retransmitted {}, FEC rebuilt {}, probes {}, srtt {:.1} ms, min_rtt {:.1} ms",
        s.packets_sent,
        s.packets_received,
        s.packets_lost,
        human_bytes(s.stream_bytes_retransmitted as f64),
        s.fec_recovered,
        s.pto_count,
        rtt.smoothed().as_secs_f64() * 1e3,
        rtt.min().as_secs_f64() * 1e3,
    );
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

/// SHA-256 of the first `len` bytes of a file.
async fn hash_prefix(path: &Path, len: u64) -> anyhow::Result<Sha256> {
    let mut f = tokio::fs::File::open(path).await?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; IO_BUF];
    let mut left = len;
    while left > 0 {
        let want = (buf.len() as u64).min(left) as usize;
        let n = f.read(&mut buf[..want]).await?;
        if n == 0 {
            bail!("file shorter than expected");
        }
        h.update(&buf[..n]);
        left -= n as u64;
    }
    Ok(h)
}

// ---------------------------------------------------------------- sender

#[derive(Debug, Clone)]
pub struct SendOpts {
    pub config: Config,
    /// How many times to reconnect and resume after a failure.
    pub retries: u32,
    /// First wait before reconnecting; doubles each time, capped at 10 s.
    pub backoff: Duration,
}

#[derive(Debug, Clone)]
pub struct SendReport {
    pub name: String,
    pub size: u64,
    /// Offset the last (successful) attempt started from.
    pub resumed_from: u64,
    /// File bytes put on the wire over all attempts.
    pub bytes_sent: u64,
    pub attempts: u32,
    /// Duration of the successful attempt.
    pub elapsed: Duration,
    pub stats: weaklink::Stats,
}

/// Send a file, reconnecting and resuming up to `opts.retries` times.
pub async fn send_file(
    addr: SocketAddr,
    path: &Path,
    opts: &SendOpts,
) -> anyhow::Result<SendReport> {
    let name = path
        .file_name()
        .context("not a file")?
        .to_string_lossy()
        .into_owned();
    let size = tokio::fs::metadata(path)
        .await
        .with_context(|| format!("open {}", path.display()))?
        .len();
    let file_hash: [u8; 32] = hash_prefix(path, size).await?.finalize().into();
    let file = FileInfo {
        path,
        name: &name,
        size,
        hash: file_hash,
    };

    let mut bytes_sent = 0u64;
    let mut wait = opts.backoff;
    let mut attempt = 0;
    loop {
        attempt += 1;
        match send_once(addr, &file, &opts.config, &mut bytes_sent).await {
            Ok((resumed_from, elapsed, stats)) => {
                return Ok(SendReport {
                    name,
                    size,
                    resumed_from,
                    bytes_sent,
                    attempts: attempt,
                    elapsed,
                    stats,
                })
            }
            Err(e) if attempt <= opts.retries => {
                eprintln!(
                    "attempt {attempt} failed: {e:#}; reconnecting in {:.1}s",
                    wait.as_secs_f64()
                );
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(Duration::from_secs(10));
            }
            Err(e) => return Err(e),
        }
    }
}

struct FileInfo<'a> {
    path: &'a Path,
    name: &'a str,
    size: u64,
    hash: [u8; 32],
}

async fn send_once(
    addr: SocketAddr,
    file: &FileInfo<'_>,
    cfg: &Config,
    bytes_sent: &mut u64,
) -> anyhow::Result<(u64, Duration, weaklink::Stats)> {
    let t0 = Instant::now();
    let mut s = WlStream::connect_with(addr, cfg.clone())
        .await
        .context("handshake failed")?;
    eprintln!("connected to {addr} in {:?}", t0.elapsed());

    let mut header = MAGIC.to_vec();
    header.extend_from_slice(&(file.name.len() as u16).to_be_bytes());
    header.extend_from_slice(file.name.as_bytes());
    header.extend_from_slice(&file.size.to_be_bytes());
    header.extend_from_slice(&file.hash);
    s.write_all(&header).await?;

    // The receiver says how much it already has, and proves it.
    let mut reply = [0u8; 40];
    read_exact(&mut s, &mut reply).await?;
    let have = u64::from_be_bytes(reply[..8].try_into().unwrap());
    let mut start = 0;
    if have > 0 && have <= file.size {
        let ours: [u8; 32] = hash_prefix(file.path, have).await?.finalize().into();
        if ours == reply[8..] {
            start = have;
            eprintln!(
                "resuming at {} of {}",
                human_bytes(have as f64),
                human_bytes(file.size as f64)
            );
        } else {
            eprintln!("receiver's partial file does not match ours; starting over");
        }
    }
    s.write_all(&start.to_be_bytes()).await?;

    let mut f = tokio::fs::File::open(file.path).await?;
    f.seek(std::io::SeekFrom::Start(start)).await?;
    let mut buf = vec![0u8; IO_BUF];
    let t1 = Instant::now();
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        s.write_all(&buf[..n]).await?;
        *bytes_sent += n as u64;
    }
    s.finish().await?;
    let elapsed = t1.elapsed();

    let mut theirs = [0u8; 32];
    read_exact(&mut s, &mut theirs).await?;
    // Read to EOF so our ACK of the receiver's FIN goes out before we close.
    while s.read(&mut buf).await? > 0 {}
    let stats = s.stats();
    print_stats("sender", &stats, &s.rtt());
    s.close().await;
    if theirs != file.hash {
        bail!("CHECKSUM MISMATCH: transfer corrupted");
    }
    Ok((start, elapsed, stats))
}

// -------------------------------------------------------------- receiver

/// The receiving side. Holds per-file locks, so a reconnecting sender
/// waits for its own previous, half-dead connection to let go of the
/// `.wlpart` file.
#[derive(Default, Clone)]
pub struct Inbox {
    locks: Arc<Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>>,
}

#[derive(Debug, Clone)]
pub struct RecvReport {
    pub path: PathBuf,
    pub size: u64,
    pub resumed_from: u64,
    pub peer: SocketAddr,
}

/// `<file>.wlpart` and `<file>.wlpart.id`.
pub fn part_paths(final_path: &Path) -> (PathBuf, PathBuf) {
    let mut part = final_path.as_os_str().to_owned();
    part.push(".wlpart");
    let mut id = part.clone();
    id.push(".id");
    (part.into(), id.into())
}

/// How many bytes of `part` can be offered for resume (whole chunks only).
async fn resumable(part: &Path, id: &Path, tag: &str) -> u64 {
    match tokio::fs::read_to_string(id).await {
        Ok(t) if t.trim() == tag => {}
        _ => return 0,
    }
    match tokio::fs::metadata(part).await {
        Ok(m) => m.len() / CHUNK * CHUNK,
        Err(_) => 0,
    }
}

impl Inbox {
    /// Serve one wl-send transfer on an accepted stream.
    pub async fn receive(&self, mut s: WlStream, dir: &Path) -> anyhow::Result<RecvReport> {
        let mut magic = [0u8; 4];
        read_exact(&mut s, &mut magic).await?;
        if &magic != MAGIC {
            bail!("not a wl-send stream (or an older version)");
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
        let mut meta = [0u8; 40];
        read_exact(&mut s, &mut meta).await?;
        let size = u64::from_be_bytes(meta[..8].try_into().unwrap());
        let file_hash: [u8; 32] = meta[8..].try_into().unwrap();
        let tag = format!("{size} {}", to_hex(&file_hash));

        let path = dir.join(&name);
        let lock = self
            .locks
            .lock()
            .unwrap()
            .entry(path.clone())
            .or_default()
            .clone();
        let _guard = lock.lock().await;

        let (part, id) = part_paths(&path);
        let have = resumable(&part, &id, &tag).await.min(size);
        let mut hasher = if have > 0 {
            hash_prefix(&part, have).await?
        } else {
            Sha256::new()
        };
        let mut reply = have.to_be_bytes().to_vec();
        reply.extend_from_slice(&hasher.clone().finalize());
        s.write_all(&reply).await?;

        let mut start = [0u8; 8];
        read_exact(&mut s, &mut start).await?;
        let start = u64::from_be_bytes(start);
        if start != have && start != 0 {
            bail!("sender asked to start at {start}, we offered {have}");
        }
        if start == 0 {
            hasher = Sha256::new();
            tokio::fs::write(&id, format!("{tag}\n")).await?;
        }
        let mut f = tokio::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&part)
            .await?;
        f.set_len(start).await?;
        f.seek(std::io::SeekFrom::Start(start)).await?;

        let mut buf = vec![0u8; IO_BUF];
        let mut total = start;
        let mut next_sync = (start / CHUNK + 1) * CHUNK;
        let result: anyhow::Result<()> = async {
            loop {
                let n = s.read(&mut buf).await?;
                if n == 0 {
                    return Ok(());
                }
                hasher.update(&buf[..n]);
                f.write_all(&buf[..n]).await?;
                total += n as u64;
                if total >= next_sync {
                    f.sync_data().await?;
                    next_sync = (total / CHUNK + 1) * CHUNK;
                }
            }
        }
        .await;
        f.flush().await?;
        f.sync_data().await?;
        drop(f);
        result.with_context(|| {
            format!(
                "connection lost at {} of {}; partial file kept for resume",
                human_bytes(total as f64),
                human_bytes(size as f64)
            )
        })?;
        if total != size {
            bail!("expected {size} bytes, got {total}");
        }
        let digest: [u8; 32] = hasher.finalize().into();
        if digest == file_hash {
            tokio::fs::rename(&part, &path).await?;
            let _ = tokio::fs::remove_file(&id).await;
        } else {
            // Start clean next time.
            let _ = tokio::fs::remove_file(&part).await;
            let _ = tokio::fs::remove_file(&id).await;
        }
        s.write_all(&digest).await?;
        s.finish().await?;
        print_stats("receiver", &s.stats(), &s.rtt());
        let peer = s.peer_addr();
        if digest != file_hash {
            bail!("CHECKSUM MISMATCH for {}", path.display());
        }
        // Linger until the sender closes, so our final ACKs can be repeated.
        s.closed().await;
        Ok(RecvReport {
            path,
            size,
            resumed_from: start,
            peer,
        })
    }
}
