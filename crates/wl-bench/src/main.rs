//! `wl-bench`: measure WeakLink (and TCP for comparison).
//!
//! ```text
//! wl-bench sim   --cc bbr --loss 5 --rate 50 --rtt 40      # deterministic simulation
//! wl-bench sweep --rate 50 --rtt 40 > results/sim.csv       # all algorithms x loss rates
//! wl-bench serve --listen 0.0.0.0:9000                      # real network, WeakLink + TCP
//! wl-bench client --addr 1.2.3.4:9000 --cc bbr --secs 10
//! wl-bench client --addr 1.2.3.4:9000 --tcp cubic --secs 10
//! ```

#[cfg(target_os = "linux")]
mod epoll_loop;
mod sim;

use anyhow::Context;
use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weaklink::{CcAlgo, Config, WlListener, WlStream};
use wl_netsim::LinkConfig;

#[derive(Parser)]
#[command(version, about = "WeakLink benchmarks")]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args, Clone)]
struct CcOpts {
    /// Congestion control: reno, cubic or bbr.
    #[arg(long, default_value = "bbr")]
    cc: CcAlgo,
    /// Disable the random-loss classifier for reno/cubic.
    #[arg(long)]
    no_loss_tolerant: bool,
    #[arg(long)]
    no_pacing: bool,
    /// Forward error correction: off, adaptive, or K,M (e.g. 16,4).
    #[arg(long, default_value = "adaptive")]
    fec: String,
    /// Encrypt with Noise NK (in-process benchmarks only: cpu, loopback).
    #[arg(long)]
    encrypt: bool,
}

impl CcOpts {
    fn config(&self) -> Config {
        let keys = if self.encrypt {
            static K: std::sync::OnceLock<([u8; 32], [u8; 32])> = std::sync::OnceLock::new();
            let (sk, pk) = *K.get_or_init(weaklink::crypto::generate_keypair);
            (Some(sk), Some(pk))
        } else {
            (None, None)
        };
        self.config_with(keys)
    }

    fn config_with(&self, keys: (Option<[u8; 32]>, Option<[u8; 32]>)) -> Config {
        Config {
            cc: self.cc,
            loss_tolerant: !self.no_loss_tolerant,
            pacing: !self.no_pacing,
            fec: parse_fec(&self.fec),
            server_private_key: keys.0,
            server_public_key: keys.1,
            ..Config::default()
        }
    }
}

#[derive(clap::Args, Clone)]
struct PathOpts {
    /// Random loss in percent, each direction.
    #[arg(long, default_value_t = 0.0)]
    loss: f64,
    /// Bottleneck rate in Mbit/s.
    #[arg(long, default_value_t = 50.0)]
    rate: f64,
    /// Base round-trip time in ms.
    #[arg(long, default_value_t = 40)]
    rtt: u64,
    /// Bottleneck queue in packets.
    #[arg(long, default_value_t = 200)]
    queue: usize,
    /// Megabytes to transfer.
    #[arg(long, default_value_t = 20)]
    mb: u64,
    #[arg(long, default_value_t = 1)]
    seed: u64,
}

impl PathOpts {
    fn links(&self) -> (LinkConfig, LinkConfig) {
        let l = LinkConfig {
            loss: self.loss / 100.0,
            delay: Duration::from_millis(self.rtt / 2),
            rate_bps: Some((self.rate * 1e6) as u64),
            queue_bytes: self.queue * 1200,
            seed: self.seed,
            ..Default::default()
        };
        let mut d = l.clone();
        d.seed = self.seed.wrapping_mul(31).wrapping_add(7);
        (l, d)
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// One simulated transfer.
    Sim {
        #[command(flatten)]
        cc: CcOpts,
        #[command(flatten)]
        path: PathOpts,
    },
    /// Simulated sweep over loss rates for every algorithm, CSV on stdout.
    Sweep {
        #[command(flatten)]
        path: PathOpts,
        /// Comma-separated loss percentages.
        #[arg(long, default_value = "0,0.1,0.5,1,2,5,10,15,20")]
        losses: String,
    },
    /// Protocol CPU cost: two connections in memory, perfect link, no sockets.
    Cpu {
        #[arg(long, default_value_t = 1024)]
        mb: u64,
        #[command(flatten)]
        cc: CcOpts,
    },
    /// Real UDP over 127.0.0.1 inside one process: client + server.
    Loopback {
        #[arg(long, default_value_t = 5)]
        secs: u64,
        /// Event loop: tokio (async runtime) or epoll (hand-written, Linux).
        #[arg(long, default_value = "tokio")]
        io: String,
        #[command(flatten)]
        cc: CcOpts,
    },
    /// Sink for `client`: accepts WeakLink on UDP and TCP on the same port.
    Serve {
        #[arg(long, default_value = "0.0.0.0:9000")]
        listen: SocketAddr,
    },
    /// Send for `secs` seconds, print goodput as one CSV line.
    Client {
        #[arg(long)]
        addr: SocketAddr,
        #[arg(long, default_value_t = 10)]
        secs: u64,
        /// Use TCP with this kernel congestion control (cubic, bbr, reno).
        #[arg(long)]
        tcp: Option<String>,
        /// Label for the CSV line.
        #[arg(long, default_value = "")]
        label: String,
        #[command(flatten)]
        cc: CcOpts,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match Args::parse().cmd {
        Cmd::Sim { cc, path } => {
            let (u, d) = path.links();
            let r = sim::run(path.mb << 20, u, d, cc.config(), Duration::from_secs(600));
            let s = &r.stats;
            println!(
                "{}: {:.1} Mbit/s, {:.2}s, sent {} lost {} spurious {} congestion events {} (random {}), cwnd {} KiB, fec repair {} recovered {} m={} peer_loss={:.3}",
                cc.config().cc_label(),
                r.goodput_mbit,
                r.sim_time.as_secs_f64(),
                s.packets_sent,
                s.packets_lost,
                s.spurious_losses,
                s.congestion_events,
                s.random_loss_events,
                s.cwnd / 1024,
                s.fec_repair_sent,
                s.fec_recovered,
                s.fec_m,
                s.peer_loss
            );
        }
        Cmd::Sweep { path, losses } => {
            println!("loss_pct,algo,goodput_mbit");
            let algos = [
                (CcAlgo::Reno, false),
                (CcAlgo::Cubic, false),
                (CcAlgo::Cubic, true),
                (CcAlgo::Bbr, false),
            ];
            for l in losses.split(',') {
                let loss: f64 = l.trim().parse().context("bad loss")?;
                for (algo, lt) in algos {
                    let mut p = path.clone();
                    p.loss = loss;
                    let (u, d) = p.links();
                    let cfg = Config {
                        cc: algo,
                        loss_tolerant: lt,
                        ..Config::default()
                    };
                    let r = sim::run(p.mb << 20, u, d, cfg.clone(), Duration::from_secs(120));
                    println!("{loss},{},{:.2}", cfg.cc_label(), r.goodput_mbit);
                }
            }
        }
        Cmd::Cpu { mb, cc } => {
            let t0 = Instant::now();
            let mut c = cc.config();
            c.pacing = false;
            let cpu0 = cpu_time();
            let r = sim::run(
                mb << 20,
                LinkConfig::default(),
                LinkConfig::default(),
                c,
                Duration::from_secs(3600),
            );
            let wall = t0.elapsed().as_secs_f64();
            let cpu = cpu_time() - cpu0;
            println!(
                "cpu: moved {} MiB through two in-memory connections in {wall:.2}s wall, {cpu:.2}s cpu \
                 => {:.2} Gbit/s per core, {:.0} kpps (sender packets)",
                mb,
                (mb << 20) as f64 * 8.0 / cpu / 1e9,
                r.stats.packets_sent as f64 / cpu / 1e3
            );
        }
        #[cfg(target_os = "linux")]
        Cmd::Loopback { secs, cc, io } if io == "epoll" => {
            let cpu0 = cpu_time();
            let (mbit, _) = epoll_loop::loopback(cc.config(), secs)?;
            let cpu = cpu_time() - cpu0;
            println!(
                "loopback (epoll): {mbit:.0} Mbit/s ({:.2} Gbit/s), process cpu {cpu:.2}s for {secs}s",
                mbit / 1e3
            );
        }
        Cmd::Loopback { secs, cc, .. } => {
            let mut l = WlListener::bind_with("127.0.0.1:0".parse().unwrap(), cc.config()).await?;
            let addr = l.local_addr()?;
            tokio::spawn(async move {
                let mut s = l.accept().await.unwrap();
                let mut buf = vec![0u8; 1 << 20];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
                s.closed().await;
            });
            let cpu0 = cpu_time();
            let mbit = wl_client(addr, cc.config(), Duration::from_secs(secs)).await?;
            let cpu = cpu_time() - cpu0;
            println!(
                "loopback: {mbit:.0} Mbit/s ({:.2} Gbit/s), process cpu {cpu:.2}s for {secs}s",
                mbit / 1e3
            );
        }
        Cmd::Serve { listen } => serve(listen).await?,
        Cmd::Client {
            addr,
            secs,
            tcp,
            label,
            cc,
        } => {
            let dur = Duration::from_secs(secs);
            let (name, mbit) = match tcp {
                Some(algo) => (format!("tcp-{algo}"), tcp_client(addr, &algo, dur).await?),
                None => {
                    let cfg = cc.config();
                    (
                        format!("wl-{}", cfg.cc_label()),
                        wl_client(addr, cfg, dur).await?,
                    )
                }
            };
            let label = if label.is_empty() { name } else { label };
            println!("{label},{mbit:.2}");
        }
    }
    Ok(())
}

pub fn parse_fec(s: &str) -> weaklink::conn::FecMode {
    use weaklink::conn::FecMode;
    match s {
        "off" => FecMode::Off,
        "adaptive" => FecMode::Adaptive,
        km => {
            let (k, m) = km.split_once(',').expect("--fec off|adaptive|K,M");
            FecMode::Fixed {
                k: k.parse().expect("K"),
                m: m.parse().expect("M"),
            }
        }
    }
}

trait Label {
    fn cc_label(&self) -> String;
}
impl Label for Config {
    fn cc_label(&self) -> String {
        let base = format!("{:?}", self.cc).to_lowercase();
        if self.loss_tolerant && self.cc != CcAlgo::Bbr {
            format!("{base}+lt")
        } else {
            base
        }
    }
}

/// User + system CPU seconds used by this process so far.
fn cpu_time() -> f64 {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let t = |tv: libc::timeval| tv.tv_sec as f64 + tv.tv_usec as f64 / 1e6;
    t(ru.ru_utime) + t(ru.ru_stime)
}

async fn serve(listen: SocketAddr) -> anyhow::Result<()> {
    let mut wl = WlListener::bind(listen).await?;
    let tcp = tokio::net::TcpListener::bind(listen).await?;
    eprintln!("wl-bench serving WeakLink (udp) and TCP on {listen}");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 1 << 20];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
                let _ = s.shutdown().await;
            });
        }
    });
    loop {
        let mut s = wl.accept().await?;
        tokio::spawn(async move {
            let mut buf = vec![0u8; 1 << 20];
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
            s.closed().await;
        });
    }
}

async fn wl_client(addr: SocketAddr, cfg: Config, dur: Duration) -> anyhow::Result<f64> {
    let mut s = WlStream::connect_with(addr, cfg).await?;
    let chunk = vec![0u8; 256 * 1024];
    let t0 = Instant::now();
    let mut total = 0u64;
    while t0.elapsed() < dur {
        s.write_all(&chunk).await?;
        total += chunk.len() as u64;
    }
    s.finish().await?;
    let secs = t0.elapsed().as_secs_f64();
    let st = s.stats();
    eprintln!(
        "  lost {} / sent {}, congestion events {} (random {}), spurious {}, srtt {:.1} ms",
        st.packets_lost,
        st.packets_sent,
        st.congestion_events,
        st.random_loss_events,
        st.spurious_losses,
        s.rtt().smoothed().as_secs_f64() * 1e3
    );
    s.close().await;
    Ok(total as f64 * 8.0 / secs / 1e6)
}

async fn tcp_client(addr: SocketAddr, algo: &str, dur: Duration) -> anyhow::Result<f64> {
    let mut s = tokio::net::TcpStream::connect(addr).await?;
    set_tcp_cc(&s, algo)?;
    let chunk = vec![0u8; 256 * 1024];
    let t0 = Instant::now();
    let mut total = 0u64;
    while t0.elapsed() < dur {
        s.write_all(&chunk).await?;
        total += chunk.len() as u64;
    }
    // Wait until the receiver has read everything: it closes after EOF.
    s.shutdown().await?;
    let mut b = [0u8; 1];
    let _ = s.read(&mut b).await;
    let secs = t0.elapsed().as_secs_f64();
    Ok(total as f64 * 8.0 / secs / 1e6)
}

#[cfg(target_os = "linux")]
fn set_tcp_cc(s: &tokio::net::TcpStream, algo: &str) -> anyhow::Result<()> {
    use std::os::fd::AsRawFd;
    let r = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            algo.as_ptr() as *const libc::c_void,
            algo.len() as libc::socklen_t,
        )
    };
    if r != 0 {
        anyhow::bail!(
            "TCP_CONGESTION={algo} failed: {} (try: sudo modprobe tcp_{algo})",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn set_tcp_cc(_: &tokio::net::TcpStream, algo: &str) -> anyhow::Result<()> {
    eprintln!("note: cannot pick TCP congestion control ({algo}) on this OS; using the default");
    Ok(())
}
