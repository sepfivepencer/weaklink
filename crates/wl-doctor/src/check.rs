//! Runs every check and turns the numbers into findings and advice.

use crate::analysis::{loss_pattern, reordered, rtt_stats};
use crate::echo::{self, TcpOutcome};
use crate::report::{ms, Level, Report};
use crate::{dns, stun};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct CheckOpts {
    /// Name to resolve and reach over TCP (e.g. your server, or example.com).
    pub host: Option<String>,
    pub tcp_port: u16,
    /// A `wl-doctor serve` instance, for loss, jitter, MTU and TCP resets.
    pub echo: Option<String>,
    /// Where the TCP echo is, if not at the same address (e.g. when UDP
    /// goes through a relay that only forwards UDP).
    pub tcp_echo: Option<String>,
    pub probes: u32,
    pub interval: Duration,
    /// A WeakLink server (e.g. wl-recv) to try a real handshake with.
    pub weaklink: Option<String>,
    pub server_pub: Option<[u8; 32]>,
    /// Skip checks that need the public internet (DNS, STUN).
    pub offline: bool,
}

pub const PUBLIC_DNS: [&str; 2] = ["1.1.1.1:53", "8.8.8.8:53"];
pub const STUN_SERVERS: [&str; 2] = ["stun.l.google.com:19302", "stun.cloudflare.com:3478"];

async fn resolve(s: &str) -> Result<SocketAddr, String> {
    match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(s)).await {
        Err(_) => Err("DNS timed out".into()),
        Ok(Err(e)) => Err(e.to_string()),
        Ok(Ok(mut it)) => it.next().ok_or_else(|| "no address".into()),
    }
}

pub async fn run(o: &CheckOpts) -> Report {
    let mut r = Report::default();
    let mut udp_out = None; // did any UDP reach the internet?

    // ---------------------------------------------------------- DNS
    if !o.offline {
        let host = o.host.as_deref().unwrap_or("example.com");
        let sys = dns::system(host).await;
        let mut direct = Vec::new();
        for s in PUBLIC_DNS {
            direct.push((s, dns::direct(s.parse().unwrap(), host).await));
        }
        let sec = r.section("DNS (turning names into addresses)");
        let mut advice = Vec::new();
        match &sys.addrs {
            Ok(a) if a.is_empty() => sec.add(Level::Bad, format!("{host}: no addresses")),
            Ok(a) => {
                let level = if sys.took > Duration::from_millis(300) {
                    advice.push((Level::Warn, format!(
                        "DNS is slow ({}). Every new connection waits for it. Try a faster resolver such as 1.1.1.1.",
                        ms(sys.took))));
                    Level::Warn
                } else {
                    Level::Good
                };
                sec.add(
                    level,
                    format!(
                        "system resolver: {host} -> {} in {}",
                        fmt_ips(a),
                        ms(sys.took)
                    ),
                );
                if a.iter().all(dns::is_private)
                    && !host.ends_with(".local")
                    && host.parse::<std::net::IpAddr>().is_err()
                    && host != "localhost"
                {
                    sec.add(Level::Warn, "only private addresses came back: a captive portal (hotel/campus login page) or a hijacking resolver");
                    advice.push((Level::Warn, "Open a web browser and finish any network login page, then run wl-doctor again.".into()));
                }
            }
            Err(e) => {
                sec.add(
                    Level::Bad,
                    format!("system resolver failed for {host}: {e} ({})", ms(sys.took)),
                );
            }
        }
        for (server, a) in &direct {
            match &a.addrs {
                Ok(v) => {
                    udp_out = Some(true);
                    let same = sys
                        .addrs
                        .as_ref()
                        .is_ok_and(|s| s.iter().any(|x| v.contains(x)));
                    let note = if sys.addrs.is_ok() && !same {
                        " (different from the system's answer: normal for CDNs, suspicious otherwise)"
                    } else {
                        ""
                    };
                    sec.add(
                        Level::Good,
                        format!("{server} over UDP: {} in {}{note}", fmt_ips(v), ms(a.took)),
                    );
                }
                Err(e) => sec.add(Level::Warn, format!("{server} over UDP: {e}")),
            }
        }
        let direct_ok = direct.iter().any(|(_, a)| a.addrs.is_ok());
        if direct_ok {
            udp_out = Some(true);
        } else if udp_out.is_none() {
            udp_out = Some(false);
        }
        if sys.addrs.is_err() && direct_ok {
            advice.push((Level::Bad, "Your system's DNS resolver is broken but public resolvers work: set DNS to 1.1.1.1 or 8.8.8.8.".into()));
        }
        for (l, a) in advice {
            r.advise(l, a);
        }

        // ---------------------------------------------------- UDP / NAT
        let (local, maps) = stun::query_all(&STUN_SERVERS).await;
        let sec = r.section("UDP to the internet and NAT (STUN)");
        let mut public = Vec::new();
        for m in &maps {
            match &m.mapped {
                Ok(a) => {
                    public.push(*a);
                    sec.add(
                        Level::Good,
                        format!("{} sees us as {a} ({})", m.server, ms(m.took)),
                    );
                }
                Err(e) => sec.add(Level::Warn, format!("{}: {e}", m.server)),
            }
        }
        if !public.is_empty() {
            udp_out = Some(true);
            let local_port = local.map(|l| l.port());
            if public.iter().any(|p| Some(p.port()) != local_port)
                || local.is_some_and(|l| l.ip().is_unspecified())
            {
                sec.add(
                    Level::Info,
                    "we are behind NAT (normal at home, on campus and on 4G)",
                );
            }
            if public.len() >= 2 && public.iter().any(|p| p.port() != public[0].port()) {
                sec.add(
                    Level::Warn,
                    "symmetric NAT: a new public port for every destination",
                );
                r.advise(Level::Warn, "Symmetric NAT blocks peer-to-peer hole punching. Client-to-server WeakLink is fine; keep-alives hold the mapping open.");
            }
        } else if udp_out != Some(true) {
            udp_out = Some(false);
        }
    }

    // -------------------------------------------------- echo-based
    let echo_addr = match &o.echo {
        Some(e) => match resolve(e).await {
            Ok(a) => Some(a),
            Err(err) => {
                r.section("Path to the echo server")
                    .add(Level::Bad, format!("cannot resolve {e}: {err}"));
                None
            }
        },
        None => None,
    };
    if let Some(addr) = echo_addr {
        let run = echo::probe(addr, o.probes, o.interval).await;
        let sec_title = "Loss, delay and jitter (UDP probes)";
        match run {
            Err(e) => r
                .section(sec_title)
                .add(Level::Bad, format!("could not send probes: {e}")),
            Ok(run) => {
                let rx: Vec<bool> = run.probes.iter().map(|p| p.rtt.is_some()).collect();
                let pat = loss_pattern(&rx);
                let got = pat.sent - pat.lost;
                let mut advice: Vec<(Level, String)> = Vec::new();
                let sec = r.section(sec_title);
                if got == 0 {
                    let why = if run.refused {
                        "the server's computer answered \"port unreachable\": nothing listens there (is `wl-doctor serve` running?)"
                    } else {
                        "no replies at all: UDP is blocked on the way, or the server is down"
                    };
                    sec.add(Level::Bad, format!("{addr}: {why}"));
                    advice.push((Level::Bad, "UDP does not get through to the server. WeakLink (like QUIC, games and video calls) needs UDP: try another network, or ask the admin to allow UDP to this port.".into()));
                } else {
                    udp_out = Some(true);
                    let p = pat.rate() * 100.0;
                    let level = if p < 0.5 {
                        Level::Good
                    } else if p < 3.0 {
                        Level::Warn
                    } else {
                        Level::Bad
                    };
                    sec.add(
                        level,
                        format!(
                            "{} probes, {} lost ({p:.1}%) round trip",
                            pat.sent, pat.lost
                        ),
                    );
                    if let Some(srx) = run.server_rx {
                        let up = 100.0 * (1.0 - srx as f64 / pat.sent as f64);
                        let down = if srx > 0 {
                            100.0 * (1.0 - got as f64 / srx as f64)
                        } else {
                            0.0
                        };
                        sec.add(
                            Level::Info,
                            format!(
                                "uplink loss {:.1}%, downlink loss {:.1}%",
                                up.max(0.0),
                                down.max(0.0)
                            ),
                        );
                        if pat.lost >= 4 {
                            let dir = if up > 2.0 * down {
                                Some("uploads (your side sending)")
                            } else if down > 2.0 * up {
                                Some("downloads (the server sending to you)")
                            } else {
                                None
                            };
                            if let Some(d) = dir {
                                sec.add(Level::Info, format!("losses hit mostly {d}"));
                            }
                        }
                    }
                    if pat.lost > 0 {
                        let gap = o.interval * pat.longest_burst as u32;
                        if pat.bursty {
                            sec.add(Level::Warn, format!(
                                "losses come in bursts: {:.1} packets on average (random loss would give {:.1}), longest {} in a row (~{})",
                                pat.mean_burst, pat.expected_random_burst, pat.longest_burst, ms(gap)));
                            advice.push((Level::Warn, "Bursty loss is typical of weak Wi-Fi or cell signal and interference. Move closer to the access point, prefer 5 GHz, or use a cable. FEC fixes short bursts; long ones need retransmits.".into()));
                        } else {
                            sec.add(Level::Info, format!(
                                "losses look random (mean run {:.1}), not bursty: FEC handles this well", pat.mean_burst));
                        }
                    }
                    if p >= 0.5 {
                        advice.push((level, format!(
                            "{p:.1}% loss makes classic TCP (CUBIC/Reno) crawl, because it reads every loss as congestion. Use WeakLink with BBR (default), or TCP BBR."
                        )));
                    }
                    if let Some(s) = rtt_stats(&run.probes) {
                        sec.add(
                            Level::Info,
                            format!(
                                "round-trip time: min {}, median {}, 95% {}, max {}",
                                ms(s.min),
                                ms(s.median),
                                ms(s.p95),
                                ms(s.max)
                            ),
                        );
                        let queue = s.p95.saturating_sub(s.min);
                        if queue > Duration::from_millis(100) {
                            sec.add(Level::Warn, format!("delay swings by {} above the minimum: packets wait in a queue (bufferbloat)", ms(queue)));
                            advice.push((Level::Warn, "Big delay swings mean an over-full queue (bufferbloat). Enable SQM (fq_codel or cake) on your router, and prefer BBR, which keeps queues short.".into()));
                        }
                        let jl = if s.jitter > Duration::from_millis(30) {
                            Level::Warn
                        } else {
                            Level::Good
                        };
                        sec.add(
                            jl,
                            format!(
                                "jitter {} (average change between consecutive probes)",
                                ms(s.jitter)
                            ),
                        );
                        if jl == Level::Warn {
                            advice.push((Level::Warn, "High jitter hurts calls and games more than downloads. It usually comes from Wi-Fi retries or a busy link.".into()));
                        }
                    }
                    let re = reordered(&run.probes);
                    if re > 0 {
                        let pr = 100.0 * re as f64 / got as f64;
                        sec.add(
                            if pr > 1.0 { Level::Warn } else { Level::Info },
                            format!("{re} replies arrived out of order ({pr:.1}%)"),
                        );
                        if pr > 1.0 {
                            advice.push((Level::Info, "Reordering fools TCP into seeing loss. WeakLink raises its reordering threshold when it notices spurious retransmits.".into()));
                        }
                    }
                }
                for (l, a) in advice {
                    r.advise(l, a);
                }
            }
        }

        // Path MTU
        let sec_title = "Packet size (path MTU, Don't Fragment set)";
        match echo::path_mtu(addr).await {
            Err(e) => r
                .section(sec_title)
                .add(Level::Skip, format!("skipped: {e}")),
            Ok(m) => {
                let mut adv = None;
                let sec = r.section(sec_title);
                if !m.df_supported {
                    sec.add(
                        Level::Info,
                        "this OS would not set the DF bit, so the result is an upper bound",
                    );
                }
                match m.path_mtu {
                    None => sec.add(Level::Skip, "no probe came back, skipped"),
                    Some(mtu) if mtu >= 1500 => sec.add(
                        Level::Good,
                        format!("full-size {mtu}-byte packets get through"),
                    ),
                    Some(mtu) if mtu >= 1228 => {
                        sec.add(Level::Info, format!("largest packet that gets through: about {mtu} bytes (a tunnel, VPN or PPPoE shrinks it)"));
                        sec.add(Level::Good, "WeakLink's 1200-byte datagrams fit");
                    }
                    Some(mtu) => {
                        sec.add(Level::Bad, format!("only {mtu}-byte packets get through: WeakLink's 1200-byte datagrams will be dropped"));
                        adv = Some("The path cannot carry 1228-byte packets. Something (often a VPN or a broken tunnel) is shrinking them; fix the tunnel MTU or turn the VPN off.");
                    }
                }
                if m.local_limit {
                    sec.add(Level::Info, "our own network interface refused the biggest probes (its MTU is below 1500)");
                }
                if let Some(a) = adv {
                    r.advise(Level::Bad, a);
                }
            }
        }

        // TCP and resets
        let sec_title = "TCP to the same server (connection resets)";
        let tcp_addr = match &o.tcp_echo {
            Some(t) => resolve(t).await.unwrap_or(addr),
            None => addr,
        };
        let out = echo::tcp_check(tcp_addr, 1 << 20).await;
        let (level, text, adv): (Level, String, Option<&str>) = match out {
            TcpOutcome::Ok { connect, echoed } => (Level::Good, format!(
                "connected in {} and echoed {} KiB without a reset", ms(connect), echoed / 1024), None),
            TcpOutcome::Refused(t) => (Level::Warn, format!(
                "refused after {} (an RST: nothing listening on TCP, or a firewall rejecting)", ms(t)), None),
            TcpOutcome::Timeout => (Level::Warn, "no answer to TCP connect: a firewall is silently dropping it".into(), None),
            TcpOutcome::ResetMidway { after } => (Level::Bad, format!(
                "the connection was reset after {} KiB: a middlebox (firewall, IDS or NAT) is killing it", after / 1024),
                Some("Something on the path resets connections mid-transfer. Try another network or a VPN; WeakLink's resume (wl-send --retry) survives this.")),
            TcpOutcome::Other(e) => (Level::Warn, e, None),
        };
        r.section(sec_title).add(level, text);
        if let Some(a) = adv {
            r.advise(Level::Bad, a);
        }
    } else {
        r.section("Loss, delay, jitter, MTU and resets").add(
            Level::Skip,
            "skipped: run `wl-doctor serve` on the other end and pass --echo HOST:9100",
        );
    }

    // ------------------------------------------- TCP to the host
    if let (Some(host), false) = (&o.host, o.offline) {
        let target = format!("{host}:{}", o.tcp_port);
        let sec_title = "TCP to the host";
        match resolve(&target).await {
            Err(e) => r
                .section(sec_title)
                .add(Level::Skip, format!("{target}: {e}")),
            Ok(a) => {
                let (l, t) = match echo::tcp_check(a, 0).await {
                    TcpOutcome::Ok { connect, .. } => {
                        (Level::Good, format!("{target} accepted in {}", ms(connect)))
                    }
                    TcpOutcome::Refused(t) => (
                        Level::Warn,
                        format!(
                            "{target} answered with RST in {} (port closed or rejected)",
                            ms(t)
                        ),
                    ),
                    TcpOutcome::Timeout => (
                        Level::Bad,
                        format!("{target}: no answer, a firewall drops it"),
                    ),
                    TcpOutcome::ResetMidway { .. } => (Level::Bad, format!("{target}: reset")),
                    TcpOutcome::Other(e) => (Level::Warn, format!("{target}: {e}")),
                };
                if l == Level::Good && udp_out == Some(false) {
                    r.advise(Level::Bad, "TCP works but UDP does not: this network blocks UDP. WeakLink cannot work here; use another network, or a VPN that tunnels over TCP.");
                }
                r.section(sec_title).add(l, t);
            }
        }
    }

    // --------------------------------------- real WeakLink handshake
    if let Some(w) = &o.weaklink {
        let sec_title = "WeakLink handshake";
        match resolve(w).await {
            Err(e) => r.section(sec_title).add(Level::Bad, format!("{w}: {e}")),
            Ok(a) => {
                let cfg = weaklink::Config {
                    idle_timeout: Duration::from_secs(4),
                    server_public_key: o.server_pub,
                    ..Default::default()
                };
                let t0 = Instant::now();
                match weaklink::WlStream::connect_with(a, cfg).await {
                    Ok(mut s) => {
                        let enc = if o.server_pub.is_some() {
                            ", encrypted"
                        } else {
                            ""
                        };
                        r.section(sec_title).add(
                            Level::Good,
                            format!("{a}: connected in {}{enc}", ms(t0.elapsed())),
                        );
                        s.close().await;
                    }
                    Err(e) => {
                        r.section(sec_title).add(Level::Bad, format!("{a}: {e}"));
                        r.advise(Level::Bad, "The WeakLink handshake failed. Check that wl-recv is running, that UDP gets through (see above), and that --server-pub matches the receiver's key.");
                    }
                }
            }
        }
    }
    r
}

fn fmt_ips(v: &[std::net::IpAddr]) -> String {
    let mut s: Vec<String> = v.iter().take(3).map(|i| i.to_string()).collect();
    if v.len() > 3 {
        s.push(format!("+{} more", v.len() - 3));
    }
    s.join(", ")
}
