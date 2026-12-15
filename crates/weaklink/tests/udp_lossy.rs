//! End-to-end over real UDP sockets on localhost, through the lossy
//! `wl-netsim` proxy. This exercises the tokio driver, timers and all.

use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use weaklink::{WlListener, WlStream};
use wl_netsim::LinkConfig;

async fn start_proxy(upstream: SocketAddr, loss: f64, delay_ms: u64) -> SocketAddr {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = front.local_addr().unwrap();
    let link = |seed| LinkConfig {
        loss,
        delay: Duration::from_millis(delay_ms),
        seed,
        ..Default::default()
    };
    tokio::spawn(wl_netsim::run_proxy_on(front, upstream, link(1), link(2)));
    addr
}

fn payload(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 % 251) as u8).collect()
}

async fn transfer_through(loss: f64, delay_ms: u64, size: usize) {
    let mut listener = WlListener::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let server_addr = listener.local_addr().unwrap();
    let proxy = start_proxy(server_addr, loss, delay_ms).await;

    let server = tokio::spawn(async move {
        let mut s = listener.accept().await.unwrap();
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 65536];
        let mut total = 0;
        loop {
            let n = s.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            total += n;
        }
        let digest: [u8; 32] = h.finalize().into();
        s.write_all(&digest).await.unwrap();
        s.finish().await.unwrap();
        s.closed().await;
        total
    });

    let data = payload(size);
    let t0 = Instant::now();
    let mut c = WlStream::connect(proxy).await.unwrap();
    c.write_all(&data).await.unwrap();
    c.finish().await.unwrap();
    let mut digest = [0u8; 32];
    let mut got = 0;
    while got < 32 {
        got += c.read(&mut digest[got..]).await.unwrap();
    }
    assert_eq!(c.read(&mut [0u8; 1]).await.unwrap(), 0, "expected EOF");
    let elapsed = t0.elapsed();
    let st = c.stats();
    c.close().await;
    let expect: [u8; 32] = Sha256::digest(&data).into();
    assert_eq!(digest, expect, "checksum mismatch");
    assert_eq!(server.await.unwrap(), size);
    eprintln!(
        "loss {:.0}%: {} KiB in {elapsed:?} ({:.1} Mbit/s), lost {} / sent {}",
        loss * 100.0,
        size / 1024,
        size as f64 * 8.0 / elapsed.as_secs_f64() / 1e6,
        st.packets_lost,
        st.packets_sent
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_clean() {
    tokio::time::timeout(Duration::from_secs(30), transfer_through(0.0, 5, 2 << 20))
        .await
        .expect("timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_ten_percent_loss() {
    tokio::time::timeout(Duration::from_secs(60), transfer_through(0.10, 10, 2 << 20))
        .await
        .expect("timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_direct_bidirectional() {
    // No proxy: both sides send at once.
    let mut l = WlListener::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = l.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let mut s = l.accept().await.unwrap();
        let mut buf = vec![0u8; 1 << 20];
        let mut got = Vec::new();
        s.write_all(&payload(300_000)).await.unwrap();
        s.finish().await.unwrap();
        loop {
            let n = s.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        s.closed().await;
        got
    });
    let mut c = WlStream::connect(addr).await.unwrap();
    c.write_all(&payload(500_000)).await.unwrap();
    c.finish().await.unwrap();
    let mut got = Vec::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let n = c.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    c.close().await;
    assert!(got == payload(300_000));
    assert!(srv.await.unwrap() == payload(500_000));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_migration_mid_transfer() {
    // The client swaps its UDP socket halfway through, like a phone moving
    // from Wi-Fi to 4G. The proxy sees a brand-new source address.
    let mut listener = WlListener::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let proxy = start_proxy(listener.local_addr().unwrap(), 0.02, 10).await;
    let server = tokio::spawn(async move {
        let mut s = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 65536];
        let mut total = 0;
        loop {
            let n = s.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            total += n;
        }
        s.write_all(b"ok").await.unwrap();
        s.finish().await.unwrap();
        let st = s.stats();
        s.closed().await;
        (total, st.migrations)
    });
    let data = payload(4 << 20);
    let mut c = WlStream::connect(proxy).await.unwrap();
    let before = c.local_addr().unwrap();
    c.write_all(&data[..1 << 20]).await.unwrap();
    let after = c.rebind().await.unwrap();
    assert_ne!(before.port(), after.port());
    c.write_all(&data[1 << 20..]).await.unwrap();
    c.finish().await.unwrap();
    let mut ok = [0u8; 2];
    let mut got = 0;
    while got < 2 {
        got += c.read(&mut ok[got..]).await.unwrap();
    }
    while c.read(&mut [0u8; 8]).await.unwrap() > 0 {}
    c.close().await;
    let (total, migrations) = tokio::time::timeout(Duration::from_secs(30), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(total, data.len());
    assert_eq!(migrations, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keep_alive_holds_a_quiet_connection_open() {
    let cfg = weaklink::Config {
        idle_timeout: Duration::from_millis(300),
        ..Default::default()
    };
    let mut l = WlListener::bind_with("127.0.0.1:0".parse().unwrap(), cfg.clone())
        .await
        .unwrap();
    let addr = l.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut s = l.accept().await.unwrap();
        let mut b = [0u8; 5];
        let mut got = 0;
        while got < 5 {
            got += s.read(&mut b[got..]).await.unwrap();
        }
        b
    });
    let mut c = WlStream::connect_with(addr, cfg).await.unwrap();
    // Four idle timeouts of silence from the application.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    c.write_all(b"hello").await.unwrap();
    assert_eq!(&server.await.unwrap(), b"hello");
}
