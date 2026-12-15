//! wl-send end to end over real UDP: resume after the path dies, and
//! encrypted transfers.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use weaklink::{Config, WlListener};
use wl_netsim::LinkConfig;
use wl_send::{part_paths, send_file, Inbox, SendOpts, CHUNK};

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "wl-send-{tag}-{}-{}",
        std::process::id(),
        u64::from_le_bytes(weaklink::conn::random_bytes())
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn make_file(dir: &Path, name: &str, size: usize) -> PathBuf {
    let mut x = 0x9e3779b97f4a7c15u64;
    let data: Vec<u8> = (0..size)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    let p = dir.join(name);
    std::fs::write(&p, data).unwrap();
    p
}

fn quick(cfg: Config) -> Config {
    Config {
        idle_timeout: Duration::from_millis(1500),
        ..cfg
    }
}

async fn start_receiver(cfg: Config, dir: PathBuf) -> SocketAddr {
    let mut l = WlListener::bind_with("127.0.0.1:0".parse().unwrap(), cfg)
        .await
        .unwrap();
    let addr = l.local_addr().unwrap();
    let inbox = Inbox::default();
    tokio::spawn(async move {
        loop {
            let s = l.accept().await.unwrap();
            let (inbox, dir) = (inbox.clone(), dir.clone());
            tokio::spawn(async move {
                if let Err(e) = inbox.receive(s, &dir).await {
                    eprintln!("receiver: {e:#}");
                }
            });
        }
    });
    addr
}

async fn proxy_on(front: UdpSocket, upstream: SocketAddr) -> tokio::task::JoinHandle<()> {
    let link = |seed| LinkConfig {
        loss: 0.02,
        delay: Duration::from_millis(10),
        rate_bps: Some(40_000_000),
        queue_bytes: 256 * 1024,
        seed,
        ..Default::default()
    };
    tokio::spawn(async move {
        let _ = wl_netsim::run_proxy_on(Arc::new(front), upstream, link(1), link(2)).await;
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resumes_after_the_path_dies() {
    let src = tmpdir("src");
    let inbox = tmpdir("inbox");
    let size = 24 << 20;
    let file = make_file(&src, "big.bin", size);
    let server = start_receiver(quick(Config::default()), inbox.clone()).await;

    let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = front.local_addr().unwrap();
    let proxy = proxy_on(front, server).await;

    let opts = SendOpts {
        config: quick(Config::default()),
        retries: 10,
        backoff: Duration::from_millis(200),
    };
    let f2 = file.clone();
    let sender = tokio::spawn(async move { send_file(proxy_addr, &f2, &opts).await });

    // Let a few MiB through, then cut the cable.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    proxy.abort();
    let _ = proxy.await;
    let (part, _) = part_paths(&inbox.join("big.bin"));
    // Both sides notice via the idle timeout; the receiver keeps the part file.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let kept = std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
    assert!(kept >= CHUNK, "partial file should survive, have {kept}");

    // Plug the cable back in on the same port.
    let front = loop {
        match UdpSocket::bind(proxy_addr).await {
            Ok(s) => break s,
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    };
    let _proxy = proxy_on(front, server).await;

    let r = tokio::time::timeout(Duration::from_secs(60), sender)
        .await
        .expect("transfer finished")
        .unwrap()
        .expect("send ok");
    eprintln!("{r:?}");
    assert!(r.attempts >= 2);
    assert!(r.resumed_from >= CHUNK, "resumed from {}", r.resumed_from);
    assert_eq!(r.resumed_from % CHUNK, 0);
    // Resume means we did not send everything twice.
    assert!(
        r.bytes_sent < size as u64 + (8 << 20),
        "sent {} for a {} file",
        r.bytes_sent,
        size
    );
    // The receiver renames on success; wait a moment for it.
    let dst = inbox.join("big.bin");
    for _ in 0..50 {
        if dst.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(std::fs::read(&dst).unwrap(), std::fs::read(&file).unwrap());
    assert!(!part.exists());
    let _ = std::fs::remove_dir_all(&src);
    let _ = std::fs::remove_dir_all(&inbox);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changed_source_file_starts_over() {
    let src = tmpdir("src2");
    let inbox = tmpdir("inbox2");
    // A stale partial file from some other version of "a.bin".
    let (part, id) = part_paths(&inbox.join("a.bin"));
    std::fs::write(&part, vec![7u8; 2 << 20]).unwrap();
    std::fs::write(&id, "999 00\n").unwrap();
    let file = make_file(&src, "a.bin", 3 << 20);
    let server = start_receiver(Config::default(), inbox.clone()).await;
    let opts = SendOpts {
        config: Config::default(),
        retries: 0,
        backoff: Duration::from_millis(100),
    };
    let r = send_file(server, &file, &opts).await.unwrap();
    assert_eq!(r.resumed_from, 0);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        std::fs::read(inbox.join("a.bin")).unwrap(),
        std::fs::read(&file).unwrap()
    );
    let _ = std::fs::remove_dir_all(&src);
    let _ = std::fs::remove_dir_all(&inbox);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_transfer_with_keys() {
    let src = tmpdir("src3");
    let inbox = tmpdir("inbox3");
    let (private, public) = weaklink::crypto::generate_keypair();
    let file = make_file(&src, "secret.bin", 4 << 20);
    let server = start_receiver(
        Config {
            server_private_key: Some(private),
            ..Config::default()
        },
        inbox.clone(),
    )
    .await;
    let opts = SendOpts {
        config: Config {
            server_public_key: Some(public),
            ..Config::default()
        },
        retries: 0,
        backoff: Duration::from_millis(100),
    };
    send_file(server, &file, &opts).await.unwrap();

    // The wrong key never gets a connection.
    let (_, wrong) = weaklink::crypto::generate_keypair();
    let bad = SendOpts {
        config: Config {
            server_public_key: Some(wrong),
            idle_timeout: Duration::from_millis(800),
            ..Config::default()
        },
        retries: 0,
        backoff: Duration::from_millis(100),
    };
    assert!(send_file(server, &file, &bad).await.is_err());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        std::fs::read(inbox.join("secret.bin")).unwrap(),
        std::fs::read(&file).unwrap()
    );
    let _ = std::fs::remove_dir_all(&src);
    let _ = std::fs::remove_dir_all(&inbox);
}
