//! wl-doctor against a local echo service, directly and through the lossy
//! proxy. Offline mode: no public internet needed.

use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use wl_doctor::check::{run, CheckOpts};
use wl_doctor::report::Level;
use wl_netsim::LinkConfig;

async fn echo_server() -> std::net::SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(wl_doctor::echo::serve_udp(sock));
    addr
}

fn opts(echo: std::net::SocketAddr) -> CheckOpts {
    CheckOpts {
        host: None,
        tcp_port: 443,
        echo: Some(echo.to_string()),
        tcp_echo: None,
        probes: 300,
        interval: Duration::from_millis(5),
        weaklink: None,
        server_pub: None,
        offline: true,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clean_path_has_no_loss() {
    let echo = echo_server().await;
    let r = run(&opts(echo)).await;
    let text = r.render(false);
    assert!(text.contains("0 lost (0.0%)"), "{text}");
    assert!(text.contains("1500-byte packets get through"), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spots_bursty_loss() {
    let echo = echo_server().await;
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let proxy = front.local_addr().unwrap();
    let link = |seed| LinkConfig {
        loss: 0.05,
        burst: Duration::from_millis(60),
        delay: Duration::from_millis(5),
        seed,
        ..Default::default()
    };
    tokio::spawn(wl_netsim::run_proxy_on(front, echo, link(3), link(4)));
    let r = run(&opts(proxy)).await;
    let text = r.render(false);
    assert!(text.contains("losses come in bursts"), "{text}");
    assert!(text.contains("uplink loss"), "{text}");
    assert!(r.worst() >= Level::Warn);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_listening_is_explained() {
    // Bind and drop to get a port that is surely closed.
    let port = UdpSocket::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let mut o = opts(port);
    o.probes = 20;
    let r = run(&o).await;
    let text = r.render(false);
    assert!(text.contains("port unreachable"), "{text}");
    assert_eq!(r.worst(), Level::Bad);
}
