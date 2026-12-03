//! Loads the real XDP program on a veth pair. Needs root with CAP_BPF and
//! CAP_NET_ADMIN: `sudo -E cargo test -p triton-shreds --features kernel-tests`.
#![cfg(all(target_os = "linux", feature = "kernel-tests"))]

use std::net::UdpSocket;
use std::process::Command;
use std::time::Duration;

use triton_shreds::monitor::Monitor as _;
use triton_shreds::xdp::XdpMonitor;

const NS: &str = "triton-test-peer";
const HOST_IF: &str = "trtest0";
const PEER_IF: &str = "trtest1";
const HOST_IP: &str = "10.203.0.1";
const PORT: u16 = 18001;

fn sh(args: &[&str]) {
    let status = Command::new(args[0])
        .args(&args[1..])
        .status()
        .expect("spawn");
    assert!(status.success(), "{args:?} failed");
}

/// Sends one UDP datagram from the peer namespace, so it enters on HOST_IF.
fn send_from_peer(payload: &str) {
    let script = format!("printf '%s' '{payload}' > /dev/udp/{HOST_IP}/{PORT}");
    sh(&["ip", "netns", "exec", NS, "bash", "-c", &script]);
}

struct Veth;

impl Veth {
    fn up() -> Self {
        let _ = Command::new("ip").args(["netns", "del", NS]).status();
        sh(&["ip", "netns", "add", NS]);
        sh(&[
            "ip", "link", "add", HOST_IF, "type", "veth", "peer", "name", PEER_IF,
        ]);
        sh(&["ip", "link", "set", PEER_IF, "netns", NS]);
        sh(&[
            "ip",
            "addr",
            "add",
            &format!("{HOST_IP}/30"),
            "dev",
            HOST_IF,
        ]);
        sh(&["ip", "link", "set", HOST_IF, "up"]);
        sh(&[
            "ip",
            "-n",
            NS,
            "addr",
            "add",
            "10.203.0.2/30",
            "dev",
            PEER_IF,
        ]);
        sh(&["ip", "-n", NS, "link", "set", PEER_IF, "up"]);
        sh(&["ip", "-n", NS, "link", "set", "lo", "up"]);
        Veth
    }
}

impl Drop for Veth {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["link", "del", HOST_IF]).status();
        let _ = Command::new("ip").args(["netns", "del", NS]).status();
    }
}

fn recv(socket: &UdpSocket) -> Option<String> {
    let mut buf = [0u8; 64];
    socket
        .recv(&mut buf)
        .ok()
        .map(|n| String::from_utf8_lossy(&buf[..n]).into_owned())
}

fn xdp_attached() -> bool {
    let out = Command::new("ip")
        .args(["link", "show", HOST_IF])
        .output()
        .expect("ip link show");
    String::from_utf8_lossy(&out.stdout).contains("xdp")
}

#[tokio::test(flavor = "multi_thread")]
async fn counts_passes_and_verifies_on_a_real_interface() {
    let _veth = Veth::up();
    let socket = UdpSocket::bind((HOST_IP, PORT)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let monitor = XdpMonitor::attach(HOST_IF, PORT).expect("attach");
    assert!(xdp_attached());

    send_from_peer("shred");
    assert_eq!(
        recv(&socket).as_deref(),
        Some("shred"),
        "organic traffic must pass"
    );
    let stats = monitor.stats().unwrap();
    assert!(stats.packets >= 1 && stats.last_seen.is_some(), "{stats:?}");

    let nonce = "triton-verify-01";
    monitor.arm(nonce.as_bytes()).await.unwrap();
    send_from_peer(nonce);
    assert!(
        monitor.wait(Duration::from_secs(2)).await.unwrap(),
        "armed nonce must be reported"
    );
    assert_eq!(recv(&socket), None, "the matched nonce must be dropped");

    monitor.disarm().unwrap();
    send_from_peer(nonce);
    assert_eq!(
        recv(&socket).as_deref(),
        Some(nonce),
        "a disarmed nonce is ordinary traffic"
    );

    drop(monitor);
    assert!(
        !xdp_attached(),
        "dropping the monitor must detach the program"
    );
}
