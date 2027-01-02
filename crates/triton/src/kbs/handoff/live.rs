//! The handoff between real test VMs: the test launcher boots them under QEMU TCG and the driver
//! moves the identity and the data. `TRITON_KBS_TEST_MIB` sets the size of the data.

use std::cell::RefCell;
use std::io::Read as _;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use sha2::Digest as _;
use triton_attest::release::Measurements;
use triton_attest::{GenesisDoc, Product, testing};

use super::*;
use crate::kbs::establish::tests::{V1, published, series_a};
use crate::kbs::trust;
use crate::kbs::verify::Session;

const KBS_A: &str = "https://kbs-a.ontriton.io";
/// A release: its tag, and the byte of its MEASUREMENT.
type Release = (&'static str, u8);
const FIRST: Release = (V1, 0x11);
const SECOND: Release = ("kbs-v0.2.0", 0x22);
/// A boot of Trustee under TCG takes minutes.
const BOOT: Duration = Duration::from_secs(600);

/// The live KBS, with the test releases and the test trust document in place of the published.
struct LiveNet {
    live: establish::Live,
    document: RefCell<Vec<u8>>,
}

impl LiveNet {
    fn new(dir: &Path, at: SocketAddr) -> Self {
        Self {
            live: establish::Live::new(dir.join("releases"), Some(at)).unwrap(),
            document: RefCell::default(),
        }
    }

    /// Approves `releases` and pins the genesis of the KBS that answers now.
    async fn publish(&self, releases: &[Release]) {
        let session = self.live.session(KBS_A).await.unwrap();
        let doc = GenesisDoc::from_canonical_json(&session.genesis).unwrap();
        let genesis = hex::encode(doc.hash().unwrap());
        let signed = trust::tests::signed(releases, "a", &genesis);
        self.document.replace(trust::tests::body(&signed));
    }
}

impl Net for LiveNet {
    async fn trust_document(&self, _: &str) -> anyhow::Result<Vec<u8>> {
        Ok(self.document.borrow().clone())
    }

    async fn session(&self, url: &str) -> anyhow::Result<Session> {
        self.live.session(url).await
    }

    async fn release(&self, tag: &str) -> anyhow::Result<Measurements> {
        let release = [FIRST, SECOND].into_iter().find(|r| r.0 == tag);
        Ok(published(release.context("no such release")?.1))
    }
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

/// The MiB of data that the sender stores beside the secret.
fn data_mib() -> u64 {
    let set = std::env::var("TRITON_KBS_TEST_MIB");
    set.map_or(16, |n| n.parse().unwrap())
}

fn free_port() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

/// The test files of one run.
struct Lab {
    dir: PathBuf,
}

impl Lab {
    /// The test image: the released files with the test initrd in the place of the release one.
    fn new(dir: &Path) -> Self {
        let from = PathBuf::from(env("TRITON_KBS_TEST_IMAGE"));
        let image = dir.join("image");
        std::fs::create_dir(&image).unwrap();
        let mut sums = String::new();
        for (name, source) in [
            ("OVMF.fd", "OVMF.fd"),
            ("bzImage", "bzImage"),
            ("initrd.cpio", "test-initrd.cpio"),
            ("cmdline", "cmdline"),
            ("launch.json", "launch.json"),
        ] {
            let bytes = std::fs::read(from.join(source)).unwrap();
            std::fs::write(image.join(name), &bytes).unwrap();
            let hash = hex::encode(sha2::Sha256::digest(&bytes));
            sums += &format!("{hash}  {name}\n");
        }
        std::fs::write(image.join("SHA256SUMS"), sums).unwrap();
        let milan = include_bytes!("../../../../triton-attest/tests/data/test-cert-table.bin");
        std::fs::write(dir.join("milan.certs"), milan).unwrap();
        std::fs::write(dir.join("turin.certs"), testing::turin::cert_table()).unwrap();
        Self {
            dir: dir.to_owned(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// A data disk of zeros with room for the data twice.
    fn blank_disk(&self, name: &str) -> String {
        let path = self.path(name);
        let disk = std::fs::File::create(&path).unwrap();
        disk.set_len((128 + 3 * data_mib()) << 20).unwrap();
        path.to_str().unwrap().to_owned()
    }

    /// Starts `release` on a chip of `product` with the launcher arguments `args`, which name the
    /// series.
    fn boot(&self, name: &str, release: Release, product: Product, args: &[&str]) -> Vm {
        let build = self.path(&format!("{name}.build"));
        let item = serde_json::json!({
            "release": release.0,
            "product": product.to_string().to_lowercase(),
            "measurement": hex::encode([release.1; 48]),
        });
        std::fs::write(&build, item.to_string()).unwrap();
        let certs = self.path(&format!("{}.certs", product.to_string().to_lowercase()));
        let (at, handoff) = (free_port(), free_port());
        let log = self.path(&format!("{name}.log"));
        let out = std::fs::File::create(&log).unwrap();
        let mut command = Command::new(env("TRITON_KBS_TEST_LAUNCH"));
        command
            .args(["run", "--bind", "127.0.0.1"])
            .args(["--host-port", &at.port().to_string()])
            .args(["--handoff-port", &handoff.port().to_string()])
            .arg("--image")
            .arg(self.path("image"))
            .arg("--certs")
            .arg(certs)
            .arg("--test-item")
            .arg(format!("build={}", build.display()))
            .args(args)
            .stdin(Stdio::null())
            .stderr(out.try_clone().unwrap())
            .stdout(out);
        if let Ok(qemu) = std::env::var("TRITON_KBS_TEST_QEMU") {
            command.args(["--qemu", &qemu]);
        }
        Vm {
            child: command.spawn().unwrap(),
            at,
            handoff,
            log,
        }
    }

    /// Starts a receiver on `receiver.img`. After the handoff the same command serves the identity
    /// and reads all of the data back. The series comes with the data, so the label has no effect.
    fn receiver(&self, name: &str, release: Release) -> Vm {
        let (disk, read) = (self.path("receiver.img"), self.mode("read"));
        let disk = disk.to_str().unwrap();
        let args = [
            "--series",
            "b",
            "--disk",
            disk,
            "--receive",
            "--test-item",
            &read,
        ];
        self.boot(name, release, Product::Turin, &args)
    }

    /// The argument that sets the test mode of a VM that serves.
    fn mode(&self, mode: &str) -> String {
        let path = self.path(&format!("{mode}.mode"));
        std::fs::write(&path, format!("{mode} {}", data_mib())).unwrap();
        format!("mode={}", path.display())
    }
}

/// A launcher and its VM. Dropping it stops both.
struct Vm {
    child: Child,
    /// The public listener and the handoff listener.
    at: SocketAddr,
    handoff: SocketAddr,
    log: PathBuf,
}

impl Vm {
    fn log(&self) -> String {
        let mut raw = Vec::new();
        let mut file = std::fs::File::open(&self.log).unwrap();
        file.read_to_end(&mut raw).unwrap();
        String::from_utf8_lossy(&raw).into_owned()
    }

    /// Waits for a console line that holds `want`.
    async fn wait_for(&mut self, want: &str) {
        let started = Instant::now();
        while !self.log().contains(want) {
            let exited = self.child.try_wait().unwrap();
            let late = started.elapsed() > BOOT;
            assert!(exited.is_none() && !late, "no {want:?}: {}", self.log());
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// Waits until the launcher ends, and returns its exit code.
    async fn exit(&mut self) -> Option<i32> {
        let started = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            assert!(started.elapsed() < BOOT, "still up: {}", self.log());
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// Stops the VM as an operator does: SIGTERM to the launcher.
    async fn stop(&mut self) {
        let pid = self.child.id().to_string();
        let sent = Command::new("kill").args(["-TERM", &pid]).status();
        assert!(sent.unwrap().success());
        self.exit().await;
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        // The launcher stops QEMU on SIGTERM and not when it is killed.
        if let Ok(None) = self.child.try_wait() {
            let pid = self.child.id().to_string();
            let _ = Command::new("kill").args(["-TERM", &pid]).status();
            let _ = self.child.wait();
        }
    }
}

/// The sender on Milan with data in its store, the receiver on Turin, and what the driver needs.
struct Scene {
    args: Args,
    ground: Ground,
    /// The published trust document.
    document: RefCell<Vec<u8>>,
    sender: Vm,
    receiver: Vm,
    lab: Lab,
    _dir: tempfile::TempDir,
}

/// Starts a [`FIRST`] sender of series a and a receiver of `next`.
async fn scene(next: Release) -> Scene {
    let dir = tempfile::tempdir().unwrap();
    let lab = Lab::new(dir.path());
    let ground = Ground {
        roots: testing::roots().and(testing::turin::roots()),
        floor: |product, _| match product {
            Product::Turin => testing::turin::TCB,
            _ => testing::TCB,
        },
        trust_url: "https://trust.test".into(),
        trust_key: trust::tests::key(),
        now: trust::tests::NOW,
        config: dir.path().join("config.toml"),
    };
    let from = lab.blank_disk("sender.img");
    lab.blank_disk("receiver.img");
    let store = lab.mode("store");
    let stores = ["--series", "a", "--disk", &from, "--test-item", &store];
    let mut sender = lab.boot("sender", FIRST, Product::Milan, &stores);
    let mut receiver = lab.receiver("receiver", next);
    sender.wait_for("test: stored the probe secret").await;
    receiver.wait_for("triton-kbs-front: serving").await;
    let net = LiveNet::new(dir.path(), sender.at);
    net.publish(&[FIRST, SECOND]).await;
    let args = Args {
        trust: series_a(),
        sender: sender.handoff,
        receiver: Some(receiver.handoff),
        grant: true,
        abort: false,
    };
    Scene {
        args,
        ground,
        document: net.document,
        sender,
        receiver,
        lab,
        _dir: dir,
    }
}

impl Scene {
    fn from(&self) -> Listener {
        Listener::new(self.args.sender).unwrap()
    }

    fn to(&self) -> Listener {
        Listener::new(self.receiver.handoff).unwrap()
    }

    /// The KBS at the receiver, as the driver verifies it.
    async fn served(&self) -> anyhow::Result<Checked> {
        let new = self.net(self.receiver.handoff);
        establish::run(&series_a(), &new, &self.ground, &mut |_| {}).await
    }

    /// The KBS at `at`, with the published trust document.
    fn net(&self, at: SocketAddr) -> LiveNet {
        let mut net = LiveNet::new(&self.lab.dir, at);
        net.document = self.document.clone();
        net
    }

    async fn drive(&self, to: &impl Receives) -> anyhow::Result<String> {
        let served = async || self.served().await;
        let (args, net) = (&self.args, self.net(self.args.sender));
        drive(
            args,
            &net,
            &self.ground,
            |checked| Listener::new_pinned(self.args.sender, &checked.url, checked.leaves.clone()),
            to,
            &served,
            PACE,
        )
        .await
    }

    async fn phase(&self) -> Phase {
        Sends::status(&self.from()).await.unwrap().phase
    }

    /// A KBS of series b behind `--sender` ends the run before any VM changes.
    async fn refuses_another_sender(&mut self) {
        let (disk, serve) = (self.lab.blank_disk("other.img"), self.lab.mode("serve"));
        let args = ["--series", "b", "--disk", &disk, "--test-item", &serve];
        let mut other = self.lab.boot("other", FIRST, Product::Milan, &args);
        other.wait_for("triton-kbs-front: serving").await;
        let right = std::mem::replace(&mut self.args.sender, other.handoff);
        let run = self.drive(&self.to()).await;
        let there = Sends::status(&self.from()).await.unwrap().phase;
        self.args.sender = right;
        assert_eq!(
            (self.phase().await, there),
            (Phase::Serving, Phase::Serving)
        );
        let e = format!("{:#}", run.unwrap_err());
        assert!(e.contains("verify the sender"), "{e}");
        other.stop().await;
    }

    /// Runs the move to its end, and waits until the receiver serves the secret and all of the
    /// data that the sender stored.
    async fn moves(&mut self) {
        if let Err(e) = self.drive(&self.to()).await {
            panic!("{e:#}\n{}\n{}", self.sender.log(), self.receiver.log());
        }
        self.receiver
            .wait_for("test: the probe secret of an earlier boot reached its owner")
            .await;
        let read = format!("test: read back {} MiB", data_mib());
        let log = self.receiver.log();
        assert!(log.contains(&read), "{log}");
        assert_eq!(self.phase().await, Phase::Granted);
        let aborted = self.from().abort().await;
        assert!(matches!(aborted, Err(Failure::Refused(403))), "{aborted:?}");
    }
}

/// A receiver whose VM is lost before it gets the grant.
struct NoAccept(Listener);

impl Receives for NoAccept {
    async fn status(&self) -> Result<Status, Failure> {
        Receives::status(&self.0).await
    }

    async fn take(&self, snapshot: &str, from: u64, pieces: Vec<u8>) -> Result<(), Failure> {
        self.0.take(snapshot, from, pieces).await
    }

    async fn offer(&self) -> Result<Offer, Failure> {
        self.0.offer().await
    }

    async fn accept(&self, _: &peers::Granted, _: &Document) -> Result<(), Failure> {
        Err(Failure::Refused(403))
    }
}

#[tokio::test]
#[ignore = "boots test VMs; needs TRITON_KBS_TEST_IMAGE and TRITON_KBS_TEST_LAUNCH"]
async fn an_upgrade_moves_to_another_cpu_generation() {
    let mut s = scene(SECOND).await;
    // The public listener of the sender has no handoff route, and that of a receiver is closed.
    for at in [s.sender.at, s.receiver.at] {
        let public = Listener::new(at).unwrap();
        assert!(Sends::status(&public).await.is_err());
    }
    // The sender itself refuses a build that no signed document approves.
    let offer = s.to().offer().await.unwrap();
    let refused = s.from().grant(&offer, &Document::default()).await;
    assert!(matches!(refused, Err(Failure::Refused(403))), "{refused:?}");
    assert_eq!(s.phase().await, Phase::Serving);
    s.refuses_another_sender().await;
    s.moves().await;
    // The receiver counts the same usage as the sender did.
    let usage = |vm: &Vm| {
        let log = vm.log();
        let mut lines = log.lines().filter_map(|l| l.split_once("test: usage "));
        lines.next().unwrap().1.trim_end().to_owned()
    };
    assert!(usage(&s.sender).contains(r#""keys":1,"bytes":11}"#));
    assert_eq!(usage(&s.receiver), usage(&s.sender));
    let new = s.served().await.unwrap();
    // Clients reach the same VM at its public listener.
    let public = s.net(s.receiver.at);
    let public = establish::run(&series_a(), &public, &s.ground, &mut |_| {}).await;
    assert_eq!(public.unwrap().leaves, new.leaves);
    assert_eq!(new.evidence.release, SECOND.0);
    s.sender.stop().await;
    s.receiver.stop().await;
}

/// A move to the same build, whose first receiver is lost after the grant. The sender keeps its
/// writes stopped over a restart, and it grants again to a new receiver.
#[tokio::test]
#[ignore = "boots test VMs; needs TRITON_KBS_TEST_IMAGE and TRITON_KBS_TEST_LAUNCH"]
async fn a_new_receiver_takes_the_place_of_a_lost_one() {
    let mut s = scene(FIRST).await;
    let e = s.drive(&NoAccept(s.to())).await.unwrap_err();
    assert!(format!("{e:#}").contains("accept the grant"), "{e:#}");
    s.receiver.stop().await;
    s.sender.stop().await;

    let (disk, serve) = (s.lab.path("sender.img"), s.lab.mode("serve"));
    let disk = disk.to_str().unwrap();
    let args = ["--series", "a", "--disk", disk, "--test-item", &serve];
    s.sender = s.lab.boot("again", FIRST, Product::Milan, &args);
    s.lab.blank_disk("receiver.img");
    s.receiver = s.lab.receiver("second", FIRST);
    s.sender.wait_for("triton-kbs-front: serving").await;
    s.receiver.wait_for("triton-kbs-front: serving").await;
    s.args.sender = s.sender.handoff;
    s.args.receiver = Some(s.receiver.handoff);
    assert_eq!(s.phase().await, Phase::Granted);
    s.moves().await;
    s.sender.stop().await;
    s.receiver.stop().await;
}
