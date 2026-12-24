//! The handoff between real test VMs: the test launcher boots them under QEMU TCG and the driver
//! moves the identity and the data. `TRITON_KBS_TEST_MIB` sets the size of the data.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::Read as _;
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::Instant;

use p384::ecdsa::signature::Signer as _;
use sha2::Digest as _;
use triton_attest::authority::descriptor_with;
use triton_attest::release::Measurements;
use triton_attest::{GenesisRecord, GuestPolicy, Product, testing};

use super::peers::VoidRequest;
use super::*;
use crate::kbs::establish::tests::series_a;
use crate::kbs::trust;
use crate::kbs::verify::Session;

const KBS_A: &str = "https://kbs-a.ontriton.io";
const V1: &str = "kbs-v0.1.0";
const V2: &str = "kbs-v0.2.0";
const POLICY: GuestPolicy = GuestPolicy(0x30000);
/// A boot of Trustee under TCG takes minutes.
const BOOT: Duration = Duration::from_secs(600);

/// A published release: its MEASUREMENT, and the releases before it.
struct Release {
    tag: &'static str,
    measurement: [u8; 48],
    /// The `predecessors` value of `measurements.json`.
    predecessors: serde_json::Value,
}

impl Release {
    fn first() -> Self {
        Self {
            tag: V1,
            measurement: [0x11; 48],
            predecessors: serde_json::json!({}),
        }
    }

    /// The release after [`Release::first`], which its build lists.
    fn second() -> Self {
        let listed = [hex::encode(Self::first().measurement)];
        Self {
            tag: V2,
            measurement: [0x22; 48],
            predecessors: serde_json::json!({ V1: listed }),
        }
    }

    /// Its verified files.
    fn loaded(&self) -> Loaded {
        let json = serde_json::json!({ "predecessors": self.predecessors });
        Loaded {
            measurements: Measurements {
                measurements: vec![self.measurement],
                policy: POLICY,
            },
            sums_sha256: [0; 32],
            json: json.to_string().into_bytes(),
        }
    }

    /// The test item that makes a test VM this release on a chip of `product`.
    fn build(&self, product: Product) -> Vec<u8> {
        serde_json::json!({
            "release": self.tag,
            "product": product.to_string().to_lowercase(),
            "measurement": hex::encode(self.measurement),
            "predecessors": self.predecessors,
        })
        .to_string()
        .into_bytes()
    }

    /// The entry for a move to this release.
    fn entry(&self, genesis_id: &str) -> SuccessorEntry {
        SuccessorEntry {
            genesis_id: genesis_id.to_owned(),
            release: ReleaseTag::parse(self.tag).unwrap(),
            measurement: self.measurement,
            policy: POLICY,
        }
    }
}

/// The canonical entry and its approval by the test approval key.
fn approve(entry: &SuccessorEntry) -> (Vec<u8>, Vec<u8>) {
    let message = entry.approval_message().unwrap();
    let signature: p384::ecdsa::Signature = testing::approval_key().sign(&message);
    let approval = signature.normalize_s().to_bytes().to_vec();
    (entry.canonical_json().unwrap(), approval)
}

/// The live KBS, with the test releases and the test trust document in place of the published.
struct LiveNet {
    live: establish::Live,
    releases: BTreeMap<&'static str, Loaded>,
    document: RefCell<Vec<u8>>,
}

impl LiveNet {
    fn new(dir: &Path, at: SocketAddr) -> Self {
        let releases = [Release::first(), Release::second()];
        Self {
            live: establish::Live::new(dir.join("releases"), Some(at)).unwrap(),
            releases: releases.map(|r| (r.tag, r.loaded())).into(),
            document: RefCell::default(),
        }
    }

    /// Pins the genesis of the KBS that answers now.
    async fn pin(&self) {
        let session = self.live.session(KBS_A).await.unwrap();
        let record = GenesisRecord::from_json(&session.genesis).unwrap();
        let hash = hex::encode(record.hash().unwrap());
        let mut signed = trust::tests::signed(1, "a", &hash);
        signed.a().genesis_release_sums = "00".repeat(32);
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

    async fn release(&self, tag: &str) -> anyhow::Result<Loaded> {
        self.releases.get(tag).cloned().context("no such release")
    }

    async fn kds_vcek(&self, _: &[u8]) -> anyhow::Result<Vec<u8>> {
        bail!("the host passes every VCEK")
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
    fn boot(&self, name: &str, release: &Release, product: Product, args: &[&str]) -> Vm {
        let build = self.path(&format!("{name}.build"));
        std::fs::write(&build, release.build(product)).unwrap();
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
    /// and reads all of the data back.
    fn receiver(&self, name: &str, release: &Release, label: &str) -> Vm {
        let (disk, read) = (self.path("receiver.img"), self.mode("read"));
        let disk = disk.to_str().unwrap();
        let args = [
            "--series",
            label,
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

/// The generation and the grant count that the KBS shows in fresh evidence. A front that starts
/// again with a new leaf answers after a moment.
async fn counts(net: &LiveNet, ground: &Ground) -> (u64, u64) {
    let started = Instant::now();
    loop {
        match establish::run(&series_a(), net, ground, &mut |_| {}).await {
            Ok(checked) => return (checked.generation, checked.live.last().unwrap().grants),
            Err(e) => assert!(started.elapsed() < Duration::from_secs(120), "{e:#}"),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// The sender on Milan with data in its store, the receiver on Turin, and what the driver needs.
struct Scene {
    /// The entry and the approval for the receiver, as files in `lab` too.
    entry: Vec<u8>,
    approval: Vec<u8>,
    genesis_id: String,
    args: Args,
    ground: Ground,
    net: LiveNet,
    sender: Vm,
    receiver: Vm,
    lab: Lab,
    _dir: tempfile::TempDir,
}

/// Starts a [`Release::first`] sender of series a and a receiver of `next` with the series label
/// `label`. Only an upgrade takes an entry.
async fn scene(next: &Release, label: &str) -> Scene {
    let dir = tempfile::tempdir().unwrap();
    let lab = Lab::new(dir.path());
    let json: serde_json::Value = serde_json::from_str(testing::APPROVAL_KEY_JSON).unwrap();
    let key = (
        json["kid"].as_str().unwrap(),
        json["spki"].as_str().unwrap(),
    );
    let ground = Ground {
        roots: testing::roots().and(testing::turin::roots()),
        floor: |product| match product {
            Product::Turin => testing::turin::TCB,
            _ => testing::TCB,
        },
        trust_url: "https://trust.test".into(),
        trust_key: Some(trust::tests::key()),
        authorities: vec![descriptor_with(Some(key))],
        now: trust::tests::NOW,
        config: dir.path().join("config.toml"),
    };
    let from = lab.blank_disk("sender.img");
    lab.blank_disk("receiver.img");
    let store = lab.mode("store");
    let stores = ["--series", "a", "--disk", &from, "--test-item", &store];
    let mut sender = lab.boot("sender", &Release::first(), Product::Milan, &stores);
    let mut receiver = lab.receiver("receiver", next, label);
    sender.wait_for("test: stored the probe secret").await;
    receiver.wait_for("triton-kbs-front: serving").await;
    let net = LiveNet::new(dir.path(), sender.at);
    net.pin().await;
    let session = net.live.session(KBS_A).await.unwrap();
    let genesis = GenesisRecord::from_json(&session.genesis).unwrap();
    let genesis_id = genesis.doc.genesis_id;
    let (entry, approval) = approve(&next.entry(&genesis_id));
    std::fs::write(lab.path("entry.json"), &entry).unwrap();
    std::fs::write(lab.path("entry.sig"), &approval).unwrap();
    let upgrade = next.tag != V1;
    let args = Args {
        trust: series_a(),
        sender: sender.handoff,
        receiver: Some(receiver.handoff),
        receiver_public: Some(receiver.at),
        public: Some(sender.at),
        entry: upgrade.then(|| lab.path("entry.json")),
        approval: upgrade.then(|| lab.path("entry.sig")),
        grant: false,
        abort: false,
    };
    Scene {
        entry,
        approval,
        genesis_id,
        args,
        ground,
        net,
        sender,
        receiver,
        lab,
        _dir: dir,
    }
}

impl Scene {
    /// The network with the KBS at the public address of the receiver.
    fn at_receiver(&self) -> LiveNet {
        let dir = self.lab.path("releases");
        let releases = [Release::first(), Release::second()];
        LiveNet {
            live: establish::Live::new(dir, Some(self.receiver.at)).unwrap(),
            releases: releases.map(|r| (r.tag, r.loaded())).into(),
            document: self.net.document.clone(),
        }
    }

    async fn drive(&self, to: &impl Receives) -> anyhow::Result<String> {
        let from = Listener::new(self.sender.handoff).unwrap();
        let new = Public {
            trust: &self.args.trust,
            net: self.at_receiver(),
            ground: &self.ground,
        };
        drive(&self.args, &self.net, &self.ground, &from, to, &new, PACE).await
    }

    /// Waits until the receiver serves the secret and all of the data that the sender stored.
    async fn reads_back(&mut self) {
        self.receiver
            .wait_for("test: the probe secret of an earlier boot reached its owner")
            .await;
        let read = format!("test: read back {} MiB", data_mib());
        let log = self.receiver.log();
        assert!(log.contains(&read), "{log}");
    }

    async fn phase(&self) -> Phase {
        let from = Listener::new(self.sender.handoff).unwrap();
        Sends::status(&from).await.unwrap().phase
    }

    fn logs(&self) -> String {
        format!("{}\n{}", self.sender.log(), self.receiver.log())
    }

    /// The signed statement that voids the grant of the sender.
    async fn void(&self) -> anyhow::Result<VoidRequest> {
        let kbs = establish::run_session(&series_a(), &self.net, &self.ground, &mut |_| {}).await?;
        let from = Listener::new(self.sender.handoff)?;
        let status = Sends::status(&from).await.unwrap();
        let statement = void::statement(&kbs, &status, &[self.at_receiver()]).await?;
        Ok(sign_void(&statement))
    }
}

fn sign_void(statement: &triton_attest::handoff::Void) -> VoidRequest {
    let signature: p384::ecdsa::Signature =
        testing::approval_key().sign(&statement.message().unwrap());
    VoidRequest {
        statement: statement.canonical_json().unwrap(),
        signature: signature.normalize_s().to_bytes().to_vec(),
    }
}

/// The sender itself refuses each request with a wrong part.
async fn refuses_wrong_entries(s: &Scene, next: &Release) {
    let mut other = next.entry(&s.genesis_id);
    other.genesis_id = "ab".repeat(16);
    let flip = |bytes: &[u8]| {
        let mut bytes = bytes.to_vec();
        *bytes.last_mut().unwrap() ^= 1;
        bytes
    };
    let (entry, approval) = (s.entry.clone(), s.approval.clone());
    let refusals = if next.tag != V1 {
        vec![
            (
                "the offer names kbs-v0.2.0, and this handoff goes to kbs-v0.1.0",
                Default::default(),
            ),
            (
                "the approval signature is not 96 bytes",
                (entry.clone(), Vec::new()),
            ),
            (
                "the approval signature does not verify",
                (entry.clone(), flip(&approval)),
            ),
            ("the entry names another identity", approve(&other)),
        ]
    } else {
        vec![("kbs-v0.1.0 is not newer than kbs-v0.1.0", (entry, approval))]
    };
    let from = Listener::new(s.sender.handoff).unwrap();
    let to = Listener::new(s.receiver.handoff).unwrap();
    for (why, (entry, approval)) in refusals {
        let offered = loop {
            let nonce = from.nonce().await.unwrap();
            match to.offer(&s.genesis_id, &nonce).await {
                Ok(offered) => break offered,
                Err(Failure::Refused(429)) => tokio::time::sleep(Duration::from_secs(2)).await,
                Err(e) => panic!("{e:?}: {}", s.receiver.log()),
            }
        };
        let request = GrantRequest {
            offered,
            entry,
            approval,
        };
        let before = s.sender.log().len();
        let answer = from.grant(&request).await;
        let log = s.sender.log().split_off(before);
        let refused = matches!(answer, Err(Failure::Refused(403)));
        assert!(refused && log.contains(why), "{why}: {log}");
    }
}

/// Moves the identity and the data to `next` on another CPU generation.
async fn moves_to(next: Release) {
    let mut s = scene(&next, "a").await;
    assert_eq!(counts(&s.net, &s.ground).await, (0, 0));
    // The public listener of the sender has no handoff route, and that of a receiver is closed.
    for at in [s.sender.at, s.receiver.at] {
        let public = Listener::new(at).unwrap();
        assert!(Sends::status(&public).await.is_err());
    }
    refuses_wrong_entries(&s, &next).await;

    let to = Listener::new(s.receiver.handoff).unwrap();
    let plan = s.drive(&to).await.unwrap();
    assert!(plan.contains("nothing changed"), "{plan}");
    assert_eq!(s.phase().await, Phase::Serving);
    s.args.grant = true;
    let started = Instant::now();
    let steps = match s.drive(&to).await {
        Ok(steps) => steps,
        Err(e) => panic!("{e:#}\n{}", s.logs()),
    };
    println!("{steps}");
    println!("{} MiB: verified after {:?}", data_mib(), started.elapsed());

    s.reads_back().await;
    // The receiver counts the same usage as the sender did.
    let usage = |vm: &Vm| {
        let log = vm.log();
        let mut lines = log.lines().filter_map(|l| l.split_once("test: usage "));
        lines.next().unwrap().1.trim_end().to_owned()
    };
    assert!(usage(&s.sender).contains(r#""keys":1,"bytes":11}"#));
    assert_eq!(usage(&s.receiver), usage(&s.sender));
    let new = s.at_receiver();
    let checked = establish::run(&series_a(), &new, &s.ground, &mut |_| {})
        .await
        .unwrap();
    assert_eq!(checked.generation, 1);
    assert_eq!(checked.evidence_release, next.tag);
    assert_eq!(
        (checked.pin.as_str(), checked.handoffs.len()),
        ("matched", 1)
    );

    // The sender has the proof. It still answers reads, and no statement ends the grant.
    assert_eq!(s.phase().await, Phase::Accepted);
    assert_eq!(counts(&s.net, &s.ground).await, (0, 1));
    assert!(s.void().await.is_err());
    let from = Listener::new(s.sender.handoff).unwrap();
    let record = Sends::status(&from).await.unwrap().record;
    let record = Record::from_canonical_json(&record).unwrap();
    let statement = triton_attest::handoff::Void::of(&record, &s.genesis_id, "a").unwrap();
    let sent = from.void(&sign_void(&statement)).await;
    assert!(matches!(sent, Err(Failure::Refused(403))), "{sent:?}");
    // The same command again changes nothing.
    let again = s.drive(&to).await.unwrap();
    assert!(
        again.contains("serves the identity at generation 1"),
        "{again}"
    );
    s.sender.stop().await;
    s.receiver.stop().await;
}

/// The handoff listener of a receiver that never gets the grant.
struct NoAccept(Listener);

impl Receives for NoAccept {
    async fn status(&self) -> Result<Status, Failure> {
        Receives::status(&self.0).await
    }

    async fn take(&self, snapshot: &str, from: u64, pieces: Vec<u8>) -> Result<(), Failure> {
        self.0.take(snapshot, from, pieces).await
    }

    async fn offer(&self, genesis_id: &str, nonce: &[u8; 32]) -> Result<Offered, Failure> {
        self.0.offer(genesis_id, nonce).await
    }

    async fn accept(&self, _: &AcceptRequest) -> Result<(), Failure> {
        Err(Failure::Refused(403))
    }
}

#[tokio::test]
#[ignore = "boots test VMs; needs TRITON_KBS_TEST_IMAGE and TRITON_KBS_TEST_LAUNCH"]
async fn an_upgrade_moves_to_another_cpu_generation() {
    moves_to(Release::second()).await;
}

#[tokio::test]
#[ignore = "boots test VMs; needs TRITON_KBS_TEST_IMAGE and TRITON_KBS_TEST_LAUNCH"]
async fn the_same_build_moves_to_another_cpu_generation_without_an_entry() {
    moves_to(Release::first()).await;
}

/// The receiver is lost after the grant. The sender keeps its writes stopped over a restart, and
/// the signed statement lets them go on.
#[tokio::test]
#[ignore = "boots test VMs; needs TRITON_KBS_TEST_IMAGE and TRITON_KBS_TEST_LAUNCH"]
async fn a_signed_statement_ends_the_grant_to_a_lost_receiver() {
    let mut s = scene(&Release::first(), "a").await;
    s.args.grant = true;
    let to = NoAccept(Listener::new(s.receiver.handoff).unwrap());
    let e = s.drive(&to).await.unwrap_err();
    assert!(format!("{e:#}").contains("accept the grant"), "{e:#}");
    s.receiver.stop().await;
    s.sender.stop().await;
    let disk = s.lab.path("sender.img");
    let serve = s.lab.mode("serve");
    let disk = disk.to_str().unwrap();
    let args = ["--series", "a", "--disk", disk, "--test-item", &serve];
    s.sender = s
        .lab
        .boot("again", &Release::first(), Product::Milan, &args);
    s.sender.wait_for("triton-kbs-front: serving").await;
    s.net.live = establish::Live::new(s.lab.path("releases"), Some(s.sender.at)).unwrap();
    assert_eq!(s.phase().await, Phase::Granted);

    let good = s.void().await.unwrap();
    let from = Listener::new(s.sender.handoff).unwrap();
    let mut bad = good.clone();
    bad.signature[95] ^= 1;
    let sent = from.void(&bad).await;
    assert!(matches!(sent, Err(Failure::Refused(403))), "{sent:?}");
    assert_eq!(s.phase().await, Phase::Granted);
    from.void(&good).await.unwrap();
    // The front starts again with a leaf that names the new state.
    let started = Instant::now();
    while !matches!(Sends::status(&from).await, Ok(s) if s.phase == Phase::Serving) {
        assert!(started.elapsed() < BOOT, "{}", s.sender.log());
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    s.sender.stop().await;
}

/// The handoff listener of a receiver whose status leaves out its label.
struct Unlabelled(Listener);

impl Receives for Unlabelled {
    async fn status(&self) -> Result<Status, Failure> {
        let status = Receives::status(&self.0).await?;
        Ok(Status {
            series: String::new(),
            ..status
        })
    }

    async fn take(&self, snapshot: &str, from: u64, pieces: Vec<u8>) -> Result<(), Failure> {
        self.0.take(snapshot, from, pieces).await
    }

    async fn offer(&self, genesis_id: &str, nonce: &[u8; 32]) -> Result<Offered, Failure> {
        self.0.offer(genesis_id, nonce).await
    }

    async fn accept(&self, request: &AcceptRequest) -> Result<(), Failure> {
        self.0.accept(request).await
    }
}

/// The command refuses a receiver with the label of another series while the sender takes writes.
/// After a grant, the receiver refuses by itself, and a start with the right label finishes.
#[tokio::test]
#[ignore = "boots test VMs; needs TRITON_KBS_TEST_IMAGE and TRITON_KBS_TEST_LAUNCH"]
async fn a_receiver_with_a_wrong_label_stops_no_write_and_a_right_label_recovers() {
    let mut s = scene(&Release::first(), "b").await;
    s.args.grant = true;
    let to = Listener::new(s.receiver.handoff).unwrap();
    let e = s.drive(&to).await.unwrap_err();
    assert!(format!("{e:#}").contains("with --series a"), "{e:#}");
    assert_eq!(s.phase().await, Phase::Serving);
    let held = Receives::status(&to).await.unwrap();
    assert_eq!((held.series.as_str(), held.pieces), ("b", 0));

    let e = s.drive(&Unlabelled(to)).await.unwrap_err();
    assert!(format!("{e:#}").contains("accept the grant"), "{e:#}");
    let log = s.receiver.log();
    assert!(log.contains("the host passed series b"), "{log}");
    assert_eq!(s.phase().await, Phase::Granted);

    s.receiver.stop().await;
    s.receiver = s.lab.receiver("relabelled", &Release::first(), "a");
    s.receiver.wait_for("triton-kbs-front: serving").await;
    let to = Listener::new(s.receiver.handoff).unwrap();
    if let Err(e) = s.drive(&to).await {
        panic!("{e:#}\n{}", s.logs());
    }
    s.reads_back().await;
    assert_eq!(s.phase().await, Phase::Accepted);
    s.sender.stop().await;
    s.receiver.stop().await;
}
