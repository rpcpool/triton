//! The handoff between real test VMs: the test launcher boots them under QEMU TCG and the driver
//! moves the identity. `kbs/README.md` says how to run it.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::Read as _;
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::Instant;

use p384::ecdsa::signature::Signer as _;
use sha2::Digest as _;
use triton_attest::authority::descriptor_with;
use triton_attest::handoff::ProductEntry;
use triton_attest::{GuestPolicy, Product, testing};

use super::*;
use crate::kbs::establish::tests::series_a;
use crate::kbs::release::Measured;
use crate::kbs::trust;
use crate::kbs::verify::Session;

const V1: &str = "kbs-v0.1.0";
const V2: &str = "kbs-v0.2.0";
const POLICY: GuestPolicy = GuestPolicy(0x30000);
/// A boot of Trustee under TCG takes minutes.
const BOOT: Duration = Duration::from_secs(600);

/// A published release: one MEASUREMENT per generation, and the releases before it.
struct Release {
    tag: &'static str,
    milan: [u8; 48],
    turin: [u8; 48],
    /// The `predecessors` value of `measurements.json`.
    predecessors: serde_json::Value,
}

impl Release {
    fn first() -> Self {
        Self {
            tag: V1,
            milan: [0x11; 48],
            turin: [0x12; 48],
            predecessors: serde_json::json!({}),
        }
    }

    /// The release after [`Release::first`], which its build lists.
    fn second() -> Self {
        let first = Self::first();
        let listed = serde_json::json!({
            "milan": hex::encode(first.milan),
            "turin": hex::encode(first.turin),
        });
        Self {
            tag: V2,
            milan: [0x21; 48],
            turin: [0x22; 48],
            predecessors: serde_json::json!({ V1: listed }),
        }
    }

    fn products(&self) -> [(Product, [u8; 48]); 2] {
        [(Product::Milan, self.milan), (Product::Turin, self.turin)]
    }

    /// Its signed files. The test release key stands for the release workflow.
    fn loaded(&self) -> Loaded {
        let measurements = serde_json::json!({
            "launch": {"policy": "0x30000"},
            "measurements": {
                "EPYC-Milan": hex::encode(self.milan),
                "EPYC-Turin": hex::encode(self.turin),
            },
            "predecessors": self.predecessors,
        });
        let measurements = measurements.to_string().into_bytes();
        let hash = hex::encode(sha2::Sha256::digest(&measurements));
        let sums = format!("{hash}  measurements.json\n").into_bytes();
        let message = testing::release_message(self.tag, &sums);
        let signature: p384::ecdsa::Signature = testing::release_key().sign(&message);
        let measured = self.products().map(|(product, measurement)| {
            let release = self.tag.to_owned();
            let measured = Measured {
                release,
                product,
                measurement,
            };
            (measured, POLICY)
        });
        let files = [sums, signature.to_bytes().to_vec(), measurements];
        Loaded::of(measured.to_vec(), files).unwrap()
    }

    /// The test item that makes a test VM this release on a chip of `product`.
    fn build(&self, product: Product) -> Vec<u8> {
        let (_, measurement) = self
            .products()
            .into_iter()
            .find(|(p, _)| *p == product)
            .unwrap();
        serde_json::json!({
            "release": self.tag,
            "product": product.to_string().to_lowercase(),
            "measurement": hex::encode(measurement),
            "predecessors": self.predecessors,
        })
        .to_string()
        .into_bytes()
    }

    /// The entry for a move to this release that names both test chips.
    fn entry(&self, genesis_id: &str) -> SuccessorEntry {
        let named = [
            (testing::chip_id(), testing::TCB),
            (testing::turin::chip_id(), testing::turin::TCB),
        ];
        let products = self.products().into_iter().zip(named);
        SuccessorEntry {
            genesis_id: genesis_id.to_owned(),
            release: ReleaseTag::parse(self.tag).unwrap(),
            products: products
                .map(|((product, measurement), (chip, min))| ProductEntry {
                    product,
                    measurement,
                    chips: vec![chip],
                    min_tcb: Some(min),
                })
                .collect(),
            policy: POLICY,
            sums_sha256: self.loaded().signed.sums_sha256,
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
        let session = self
            .live
            .session("https://kbs-a.ontriton.io")
            .await
            .unwrap();
        let record = GenesisRecord::from_json(&session.genesis).unwrap();
        let mut signed = trust::tests::signed(1);
        let hash = hex::encode(record.hash().unwrap());
        signed.genesis.insert("a".into(), hash);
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

    /// A data disk of zeros.
    fn blank_disk(&self, name: &str) -> PathBuf {
        let path = self.path(name);
        let disk = std::fs::File::create(&path).unwrap();
        disk.set_len(128 << 20).unwrap();
        path
    }

    /// Starts `release` on a chip of `product` with the launcher arguments `args`.
    fn boot(&self, name: &str, release: &Release, product: Product, args: &[&str]) -> Vm {
        let build = self.path(&format!("{name}.build"));
        std::fs::write(&build, release.build(product)).unwrap();
        let certs = self.path(&format!("{}.certs", product.to_string().to_lowercase()));
        let (at, handoff) = (free_port(), free_port());
        let log = self.path(&format!("{name}.log"));
        let out = std::fs::File::create(&log).unwrap();
        let mut command = Command::new(env("TRITON_KBS_TEST_LAUNCH"));
        command
            .args(["run", "--bind", "127.0.0.1", "--series", "a"])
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

    /// The argument that sets the test mode of a VM that serves.
    fn mode(&self, mode: &str) -> String {
        let path = self.path(&format!("{mode}.mode"));
        std::fs::write(&path, mode).unwrap();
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

/// The generation and the grant count that the KBS shows in fresh evidence.
async fn counts(net: &LiveNet, ground: &Ground) -> (u64, u64) {
    let checked = establish::run(&series_a(), net, ground, &mut |_| {})
        .await
        .unwrap();
    let live = checked.live.last().unwrap();
    (checked.generation, live.grants)
}

/// Moves the identity of a [`Release::first`] VM on Milan to `next` on Turin.
async fn moves_to(next: Release) {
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

    // Genesis on the first host, and a secret in the store.
    let disk = lab.blank_disk("sender.img");
    let store = lab.mode("store");
    let serve = ["--disk", disk.to_str().unwrap(), "--test-item", &store];
    let mut sender = lab.boot("sender", &Release::first(), Product::Milan, &serve);
    // The second host starts a receiver of the next build.
    let mut receiver = lab.boot("receiver", &next, Product::Turin, &["--receive"]);
    sender.wait_for("test: stored the probe secret").await;
    receiver.wait_for("triton-kbs-front: serving").await;
    let net = LiveNet::new(dir.path(), sender.at);
    net.pin().await;
    assert_eq!(counts(&net, &ground).await, (0, 0));

    // The sender itself refuses each request with a wrong part, and counts no grant.
    let genesis = net.live.session("https://kbs-a.ontriton.io").await.unwrap();
    let genesis_id = GenesisRecord::from_json(&genesis.genesis)
        .unwrap()
        .doc
        .genesis_id;
    let good = next.entry(&genesis_id);
    let (entry, approval) = approve(&good);
    let mut other_chip = good.clone();
    other_chip.products[1].chips = vec![[3; 64]];
    let mut other_series = good.clone();
    other_series.genesis_id = "ab".repeat(16);
    let peers = Https::new(
        "https://kbs-a.ontriton.io",
        sender.handoff,
        receiver.handoff,
    )
    .unwrap();
    // The public listener has no handoff route, and a receiver has no public listener.
    let public = Https::new("https://kbs-a.ontriton.io", sender.at, receiver.at).unwrap();
    assert!(public.nonce().await.is_err());
    let offer = public.offer(&genesis_id, &[0; 32]).await;
    assert!(matches!(offer, Err(Failure::Unreachable(_))), "{offer:?}");
    let [sums, bundle, measurements] = next.loaded().files;
    let flip = |bytes: &[u8]| {
        let mut bytes = bytes.to_vec();
        *bytes.last_mut().unwrap() ^= 1;
        bytes
    };
    for (why, (entry, approval), bundle) in [
        (
            "the chip is not in the chip list of this build",
            Default::default(),
            Vec::new(),
        ),
        (
            "the approval signature is not 96 bytes",
            (entry.clone(), Vec::new()),
            bundle.clone(),
        ),
        (
            "the approval signature does not verify",
            (entry.clone(), flip(&approval)),
            bundle.clone(),
        ),
        (
            "the release workflow did not sign SHA256SUMS for this tag",
            (entry.clone(), approval.clone()),
            flip(&bundle),
        ),
        (
            "the chip is not in the entry",
            approve(&other_chip),
            bundle.clone(),
        ),
        (
            "the entry names another identity",
            approve(&other_series),
            bundle.clone(),
        ),
    ] {
        let offered = loop {
            let nonce = peers.nonce().await.unwrap();
            match peers.offer(&genesis_id, &nonce).await {
                Ok(offered) => break offered,
                Err(Failure::Refused(429)) => tokio::time::sleep(Duration::from_secs(2)).await,
                Err(e) => panic!("{e:?}: {}", receiver.log()),
            }
        };
        let named = !entry.is_empty();
        let request = GrantRequest {
            offered,
            entry,
            approval,
            sums: if named { sums.clone() } else { Vec::new() },
            bundle,
            measurements: if named {
                measurements.clone()
            } else {
                Vec::new()
            },
        };
        let before = sender.log().len();
        let answer = peers.grant(&request).await;
        let log = sender.log().split_off(before);
        let refused = matches!(answer, Err(Failure::Refused(403)));
        assert!(refused && log.contains(why), "{why}: {log}");
    }
    assert_eq!(counts(&net, &ground).await, (0, 0));

    // The receiver refills its offer budget by one each second, and the driver needs two.
    tokio::time::sleep(Duration::from_secs(5)).await;
    // The driver changes nothing without --grant. With it, the receiver takes the identity.
    std::fs::write(lab.path("entry.json"), &entry).unwrap();
    std::fs::write(lab.path("entry.sig"), &approval).unwrap();
    let mut args = Args {
        trust: series_a(),
        sender: sender.handoff,
        receiver: receiver.handoff,
        public: Some(sender.at),
        entry: Some(lab.path("entry.json")),
        approval: Some(lab.path("entry.sig")),
        out: lab.path("handoff"),
        grant: false,
    };
    let https = |url: &str| Https::new(url, args.sender, args.receiver);
    let plan = drive(&args, &net, &ground, https).await.unwrap();
    assert!(plan.contains("nothing changed"), "{plan}");
    assert_eq!(counts(&net, &ground).await, (0, 0));
    args.grant = true;
    let https = |url: &str| Https::new(url, args.sender, args.receiver);
    let steps = match drive(&args, &net, &ground, https).await {
        Ok(steps) => steps,
        Err(e) => panic!("{e:#}\n{}\n{}", sender.log(), receiver.log()),
    };
    println!("{steps}");
    // The receiver ends by itself, and its launcher reports success.
    assert_eq!(receiver.exit().await, Some(0), "{}", receiver.log());
    let started = Instant::now();
    loop {
        // The front restarts after a grant with a leaf that names the new count.
        let run = establish::run(&series_a(), &net, &ground, &mut |_| {}).await;
        if let Ok(checked) = run
            && checked.live.last().unwrap().grants == 1
        {
            assert_eq!(checked.generation, 0);
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(120), "no new leaf");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    // The operator stops the sender and copies its disk. A blank disk starts no VM.
    sender.stop().await;
    let adopt = lab.path("handoff").join(ADOPT_FILE);
    let adopt = adopt.to_str().unwrap();
    let read = lab.mode("read");
    let blank = lab.blank_disk("blank.img");
    let on_blank = ["--disk", blank.to_str().unwrap(), "--adopt", adopt];
    let mut refused = lab.boot("blank", &next, Product::Turin, &on_blank);
    assert_eq!(refused.exit().await, Some(1), "{}", refused.log());
    assert!(refused.log().contains("is blank"), "{}", refused.log());
    let copy = lab.path("copy.img");
    std::fs::copy(&disk, &copy).unwrap();
    let copy = copy.to_str().unwrap();
    let on_copy = ["--disk", copy, "--adopt", adopt, "--test-item", &read];
    let mut standby = lab.boot("standby", &next, Product::Turin, &on_copy);
    // Its owner gets the secret that the first host stored.
    let secret = "test: the probe secret of an earlier boot reached its owner";
    standby.wait_for(secret).await;
    let net = LiveNet {
        live: establish::Live::new(dir.path().join("releases"), Some(standby.at)).unwrap(),
        ..net
    };
    let checked = establish::run(&series_a(), &net, &ground, &mut |_| {})
        .await
        .unwrap();
    assert_eq!(checked.generation, 1);
    assert_eq!(checked.evidence_release, next.tag);
    assert_eq!(checked.pin, "matched");
    assert_eq!(checked.handoffs.len(), 1);

    // The identity is off the first disk only by the operator's rule, so the steps say so.
    let https = |url: &str| Https::new(url, args.sender, args.receiver);
    let again = drive(&args, &net, &ground, https).await.unwrap();
    assert!(steps.ends_with(&again));
    standby.stop().await;
}

#[tokio::test]
#[ignore = "boots test VMs; kbs/README.md says how"]
async fn an_upgrade_moves_to_another_cpu_generation() {
    moves_to(Release::second()).await;
}
