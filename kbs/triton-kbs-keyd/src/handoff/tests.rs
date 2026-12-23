//! The sender against a reference receiver: one test per rule and per refusal.

use std::sync::atomic::AtomicUsize;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::ecdsa::signature::Signer as _;
use p384::ecdsa::{Signature, SigningKey};
use p384::pkcs8::EncodePublicKey as _;
use triton_attest::authority::{self, Authority};
use triton_attest::handoff::ProductEntry;
use triton_attest::testing::{self, ReportFields};
use triton_attest::{BindingDoc, GenesisRecord};

use super::receive::{Expect, Receiver};
use crate::header::Slot;
use crate::seal;

mod station;
use super::*;
use crate::boot;
use crate::doubles::{FakeDisk, FakePsp, FakeReports};
use crate::ratls::{Issuer, ServerNames};

const RELEASE: &str = "kbs-v1.2.3";
const NEXT: &str = "kbs-v1.3.0";
const ZERO_TCB: Tcb = Tcb {
    bootloader: 0,
    tee: 0,
    snp: 0,
    microcode: 0,
    fmc: None,
};
/// The MEASUREMENT of the successor build in these tests.
const NEXT_MEASUREMENT: [u8; 48] = [0x22; 48];

/// The data disk and the fake PSP of one instance.
struct Disk {
    inner: Mutex<(FakeDisk, FakePsp)>,
    me: Identity,
    /// The next count fails after the firmware gave the key, as a disk error would.
    torn: std::sync::atomic::AtomicBool,
    /// The next slot write lands in full and then reports a flush failure.
    unsynced: std::sync::atomic::AtomicBool,
    /// The next write of a landed slot lands in full and then reports a flush failure.
    landed_unsynced: std::sync::atomic::AtomicBool,
    /// In the next recovery of a landed count, the directory sync of the floor write fails.
    landed_floor_unsynced: std::sync::atomic::AtomicBool,
    /// In the next recovery, the host puts these bytes into the slot after the header read.
    landed_replaced: Mutex<Option<(crate::header::Slot, [u8; crate::header::SECTOR])>>,
}

impl Sealed for Disk {
    fn count_grant(&self, held: &Held) -> Result<State> {
        let inner = self.inner.lock().unwrap();
        inner.0.torn.set(self.torn.swap(false, Ordering::SeqCst));
        inner
            .0
            .unsynced
            .set(self.unsynced.swap(false, Ordering::SeqCst));
        boot::count_grant(&inner.0, &inner.1, &self.me, &ZERO_TCB, held)
    }

    fn hold_landed(&self, landed: &Held) -> Result<()> {
        let inner = self.inner.lock().unwrap();
        let unsynced = self.landed_unsynced.swap(false, Ordering::SeqCst);
        inner.0.unsynced.set(unsynced);
        let replaced = self.landed_replaced.lock().unwrap().take();
        inner.0.replaced_after_read.set(replaced);
        if self.landed_floor_unsynced.swap(false, Ordering::SeqCst) {
            boot::FAIL_DIR_SYNCS.set(1);
        }
        boot::hold_landed(&inner.0, &inner.1, &self.me, &ZERO_TCB, landed)
    }
}

impl Disk {
    /// The sealed state in the newest slot that opens, with no write.
    fn read(&self) -> Result<State> {
        let inner = self.inner.lock().unwrap();
        boot::sealed_state(&inner.0, &inner.1, &self.me, &ZERO_TCB)
    }

    /// The generation and the grant count of the seal floor.
    fn floor(&self) -> (u64, u64) {
        let dir = self.inner.lock().unwrap().0.dir.clone();
        let floor = boot::read_floor(&dir, &self.me).unwrap().unwrap();
        (floor.generation, floor.grants)
    }

    /// Boots the disk as it is, with the header slot `lost` zeroed first.
    fn boot_without(&self, lost: crate::header::Slot) -> Result<State> {
        let inner = self.inner.lock().unwrap();
        inner.0.slots.borrow_mut()[lost as usize] = [0; crate::header::SECTOR];
        let boot::Header::Sealed(slots) = boot::read_header(&inner.0)? else {
            panic!("blank header");
        };
        boot::boot(&inner.0, &slots, &inner.1, &self.me, &ZERO_TCB).map(|booted| booted.state)
    }

    /// The slot of the last write.
    fn last_written(&self) -> crate::header::Slot {
        *self.inner.lock().unwrap().0.writes.borrow().last().unwrap()
    }

    fn writes(&self) -> usize {
        self.inner.lock().unwrap().0.writes.borrow().len()
    }

    /// The sealed state as a boot would read it.
    fn state(&self) -> State {
        let inner = self.inner.lock().unwrap();
        let boot::Header::Sealed(slots) = boot::read_header(&inner.0).unwrap() else {
            panic!("blank header");
        };
        boot::boot(&inner.0, &slots, &inner.1, &self.me, &ZERO_TCB)
            .unwrap()
            .state
    }
}

/// How the fake release verifier answers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Verifier {
    /// The pipeline signed the file: an honest answer about the question.
    Signed,
    /// The pipeline did not sign it.
    Unsigned,
    Truncated,
    Trailing,
    OtherQuestion,
    OtherFile,
    OtherRoot,
    OtherId,
    RefusalWithHashes,
    Garbage,
    Dead,
    /// The built verifier that `TRITON_KBS_RELVERIFY_BIN` names answers.
    Binary,
}

struct FakeVerifier {
    mode: Mutex<Verifier>,
    asked: AtomicUsize,
    /// The tag of the last question.
    tag: Mutex<String>,
}

impl ReleaseVerifier for FakeVerifier {
    fn ask(&self, frame: &[u8]) -> Result<Vec<u8>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let (id, question) = Question::decode(frame).unwrap();
        // The sender asks about the pipeline of its own descriptor.
        let pipeline = authority::pipeline();
        assert_eq!(question.repository, pipeline.repository);
        assert_eq!(question.repository_id, pipeline.repository_id);
        assert_eq!(question.workflow, "kbs-release.yml");
        assert_eq!(question.issuer, pipeline.issuer);
        *self.tag.lock().unwrap() = question.tag.clone();
        let mut root = [0u8; 32];
        hex::decode_to_slice(pipeline.trusted_root_sha256, &mut root).unwrap();
        let good = Verdict {
            verified: true,
            question_sha256: Sha256::digest(frame).into(),
            sums_sha256: Sha256::digest(&question.sums).into(),
            root_sha256: root,
            signed_time: 1_796_537_424,
        };
        let mode = *self.mode.lock().unwrap();
        if mode == Verifier::Binary {
            let binary = std::env::var("TRITON_KBS_RELVERIFY_BIN").unwrap();
            let runtime = tokio::runtime::Runtime::new().unwrap();
            return super::relverify::Spawned::unconfined(runtime.handle().clone(), &binary)
                .start()?
                .ask(frame);
        }
        Ok(match mode {
            Verifier::Signed => good.encode(id),
            Verifier::Unsigned => Verdict::refused(good.question_sha256).encode(id),
            Verifier::Truncated => good.encode(id)[..40].to_vec(),
            Verifier::Trailing => [good.encode(id), vec![0]].concat(),
            Verifier::OtherQuestion => Verdict {
                question_sha256: [9; 32],
                ..good
            }
            .encode(id),
            Verifier::OtherFile => Verdict {
                sums_sha256: [9; 32],
                ..good
            }
            .encode(id),
            Verifier::OtherRoot => Verdict {
                root_sha256: [9; 32],
                ..good
            }
            .encode(id),
            Verifier::OtherId => good.encode(id + 1),
            Verifier::RefusalWithHashes => {
                let mut frame = good.encode(id);
                frame[triton_kbs_ipc::HEAD_LEN] = 0;
                frame
            }
            Verifier::Garbage => b"verified".to_vec(),
            Verifier::Dead => return Err(Error::Handoff("the verifier died".into())),
            Verifier::Binary => unreachable!(),
        })
    }
}

struct Fixture {
    sender: Arc<Sender>,
    disk: Arc<Disk>,
    verifier: Arc<FakeVerifier>,
    chain: Arc<Chain>,
    genesis: GenesisRecord,
    tmk: [u8; 32],
    approval: SigningKey,
    dir: std::path::PathBuf,
    start: Instant,
    /// Seconds after `start` of the last nonce that [`Fixture::peer`] asked for.
    ticks: std::cell::Cell<u64>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// How a test changes the sender before it starts.
#[derive(Default)]
struct Setup {
    release: Option<&'static str>,
    pipeline_only: bool,
    chips: Vec<(Product, [u8; 64])>,
    floor: Option<Tcb>,
    /// The sender believes that it runs on this chip.
    own_chip: Option<[u8; 64]>,
    min_release: Option<&'static str>,
    /// The sender's reports fail after this many more.
    reports: Option<Arc<dyn ReportSource>>,
}

fn approval_descriptor(key: &SigningKey) -> Descriptor {
    let spki = key.verifying_key().to_public_key_der().unwrap();
    let spki = URL_SAFE_NO_PAD.encode(spki.as_bytes());
    authority::descriptor_with(Some(("test-only:v1", &spki)))
}

fn fixture(setup: Setup) -> Fixture {
    let mut name = [0u8; 8];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut name);
    let dir = std::env::temp_dir().join(format!("triton-kbs-handoff-{}", hex::encode(name)));
    std::fs::create_dir(&dir).unwrap();
    let release = setup.release.unwrap_or(RELEASE);
    let roots = testing::roots().and(testing::turin::roots());
    let own: Arc<dyn ReportSource> = Arc::new(FakeReports::new(ReportFields::default()));
    let identity = Identity::from_report(&own.report(&[0; 64]).unwrap().report).unwrap();
    let disk = FakeDisk::new(dir.clone());
    let psp = FakePsp::new([0x5a; 32], &identity);
    let header = boot::read_header(&disk).unwrap();
    let booted = boot::start(
        &disk,
        &header,
        &psp,
        &identity,
        release,
        &ZERO_TCB,
        Some("a"),
    )
    .unwrap();
    boot::write_genesis_record(&dir, &booted.state.tmk, release, "a", own.as_ref(), &roots)
        .unwrap();
    let approval = SigningKey::from_slice(&[0x17; 48]).unwrap();
    let descriptor = if setup.pipeline_only {
        authority::descriptor_with(None)
    } else {
        approval_descriptor(&approval)
    };
    // The genesis doc names the authority of the build that ran genesis: this sender's.
    let doc = triton_attest::GenesisDoc {
        handoff_authority: hex::encode(descriptor.hash().unwrap()),
        ..boot::genesis_doc(&booted.state.tmk, release, "a").unwrap()
    };
    let evidence = own.report(&doc.hash().unwrap()).unwrap();
    let record = GenesisRecord {
        doc,
        report: evidence.report,
        vcek: Some(evidence.vcek),
    };
    std::fs::write(
        dir.join(boot::GENESIS_RECORD_FILE),
        record.to_json().unwrap(),
    )
    .unwrap();
    let genesis = boot::load_genesis_record(&dir, &booted.state.tmk).unwrap();
    assert_eq!(genesis, record);
    let genesis_hash = genesis.hash().unwrap();
    let mut me = Me::from_report(
        own.as_ref(),
        &roots,
        &genesis.doc.genesis_id,
        genesis_hash,
        setup.min_release.unwrap_or(&booted.state.min_release),
    )
    .unwrap();
    assert_eq!(me.chip_id, testing::chip_id());
    assert_eq!(me.product, Product::Milan);
    if let Some(chip) = setup.own_chip {
        me.chip_id = chip;
    }
    let build = Build {
        release: release.to_owned(),
        descriptor,
        chips: setup.chips,
        floors: vec![
            (Product::Milan, setup.floor.unwrap_or(ZERO_TCB)),
            (Product::Turin, TURIN_ZERO_TCB),
        ],
        predecessors: Vec::new(),
    };
    let chain = Arc::new(Chain::of(&booted.state, &genesis_hash));
    let tmk = *booted.state.tmk;
    let disk = Arc::new(Disk {
        inner: Mutex::new((disk, psp)),
        me: identity,
        torn: false.into(),
        unsynced: false.into(),
        landed_unsynced: false.into(),
        landed_floor_unsynced: false.into(),
        landed_replaced: Mutex::new(None),
    });
    let verifier = Arc::new(FakeVerifier {
        mode: Mutex::new(Verifier::Signed),
        asked: AtomicUsize::new(0),
        tag: Mutex::new(String::new()),
    });
    let sender = Arc::new(Sender::new(
        build,
        me,
        disk.clone(),
        setup.reports.unwrap_or(own),
        roots,
        verifier.clone(),
        chain.clone(),
    ));
    Fixture {
        sender,
        disk,
        verifier,
        chain,
        genesis,
        tmk,
        approval,
        dir,
        start: Instant::now(),
        ticks: 0.into(),
    }
}

/// A receiver, its request and what it expects of the sender.
struct Peer {
    receiver: Receiver,
    request: Grant,
    expect: Expect,
}

/// The successor release of these tests: its files and its entry.
struct Successor {
    entry: SuccessorEntry,
    sums: Vec<u8>,
    measurements: Vec<u8>,
}

fn successor(f: &Fixture, release: &str, measurement: [u8; 48]) -> Successor {
    let measurements = format!(
        r#"{{"artifacts":{{}},"launch":{{"policy":"0x30000","vcpus":4}},"measurements":{{"EPYC-Milan":"{}"}}}}"#,
        hex::encode(measurement)
    )
    .into_bytes();
    let sums = format!(
        "{}  OVMF.fd\n{}  measurements.json\n",
        "ab".repeat(32),
        hex::encode(Sha256::digest(&measurements))
    )
    .into_bytes();
    let entry = SuccessorEntry {
        genesis_id: f.genesis.doc.genesis_id.clone(),
        release: ReleaseTag::parse(release).unwrap(),
        products: vec![ProductEntry {
            product: Product::Milan,
            measurement,
            chips: vec![testing::chip_id()],
            min_tcb: Some(ZERO_TCB),
        }],
        policy: GuestPolicy(0x30000),
        sums_sha256: Sha256::digest(&sums).into(),
    };
    Successor {
        entry,
        sums,
        measurements,
    }
}

fn sign(key: &SigningKey, entry: &SuccessorEntry) -> Vec<u8> {
    let signature: Signature = key.sign(&entry.approval_message().unwrap());
    signature.normalize_s().to_bytes().to_vec()
}

impl Fixture {
    fn authority(&self) -> [u8; 64] {
        self.sender.build.descriptor.hash().unwrap()
    }

    /// A receiver whose reports carry `fields`, with an offer for a new nonce under `release`.
    fn peer(&self, release: &str, fields: &ReportFields) -> Peer {
        // Each nonce comes two seconds after the last, inside the nonce rate.
        self.ticks.set(self.ticks.get() + 2);
        let at = self.start + Duration::from_secs(self.ticks.get());
        let nonce = self.sender.nonce(at).unwrap();
        self.peer_for(&nonce, release, fields)
    }

    fn peer_for(&self, nonce: &[u8; 32], release: &str, fields: &ReportFields) -> Peer {
        let genesis_id = &self.genesis.doc.genesis_id;
        let receiver = Receiver::new(genesis_id, nonce, release, &self.authority()).unwrap();
        let request = offer_request(receiver.offer(), fields);
        let expect = Expect {
            measurement: fields.measurement,
            chip_id: testing::chip_id(),
            senders: vec![ReportFields::default().measurement],
            min_tcb: ZERO_TCB,
        };
        Peer {
            receiver,
            request,
            expect,
        }
    }

    /// A receiver of the sender's own build.
    fn same_build(&self) -> Peer {
        self.peer(&self.sender.build.release, &ReportFields::default())
    }

    /// A receiver of `successor`, with the entry, the approval and the release files.
    fn upgrade(&self, successor: &Successor) -> Peer {
        let fields = ReportFields {
            // The receivers run on a Milan chip: its MEASUREMENT, or the first one.
            measurement: successor
                .entry
                .product(Product::Milan)
                .unwrap_or(&successor.entry.products[0])
                .measurement,
            ..ReportFields::default()
        };
        let mut peer = self.peer(successor.entry.release.as_str(), &fields);
        peer.request = Grant {
            entry: successor.entry.canonical_json().unwrap(),
            approval: sign(&self.approval, &successor.entry),
            sums: successor.sums.clone(),
            bundle: b"{\"a bundle\":1}".to_vec(),
            measurements: successor.measurements.clone(),
            ..peer.request
        };
        peer
    }

    fn next(&self) -> Successor {
        successor(self, NEXT, NEXT_MEASUREMENT)
    }

    fn grant(&self, request: &Grant) -> std::result::Result<Granted, Refused> {
        self.sender.grant(request, self.start)
    }

    /// The request is denied with `why`, and nothing changed: no slot write and no count.
    fn denied(&self, request: &Grant, why: &str) {
        let writes = self.disk.writes();
        match self.grant(request) {
            Err(Refused::Denied(got)) => assert!(got.contains(why), "{got:?} lacks {why:?}"),
            other => panic!("{other:?}, want a denial with {why:?}"),
        }
        assert_eq!(self.disk.writes(), writes);
        assert_eq!(self.chain.grants.load(Ordering::SeqCst), 0);
        assert_eq!(self.disk.state().grants, 0);
    }

    /// The request is denied with `why`, whatever was granted before.
    fn denied_after(&self, request: &Grant, why: &str) {
        match self.grant(request) {
            Err(Refused::Denied(got)) => assert!(got.contains(why), "{got:?} lacks {why:?}"),
            other => panic!("{other:?}, want a denial with {why:?}"),
        }
    }

    fn asked(&self) -> usize {
        self.verifier.asked.load(Ordering::SeqCst)
    }

    fn accept(&self, peer: &Peer, granted: &Granted) -> Result<State> {
        peer.receiver
            .accept(&peer.expect, granted, &self.genesis, &testing::roots())
    }
}

/// The request of a receiver whose report binds `offer`.
fn offer_request(offer: &Offer, fields: &ReportFields) -> Grant {
    let fields = ReportFields {
        report_data: offer.report_data().unwrap(),
        ..fields.clone()
    };
    Grant {
        offer: offer.canonical_json().unwrap(),
        report: testing::signed_report(&fields),
        vcek: testing::VCEK_DER.to_vec(),
        ..Grant::default()
    }
}

#[test]
fn the_compiled_build_follows_the_key_file_and_has_no_chip() {
    let build = Build::compiled("kbs-v0.0.0-dev").unwrap();
    assert_eq!(build.floors, triton_attest::tcb::FLOORS);
    // The CPU model in the report selects the microcode floor within Genoa.
    let genoa = |model| {
        let cpu = Some(triton_attest::Cpu {
            family: 0x19,
            model,
        });
        build.floor(Product::Genoa, cpu).unwrap().microcode
    };
    assert_eq!((genoa(0x11), genoa(0xa0)), (88, 28));
    // Both states of the approval key constant are valid builds.
    match authority::APPROVAL_KEY {
        None => assert_eq!(build.descriptor.approval_key().unwrap(), None),
        Some(_) => assert!(build.descriptor.approval_key().unwrap().is_some()),
    }
    assert_eq!(
        build.chips,
        parse_chips(include_str!("../../../handoff/chips.json")).unwrap()
    );
    let chip = "ab".repeat(64);
    let two = format!(r#"{{"chips":{{"genoa":["{chip}"],"milan":["{chip}"]}},"v":1}}"#);
    assert_eq!(
        parse_chips(&two).unwrap(),
        [(Product::Genoa, [0xab; 64]), (Product::Milan, [0xab; 64])]
    );
    for bad in [
        r#"{"chips":{},"v":2}"#.to_owned(),
        r#"{"chips":{}}"#.to_owned(),
        r#"{"chips":{},"v":1,"x":1}"#.to_owned(),
        r#"{"chips":{"epyc":[]},"v":1}"#.to_owned(),
        format!(r#"{{"chips":{{"milan":["{}"]}},"v":1}}"#, "AB".repeat(64)),
        format!(r#"{{"chips":{{"milan":["{}"]}},"v":1}}"#, "ab".repeat(63)),
        format!(r#"{{"chips":{{"milan":["{chip}","{chip}"]}},"v":1}}"#),
    ] {
        assert!(parse_chips(&bad).is_err(), "{bad}");
    }
}

#[test]
fn a_handoff_to_the_same_build_needs_no_signature() {
    let f = fixture(Setup::default());
    let peer = f.same_build();
    let writes = f.disk.writes();
    let granted = f.grant(&peer.request).unwrap();
    // The counter rose on the disk and in the binding doc before the ciphertext left.
    assert_eq!(f.disk.writes(), writes + 1);
    assert_eq!(f.disk.state().grants, 1);
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 1);
    assert_eq!(f.asked(), 0, "no release file, no verifier");

    let record = Record::from_canonical_json(&granted.record).unwrap();
    assert_eq!(record.entry, "");
    assert_eq!(
        (record.generation, record.grants, record.ca_epoch),
        (1, 1, 0)
    );
    assert_eq!(record.genesis, hex::encode(f.genesis.hash().unwrap()));
    assert_eq!(record.parent, record.genesis);
    assert_eq!(record.from.release, RELEASE);
    assert_eq!(record.from.chip_id, hex::encode(testing::chip_id()));
    assert_eq!(record.to.handoff_authority, hex::encode(f.authority()));
    assert_eq!(record.to.release, RELEASE);

    let state = f.accept(&peer, &granted).unwrap();
    assert_eq!(*state.tmk, f.tmk);
    assert_eq!((state.generation, state.grants), (1, 1));
    assert_eq!(state.chain_head, record.hash().unwrap());
    assert_eq!(state.min_release, RELEASE);
    // The sender keeps its own position: generation 0 with one grant.
    let own = f.disk.state();
    assert_eq!((own.generation, own.grants), (0, 1));
    assert_eq!(own.chain_head, [0; 64]);
}

#[test]
fn a_new_leaf_shows_the_grant_count() {
    let f = fixture(Setup::default());
    let keys = crate::keys::DerivedKeys::derive(&f.tmk, 0);
    let names = ServerNames::parse("kbs-a.ontriton.io").unwrap();
    let issuer = Issuer::new(&keys, 0, &f.genesis.hash().unwrap(), RELEASE, &names)
        .unwrap()
        .with_chain(f.chain.clone());
    let reports = FakeReports::new(ReportFields::default());
    let leaf = crate::ratls::random_key().unwrap().public_key();
    let binding = |issuer: &Issuer| -> BindingDoc {
        issuer
            .issue(&leaf, &reports, &testing::roots())
            .unwrap()
            .binding
    };
    let before = binding(&issuer);
    assert_eq!((before.generation, before.grants), (0, 0));
    assert_eq!(before.chain_head, hex::encode(f.genesis.hash().unwrap()));
    f.grant(&f.same_build().request).unwrap();
    let after = binding(&issuer);
    assert_eq!((after.generation, after.grants), (0, 1));
    assert_eq!(after.chain_head, before.chain_head);
}

#[test]
fn an_upgrade_needs_the_entry_and_both_signatures() {
    let f = fixture(Setup::default());
    let next = f.next();
    let peer = f.upgrade(&next);
    let granted = f.grant(&peer.request).unwrap();
    assert_eq!(f.asked(), 1);
    assert_eq!(*f.verifier.tag.lock().unwrap(), NEXT);
    let record = Record::from_canonical_json(&granted.record).unwrap();
    assert_eq!(record.entry, hex::encode(next.entry.hash().unwrap()));
    assert_eq!(record.to.release, NEXT);
    assert_eq!(record.to.measurement, hex::encode(NEXT_MEASUREMENT));
    assert_eq!(record.from.release, RELEASE);
    let state = f.accept(&peer, &granted).unwrap();
    assert_eq!(*state.tmk, f.tmk);
    assert_eq!((state.generation, state.grants), (1, 1));
}

/// The published release kbs-v0.2.2, signed with ECDSA P-384 and a SHA-384 Rekor entry.
const PUBLISHED: &str = "kbs-v0.2.2";
const PUBLISHED_SUMS: &[u8] =
    include_bytes!("../../../../crates/triton-release/testdata/kbs-v0.2.2/SHA256SUMS");
const PUBLISHED_BUNDLE: &[u8] = include_bytes!(
    "../../../../crates/triton-release/testdata/kbs-v0.2.2/SHA256SUMS.sigstore.json"
);
const PUBLISHED_MEASUREMENTS: &[u8] =
    include_bytes!("../../../../crates/triton-release/testdata/kbs-v0.2.2/measurements.json");
/// The bundle of another file of that release.
const PUBLISHED_OTHER_BUNDLE: &[u8] = include_bytes!(
    "../../../../crates/triton-release/testdata/kbs-v0.2.2/triton-kbs-checksums.txt.sigstore.json"
);

/// An upgrade to kbs-v0.2.2 with its published files, checked by the built release verifier.
/// It runs when `TRITON_KBS_RELVERIFY_BIN` names the binary: CI builds it first.
#[test]
fn the_spawned_verifier_passes_an_upgrade_to_the_published_p384_release() {
    if std::env::var_os("TRITON_KBS_RELVERIFY_BIN").is_none() {
        return;
    }
    let f = fixture(Setup {
        release: Some("kbs-v0.2.1"),
        ..Setup::default()
    });
    *f.verifier.mode.lock().unwrap() = Verifier::Binary;
    let published =
        triton_attest::release::listed_measurements(PUBLISHED_SUMS, PUBLISHED_MEASUREMENTS)
            .unwrap();
    let milan = published
        .products
        .iter()
        .find(|p| p.0 == Product::Milan)
        .unwrap();
    let mut next = successor(&f, PUBLISHED, milan.1);
    let template = next.entry.products[0].clone();
    next.entry.products = published
        .products
        .iter()
        .map(|&(product, measurement)| ProductEntry {
            product,
            measurement,
            min_tcb: Some(if product == Product::Turin {
                TURIN_ZERO_TCB
            } else {
                ZERO_TCB
            }),
            ..template.clone()
        })
        .collect();
    next.entry
        .products
        .sort_by_key(|p| triton_attest::handoff::product_key(p.product));
    next.entry.policy = published.policy;
    next.entry.sums_sha256 = Sha256::digest(PUBLISHED_SUMS).into();
    next.sums = PUBLISHED_SUMS.to_vec();
    next.measurements = PUBLISHED_MEASUREMENTS.to_vec();
    let upgrade = |bundle: &[u8]| {
        let mut peer = f.upgrade(&next);
        peer.request.bundle = bundle.to_vec();
        peer
    };
    f.denied(
        &upgrade(PUBLISHED_OTHER_BUNDLE).request,
        "the release workflow did not sign SHA256SUMS for this tag",
    );
    let peer = upgrade(PUBLISHED_BUNDLE);
    let granted = f.grant(&peer.request).unwrap();
    assert_eq!(f.asked(), 2);
    let record = Record::from_canonical_json(&granted.record).unwrap();
    assert_eq!(record.to.release, PUBLISHED);
    assert_eq!((f.accept(&peer, &granted).unwrap().generation), 1);
}

#[test]
fn a_build_without_an_approval_key_refuses_every_upgrade() {
    let f = fixture(Setup {
        pipeline_only: true,
        ..Setup::default()
    });
    assert_eq!(
        f.sender.build.descriptor.require,
        [Authority::SigstoreGithubRelease(authority::pipeline())]
    );
    // An entry that an approval key signed and that the pipeline signed is still refused.
    let next = f.next();
    f.denied(&f.upgrade(&next).request, "no approval key");
    let own = successor(&f, RELEASE, ReportFields::default().measurement);
    f.denied(&f.upgrade(&own).request, "no approval key");
    assert_eq!(f.asked(), 0, "the verifier never starts");
    // The same build on the same chip still moves.
    let peer = f.same_build();
    let granted = f.grant(&peer.request).unwrap();
    f.accept(&peer, &granted).unwrap();
}

#[test]
fn a_missing_or_wrong_approval_signature_is_refused() {
    let f = fixture(Setup::default());
    let next = f.next();
    let other_key = SigningKey::from_slice(&[0x18; 48]).unwrap();
    let mut other_entry = f.next();
    other_entry.entry.sums_sha256 = [1; 32];
    let bare: Signature = f.approval.sign(&next.entry.canonical_json().unwrap());
    let good = sign(&f.approval, &next.entry);
    let mut flipped = good.clone();
    flipped[7] ^= 1;
    for (name, approval) in [
        ("none", Vec::new()),
        ("another key", sign(&other_key, &next.entry)),
        ("another entry", sign(&f.approval, &other_entry.entry)),
        ("no prefix", bare.to_bytes().to_vec()),
        ("short", good[..95].to_vec()),
        ("flipped", flipped),
        ("zeros", vec![0; 96]),
    ] {
        let mut peer = f.upgrade(&next);
        peer.request.approval = approval;
        f.denied(&peer.request, "approval signature");
        assert_eq!(
            f.asked(),
            0,
            "{name}: an unapproved entry starts no verifier"
        );
    }
}

#[test]
fn a_missing_pipeline_signature_is_refused() {
    let f = fixture(Setup::default());
    let next = f.next();
    *f.verifier.mode.lock().unwrap() = Verifier::Unsigned;
    f.denied(&f.upgrade(&next).request, "did not sign SHA256SUMS");
    let mut peer = f.upgrade(&next);
    peer.request.bundle.clear();
    f.denied(&peer.request, "did not sign SHA256SUMS");
    assert_eq!(f.asked(), 2);
}

#[test]
fn a_malformed_verifier_answer_is_no_signature() {
    let f = fixture(Setup::default());
    let next = f.next();
    for mode in [
        Verifier::Truncated,
        Verifier::Trailing,
        Verifier::OtherQuestion,
        Verifier::OtherFile,
        Verifier::OtherRoot,
        Verifier::OtherId,
        Verifier::RefusalWithHashes,
        Verifier::Garbage,
        Verifier::Dead,
    ] {
        *f.verifier.mode.lock().unwrap() = mode;
        let writes = f.disk.writes();
        match f.grant(&f.upgrade(&next).request) {
            Err(Refused::Failed(_)) => {}
            other => panic!("{mode:?}: {other:?}"),
        }
        assert_eq!(f.disk.writes(), writes, "{mode:?}");
        assert_eq!(f.disk.state().grants, 0, "{mode:?}");
    }
    *f.verifier.mode.lock().unwrap() = Verifier::Signed;
    f.grant(&f.upgrade(&next).request).unwrap();
}

/// An entry as JSON with one text change, signed as it is.
fn edited(f: &Fixture, next: &Successor, from: &str, to: &str) -> (Vec<u8>, Vec<u8>) {
    let json = String::from_utf8(next.entry.canonical_json().unwrap()).unwrap();
    assert!(json.contains(from), "{json}");
    let json = json.replace(from, to).into_bytes();
    let message = [triton_attest::handoff::APPROVAL_DOMAIN, &json].concat();
    let signature: Signature = f.approval.sign(&message);
    (json, signature.to_bytes().to_vec())
}

#[test]
fn a_tag_outside_the_pattern_is_refused() {
    let f = fixture(Setup::default());
    let next = f.next();
    for (tag, seq) in [
        ("v1.3.0", "1000003000000"),
        ("kbs-v1.3", "1000003000000"),
        ("kbs-v1.3.0+build", "1000003000000"),
        ("kbs-v01.3.0", "1000003000000"),
        ("kbs-v1.3.0-rc_1", "1000003000000"),
        ("kbs-1.3.0", "1000003000000"),
    ] {
        let mut peer = f.upgrade(&next);
        (peer.request.entry, peer.request.approval) = edited(
            &f,
            &next,
            &format!("\"{NEXT}\",\"seq\":{seq}"),
            &format!("\"{tag}\",\"seq\":{seq}"),
        );
        f.denied(&peer.request, "release tag");
    }
    // A seq that the tag does not give, signed or not.
    let mut peer = f.upgrade(&next);
    (peer.request.entry, peer.request.approval) =
        edited(&f, &next, "1000003000000", "9000003000000");
    f.denied(&peer.request, "seq");
    // An offer under a tag outside the pattern.
    let peer = f.same_build();
    let mut offer = peer.receiver.offer().clone();
    offer.release = "kbs-v1.2.3+x".into();
    let json = String::from_utf8(peer.request.offer.clone())
        .unwrap()
        .replace(RELEASE, "kbs-v1.2.3+x");
    let request = Grant {
        offer: json.into_bytes(),
        ..peer.request
    };
    f.denied(&request, "release tag");
    assert_eq!(f.asked(), 0);
}

#[test]
fn a_successor_that_is_not_newer_is_refused() {
    let f = fixture(Setup::default());
    for (tag, why) in [
        // The sealed floor is the genesis release, so a lower tag fails there first.
        ("kbs-v1.2.2", "below the lowest release"),
        ("kbs-v1.0.0", "below the lowest release"),
        ("kbs-v0.9.9", "below the lowest release"),
        // The same seq under another MEASUREMENT.
        ("kbs-v1.2.3", "another MEASUREMENT"),
        // A pre-release never succeeds a stable release, whatever its version.
        ("kbs-v1.2.3-rc.1", "below the lowest release"),
        ("kbs-v1.2.4-rc.1", "never succeeds the stable"),
        ("kbs-v9.0.0-rc.9", "never succeeds the stable"),
    ] {
        let lower = successor(&f, tag, NEXT_MEASUREMENT);
        f.denied(&f.upgrade(&lower).request, why);
    }
    // The sender's own MEASUREMENT under a newer tag.
    let renamed = successor(&f, NEXT, ReportFields::default().measurement);
    f.denied(&f.upgrade(&renamed).request, "under the tag");
    assert_eq!(f.asked(), 0);
    f.grant(
        &f.upgrade(&successor(&f, "kbs-v1.2.4", NEXT_MEASUREMENT))
            .request,
    )
    .unwrap();
}

#[test]
fn a_pre_release_sender_accepts_higher_precedence_only() {
    let f = fixture(Setup {
        release: Some("kbs-v1.2.3-rc.2"),
        ..Setup::default()
    });
    for tag in [
        "kbs-v1.2.3-rc.1",
        "kbs-v1.2.3-rc.2",
        "kbs-v1.2.2",
        "kbs-v1.2.3-alpha.9",
    ] {
        let lower = successor(&f, tag, NEXT_MEASUREMENT);
        let peer = f.upgrade(&lower);
        match f.grant(&peer.request) {
            Err(Refused::Denied(_)) => {}
            other => panic!("{tag}: {other:?}"),
        }
    }
    let later = successor(&f, "kbs-v1.2.3-rc.3", NEXT_MEASUREMENT);
    f.grant(&f.upgrade(&later).request).unwrap();
}

#[test]
fn a_signed_move_of_the_own_build_to_a_listed_chip_passes() {
    // The sender believes it runs elsewhere, so the receiver's chip is foreign and unlisted.
    let f = fixture(Setup {
        own_chip: Some([0x77; 64]),
        ..Setup::default()
    });
    f.denied(&f.same_build().request, "not in the chip list");
    // An entry that leaves out the sender's chip moves no count: the receiver would refuse it.
    let receiver_only = successor(&f, RELEASE, ReportFields::default().measurement);
    f.denied(
        &f.upgrade(&receiver_only).request,
        "the entry does not name this chip, the sender",
    );
    let mut near = successor(&f, RELEASE, ReportFields::default().measurement);
    let mut almost = [0x77; 64];
    almost[63] = 0x76;
    near.entry.products[0].chips = vec![almost, testing::chip_id()];
    near.entry.products[0].chips.sort();
    f.denied(
        &f.upgrade(&near).request,
        "the entry does not name this chip, the sender",
    );
    let mut own = successor(&f, RELEASE, ReportFields::default().measurement);
    own.entry.products[0].chips = vec![[0x77; 64], testing::chip_id()];
    own.entry.products[0].chips.sort();
    let peer = f.upgrade(&own);
    let granted = f.grant(&peer.request).unwrap();
    let record = Record::from_canonical_json(&granted.record).unwrap();
    assert_eq!(record.entry, hex::encode(own.entry.hash().unwrap()));
    assert_eq!(record.from.chip_id, hex::encode([0x77; 64]));
    assert_eq!(f.asked(), 1);
}

const TURIN_ZERO_TCB: Tcb = Tcb {
    fmc: Some(0),
    ..ZERO_TCB
};

/// A successor release with a Milan and a Turin MEASUREMENT, and the chips of `turin`.
fn turin_successor(f: &Fixture, turin: Vec<[u8; 64]>) -> Successor {
    let measurements = format!(
        r#"{{"artifacts":{{}},"launch":{{"policy":"0x30000","vcpus":4}},"measurements":{{"EPYC-Milan":"{}","EPYC-Turin":"{}"}}}}"#,
        hex::encode([0x33; 48]),
        hex::encode(NEXT_MEASUREMENT)
    )
    .into_bytes();
    let sums = format!(
        "{}  measurements.json\n",
        hex::encode(Sha256::digest(&measurements))
    )
    .into_bytes();
    let product = |product, measurement, chips| ProductEntry {
        product,
        measurement,
        chips,
        min_tcb: Some(match product {
            Product::Turin => TURIN_ZERO_TCB,
            _ => ZERO_TCB,
        }),
    };
    let entry = SuccessorEntry {
        genesis_id: f.genesis.doc.genesis_id.clone(),
        release: ReleaseTag::parse(NEXT).unwrap(),
        products: vec![
            product(Product::Milan, [0x33; 48], vec![testing::chip_id()]),
            product(Product::Turin, NEXT_MEASUREMENT, turin),
        ],
        policy: GuestPolicy(0x30000),
        sums_sha256: Sha256::digest(&sums).into(),
    };
    Successor {
        entry,
        sums,
        measurements,
    }
}

#[test]
fn a_turin_receiver_takes_the_identity_under_its_whole_chip_id() {
    let f = fixture(Setup::default());
    // The request of a receiver on the Turin test chip under `successor`.
    let request = |successor: &Successor| {
        let mut peer = f.upgrade(successor);
        let fields = ReportFields {
            measurement: NEXT_MEASUREMENT,
            report_data: peer.receiver.offer().report_data().unwrap(),
            ..testing::turin::fields()
        };
        peer.request.report = testing::turin::signed_report(&fields);
        peer.request.vcek = testing::turin::VCEK_DER.to_vec();
        peer.request
    };
    // An entry names a Turin chip by its 64-byte CHIP_ID. The bare 8-byte hwID is in no entry.
    let mut padded = [0xff; 64];
    padded[..8].copy_from_slice(&testing::turin::chip_id()[..8]);
    for other in [vec![padded], vec![testing::chip_id()], Vec::new()] {
        let mut next = turin_successor(&f, other);
        if next.entry.products[1].chips.is_empty() {
            next.entry.products[1].min_tcb = None;
        }
        f.denied(&request(&next), "the chip is not in the entry");
    }
    let next = turin_successor(&f, vec![testing::turin::chip_id()]);
    let granted = f.grant(&request(&next)).unwrap();
    let record = Record::from_canonical_json(&granted.record).unwrap();
    assert_eq!(record.to.chip_id, hex::encode(testing::turin::chip_id()));
    assert_eq!(record.to.chip_id.len(), 128);
    assert_eq!(record.from.chip_id, hex::encode(testing::chip_id()));
}

#[test]
fn a_successor_below_the_sealed_floor_is_refused() {
    let f = fixture(Setup {
        min_release: Some("kbs-v2.0.0"),
        ..Setup::default()
    });
    f.denied(&f.upgrade(&f.next()).request, "below the lowest release");
    let above = successor(&f, "kbs-v2.0.0", NEXT_MEASUREMENT);
    f.grant(&f.upgrade(&above).request).unwrap();
}

#[test]
fn another_identity_is_refused() {
    let f = fixture(Setup::default());
    let other = "0123456789abcdef0123456789abcdef";
    assert_ne!(f.genesis.doc.genesis_id, other);
    // An offer for another identity.
    let nonce = f.sender.nonce(f.start).unwrap();
    let receiver = Receiver::new(other, &nonce, RELEASE, &f.authority()).unwrap();
    let request = offer_request(receiver.offer(), &ReportFields::default());
    f.denied(&request, "the offer names another identity");
    // An entry for another identity, with a valid approval.
    let mut next = f.next();
    next.entry.genesis_id = other.into();
    f.denied(
        &f.upgrade(&next).request,
        "the entry names another identity",
    );
    assert_eq!(f.asked(), 0);
}

#[test]
fn a_chip_outside_the_list_is_refused() {
    // Same build: the chip is neither the sender's own nor compiled.
    let f = fixture(Setup {
        own_chip: Some([0x77; 64]),
        chips: vec![
            (Product::Milan, [0x78; 64]),
            (Product::Genoa, testing::chip_id()),
        ],
        ..Setup::default()
    });
    f.denied(&f.same_build().request, "not in the chip list");
    // Upgrade: the entry names other chips.
    let mut next = f.next();
    next.entry.products[0].chips = vec![[0x01; 64], [0xfe; 64]];
    f.denied(&f.upgrade(&next).request, "the chip is not in the entry");
    // The entry has no MEASUREMENT for the chip's product.
    let mut genoa = f.next();
    genoa.entry.products[0].product = Product::Genoa;
    genoa.measurements = String::from_utf8(genoa.measurements)
        .unwrap()
        .replace("EPYC-Milan", "EPYC-Genoa")
        .into_bytes();
    genoa.sums = format!(
        "{}  measurements.json\n",
        hex::encode(Sha256::digest(&genoa.measurements))
    )
    .into_bytes();
    genoa.entry.sums_sha256 = Sha256::digest(&genoa.sums).into();
    f.denied(&f.upgrade(&genoa).request, "no MEASUREMENT for Milan");
    assert_eq!(f.asked(), 0);

    // A compiled chip passes with no signature.
    let listed = fixture(Setup {
        own_chip: Some([0x77; 64]),
        chips: vec![(Product::Milan, testing::chip_id())],
        ..Setup::default()
    });
    listed.grant(&listed.same_build().request).unwrap();
}

#[test]
fn a_stale_or_unknown_nonce_is_refused() {
    let f = fixture(Setup::default());
    // A nonce that this sender never gave.
    let peer = f.peer_for(&[0x42; 32], RELEASE, &ReportFields::default());
    f.denied(&peer.request, "no unused nonce");
    // A nonce that newer nonces pushed out.
    let old = f.sender.nonce(f.start).unwrap();
    let mut now = f.start;
    for _ in 0..MAX_NONCES {
        now += Duration::from_secs(1);
        f.sender.nonce(now).unwrap();
    }
    let peer = f.peer_for(&old, RELEASE, &ReportFields::default());
    f.denied(&peer.request, "no unused nonce");
    // A failed request uses its nonce up.
    let nonce = f.sender.nonce(now + Duration::from_secs(9)).unwrap();
    let mut bad = f.peer_for(&nonce, RELEASE, &ReportFields::default());
    bad.request.report[0x90] ^= 1;
    assert!(matches!(f.grant(&bad.request), Err(Refused::Denied(_))));
    let good = f.peer_for(&nonce, RELEASE, &ReportFields::default());
    f.denied(&good.request, "no unused nonce");
}

#[test]
fn a_replayed_grant_is_refused() {
    let f = fixture(Setup::default());
    let peer = f.same_build();
    let granted = f.grant(&peer.request).unwrap();
    let writes = f.disk.writes();
    for now in [f.start, f.start + GRANT_INTERVAL * 2] {
        match f.sender.grant(&peer.request, now) {
            Err(Refused::Denied(why)) => assert!(why.contains("no unused nonce"), "{why}"),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(f.disk.writes(), writes);
    assert_eq!(f.disk.state().grants, 1);
    // The grant itself opens once more for the same receiver, and for no other key.
    f.accept(&peer, &granted).unwrap();
    let other = f.peer_for(&[1; 32], RELEASE, &ReportFields::default());
    assert!(f.accept(&other, &granted).is_err());
}

#[test]
fn the_nonce_and_grant_rates_are_bounded() {
    let f = fixture(Setup::default());
    for _ in 0..8 {
        f.sender.nonce(f.start).unwrap();
    }
    assert!(matches!(f.sender.nonce(f.start), Err(Refused::Busy)));
    let later = f.start + Duration::from_secs(3);
    let first = f.peer_for(
        &f.sender.nonce(later).unwrap(),
        RELEASE,
        &ReportFields::default(),
    );
    let second = f.peer_for(
        &f.sender.nonce(later).unwrap(),
        RELEASE,
        &ReportFields::default(),
    );
    let third = f.peer_for(
        &f.sender.nonce(later).unwrap(),
        RELEASE,
        &ReportFields::default(),
    );
    f.sender.grant(&first.request, later).unwrap();
    // A second grant inside the interval waits, and leaves the counter alone.
    let soon = later + GRANT_INTERVAL - Duration::from_secs(1);
    assert!(matches!(
        f.sender.grant(&second.request, soon),
        Err(Refused::Busy)
    ));
    assert_eq!(f.disk.state().grants, 1);
    let granted = f
        .sender
        .grant(&third.request, later + GRANT_INTERVAL)
        .unwrap();
    let record = Record::from_canonical_json(&granted.record).unwrap();
    // The sender stays at generation 0, so both records have the genesis as parent.
    assert_eq!((record.generation, record.grants), (1, 2));
    assert_eq!(record.parent, record.genesis);
    assert_eq!(f.accept(&third, &granted).unwrap().grants, 2);
}

#[test]
fn oversize_input_is_refused() {
    let f = fixture(Setup::default());
    let next = f.next();
    // Each field one byte over its bound never reaches the sender through the channel.
    type Field = fn(&mut Grant) -> (&mut Vec<u8>, usize);
    let fields: [Field; 8] = [
        |g| (&mut g.offer, triton_kbs_ipc::MAX_OFFER),
        |g| (&mut g.report, triton_kbs_ipc::MAX_REPORT),
        |g| (&mut g.vcek, triton_kbs_ipc::MAX_VCEK_DER),
        |g| (&mut g.entry, triton_kbs_ipc::MAX_ENTRY),
        |g| (&mut g.approval, triton_kbs_ipc::MAX_APPROVAL),
        |g| (&mut g.sums, triton_kbs_ipc::MAX_SUMS),
        |g| (&mut g.bundle, triton_kbs_ipc::MAX_BUNDLE),
        |g| (&mut g.measurements, triton_kbs_ipc::MAX_MEASUREMENTS),
    ];
    for (i, field) in fields.iter().enumerate() {
        let mut peer = f.upgrade(&next);
        let (bytes, max) = field(&mut peer.request);
        bytes.resize(max + 1, b' ');
        assert!(!peer.request.fits(), "field {i}");
        let frame = triton_kbs_ipc::Request::Grant(Box::new(peer.request.clone())).encode(1);
        assert!(
            triton_kbs_ipc::Request::decode(&frame).is_err(),
            "field {i}"
        );
        // A caller that skips the channel is refused by the sender's own parsers.
        let writes = f.disk.writes();
        assert!(f.grant(&peer.request).is_err(), "field {i}");
        assert_eq!(f.disk.writes(), writes, "field {i}");
    }
    assert_eq!(f.asked(), 0);
    // A padded offer and a padded entry inside the bounds are not canonical.
    let mut peer = f.upgrade(&next);
    peer.request.entry.push(b' ');
    f.denied(&peer.request, "entry");
    let mut peer = f.same_build();
    peer.request.offer.push(b'\n');
    f.denied(&peer.request, "offer");
}

#[test]
fn release_files_must_match_the_entry() {
    let f = fixture(Setup::default());
    let next = f.next();
    // Another SHA256SUMS than the entry names.
    let mut peer = f.upgrade(&next);
    peer.request.sums.extend_from_slice(b"\n");
    f.denied(&peer.request, "SHA256SUMS does not have the hash");
    // Another measurements.json than SHA256SUMS lists.
    let mut peer = f.upgrade(&next);
    peer.request.measurements = String::from_utf8(peer.request.measurements)
        .unwrap()
        .replace("\"vcpus\":4", "\"vcpus\":8")
        .into_bytes();
    f.denied(&peer.request, "does not match its hash");
    // An entry with another MEASUREMENT or policy than the release publishes.
    let mut other = f.next();
    other.entry.products[0].measurement = [0x23; 48];
    f.denied(&f.upgrade(&other).request, "MEASUREMENTs of the release");
    let mut other = f.next();
    other.entry.policy = GuestPolicy(0x20000);
    f.denied(&f.upgrade(&other).request, "policy of the release");
    // A SHA256SUMS that does not list the file.
    let mut unlisted = f.next();
    unlisted.sums = format!("{}  OVMF.fd\n", "ab".repeat(32)).into_bytes();
    unlisted.entry.sums_sha256 = Sha256::digest(&unlisted.sums).into();
    f.denied(&f.upgrade(&unlisted).request, "does not list");
    assert_eq!(f.asked(), 0);
}

#[test]
fn the_receiver_evidence_is_checked() {
    let floor = Tcb { snp: 8, ..ZERO_TCB };
    let f = fixture(Setup {
        floor: Some(floor),
        ..Setup::default()
    });
    let good = ReportFields::default();
    let low = Tcb {
        snp: 7,
        ..testing::TCB
    };
    for (name, fields, why) in [
        (
            "another MEASUREMENT",
            ReportFields {
                measurement: [0x33; 48],
                ..good.clone()
            },
            "not in the allowlist",
        ),
        (
            "a debug policy",
            ReportFields {
                policy: 0xb0000,
                ..good.clone()
            },
            "policy",
        ),
        (
            "another policy",
            ReportFields {
                policy: 0x20000,
                ..good.clone()
            },
            "policy",
        ),
        (
            "VMPL 1",
            ReportFields {
                vmpl: 1,
                ..good.clone()
            },
            "VMPL",
        ),
        (
            "HOST_DATA",
            ReportFields {
                host_data: [1; 32],
                ..good.clone()
            },
            "HOST_DATA",
        ),
        (
            "a low committed TCB",
            ReportFields {
                committed_tcb: low,
                ..good.clone()
            },
            "committed TCB",
        ),
        (
            "a low launch TCB",
            ReportFields {
                launch_tcb: Some(low),
                ..good.clone()
            },
            "below the minimum",
        ),
    ] {
        let peer = f.peer(RELEASE, &fields);
        f.denied(&peer.request, why);
        let _ = name;
    }
    // A report over another offer, a report that the VCEK did not sign, and no VCEK.
    let peer = f.same_build();
    let other = f.same_build();
    let request = Grant {
        report: other.request.report.clone(),
        ..peer.request.clone()
    };
    f.denied(&request, "REPORT_DATA");
    let mut peer = f.same_build();
    peer.request.report[0x90] ^= 1;
    f.denied(&peer.request, "signature");
    let mut peer = f.same_build();
    peer.request.vcek.clear();
    f.denied(&peer.request, "VCEK");
    let mut peer = f.same_build();
    peer.request.report.truncate(100);
    f.denied(&peer.request, "report");
    // The entry floor raises the compiled floor.
    let mut next = f.next();
    next.entry.products[0].min_tcb = Some(Tcb {
        microcode: 0x74,
        ..ZERO_TCB
    });
    f.denied(&f.upgrade(&next).request, "below the minimum");
    assert_eq!(f.asked(), 0);
    // The offer names another authority than this build, with no entry.
    let nonce = f.sender.nonce(f.start).unwrap();
    let receiver = Receiver::new(&f.genesis.doc.genesis_id, &nonce, RELEASE, &[0x44; 64]).unwrap();
    f.denied(
        &offer_request(receiver.offer(), &good),
        "another handoff authority",
    );
    // An offer for the successor release with no entry.
    let peer = f.peer(NEXT, &good);
    f.denied(&peer.request, "carries no entry");
    // An offer for another release than the entry names.
    let mut peer = f.upgrade(&f.next());
    let stray = f.peer(
        "kbs-v1.4.0",
        &ReportFields {
            measurement: NEXT_MEASUREMENT,
            ..good.clone()
        },
    );
    peer.request.offer = stray.request.offer;
    peer.request.report = stray.request.report;
    f.denied(&peer.request, "different releases");
}

#[test]
fn a_report_below_the_compiled_floor_is_refused() {
    let f = fixture(Setup {
        floor: Some(Tcb { snp: 9, ..ZERO_TCB }),
        ..Setup::default()
    });
    f.denied(&f.same_build().request, "below the minimum");
    // A product without a compiled floor has no way in.
    let mut none = fixture(Setup::default());
    Arc::get_mut(&mut none.sender).unwrap().build.floors.clear();
    none.denied(&none.same_build().request, "no TCB floor");
}

#[test]
fn the_offer_key_must_be_a_p384_key() {
    let f = fixture(Setup::default());
    let nonce = f.sender.nonce(f.start).unwrap();
    let other = p256::SecretKey::from_slice(&[7; 32]).unwrap();
    let spki = p256::pkcs8::EncodePublicKey::to_public_key_der(&other.public_key()).unwrap();
    for hpke_pub in [
        URL_SAFE_NO_PAD.encode(spki.as_bytes()),
        URL_SAFE_NO_PAD.encode(b"not a key"),
    ] {
        let offer = Offer {
            genesis_id: f.genesis.doc.genesis_id.clone(),
            handoff_authority: hex::encode(f.authority()),
            hpke_pub,
            nonce: hex::encode(nonce),
            release: RELEASE.into(),
            v: 1,
        };
        let request = offer_request(&offer, &ReportFields::default());
        match f.grant(&request) {
            Err(Refused::Denied(why)) => {
                assert!(
                    why.contains("P-384") || why.contains("no unused nonce"),
                    "{why}"
                )
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(f.disk.state().grants, 0);
}

/// Reports that fail after the first `left` of them.
struct Failing {
    inner: FakeReports,
    left: AtomicUsize,
}

impl ReportSource for Failing {
    fn report(&self, report_data: &[u8; 64]) -> Result<crate::snp::Evidence> {
        if self
            .left
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_err()
        {
            return Err(Error::Firmware("no report".into()));
        }
        self.inner.report(report_data)
    }
}

#[test]
fn the_counter_rises_before_the_ciphertext_and_stays_after_a_failure() {
    // The disk write fails: no count, no grant.
    let f = fixture(Setup::default());
    f.disk.torn.store(true, Ordering::SeqCst);
    let peer = f.same_build();
    assert!(matches!(f.grant(&peer.request), Err(Refused::Failed(_))));
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 0);
    assert_eq!(f.disk.state().grants, 0);

    // The grant report fails after the count: the count stays and no ciphertext leaves.
    let failing = Arc::new(Failing {
        inner: FakeReports::new(ReportFields::default()),
        left: AtomicUsize::new(0),
    });
    let f = fixture(Setup {
        reports: Some(failing),
        ..Setup::default()
    });
    let peer = f.same_build();
    match f.grant(&peer.request) {
        Err(Refused::Failed(why)) => assert!(why.contains("no report"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 1);
    assert_eq!(f.disk.state().grants, 1);
}

#[test]
fn the_reference_receiver_checks_its_sender() {
    let f = fixture(Setup::default());
    let peer = f.same_build();
    let granted = f.grant(&peer.request).unwrap();
    f.accept(&peer, &granted).unwrap();
    let roots = testing::roots();
    let accept = |expect: &Expect, granted: &Granted, genesis: &GenesisRecord| {
        peer.receiver.accept(expect, granted, genesis, &roots)
    };
    // A sender build that is no predecessor, another receiver chip or MEASUREMENT, a high floor.
    for expect in [
        Expect {
            senders: vec![[0x99; 48]],
            ..peer.expect.clone()
        },
        Expect {
            chip_id: [0x99; 64],
            ..peer.expect.clone()
        },
        Expect {
            measurement: [0x99; 48],
            ..peer.expect.clone()
        },
        Expect {
            min_tcb: Tcb {
                snp: 200,
                ..ZERO_TCB
            },
            ..peer.expect.clone()
        },
    ] {
        assert!(accept(&expect, &granted, &f.genesis).is_err());
    }
    // A changed record, report or ciphertext.
    let mut changed = granted.clone();
    changed.record = String::from_utf8(changed.record)
        .unwrap()
        .replace("\"grants\":1", "\"grants\":2")
        .into_bytes();
    assert!(accept(&peer.expect, &changed, &f.genesis).is_err());
    let mut changed = granted.clone();
    changed.report[0x90] ^= 1;
    assert!(accept(&peer.expect, &changed, &f.genesis).is_err());
    let mut changed = granted.clone();
    let last = changed.sealed.len() - 1;
    changed.sealed[last] ^= 1;
    assert!(accept(&peer.expect, &changed, &f.genesis).is_err());
    // Another pinned genesis.
    let other = fixture(Setup::default());
    assert!(accept(&peer.expect, &granted, &other.genesis).is_err());
}

#[test]
fn one_grant_runs_at_a_time() {
    let f = fixture(Setup::default());
    let peer = f.same_build();
    let held = f.sender.granting.lock().unwrap();
    assert!(matches!(f.grant(&peer.request), Err(Refused::Busy)));
    drop(held);
    // The busy answer came before the nonce check, so the nonce is still good.
    f.grant(&peer.request).unwrap();
}

#[test]
fn the_channel_serves_the_sender_and_a_grant_spends_the_leaf() {
    use crate::front::{Context, Limits, Session};
    use triton_kbs_ipc::{Refusal, Request, Response};

    let f = fixture(Setup::default());
    let keys = crate::keys::DerivedKeys::derive(&f.tmk, 0);
    let names = ServerNames::parse("kbs-a.ontriton.io").unwrap();
    let issuer = Issuer::new(&keys, 0, &f.genesis.hash().unwrap(), RELEASE, &names)
        .unwrap()
        .with_chain(f.chain.clone());
    let reports: Arc<dyn ReportSource> = Arc::new(FakeReports::new(ReportFields::default()));
    let context = Context::new(
        issuer,
        reports,
        testing::roots(),
        b"{}".to_vec(),
        Limits::default(),
    );
    let (genesis, disk) = (&f.genesis, &f.disk);
    let authority = f.authority();
    let mut session = Session::new(Arc::new(context.with_handoff(f.sender.clone())));
    let now = Instant::now();
    let mut ask = |request: &Request| {
        let step = session.handle(&request.encode(5), now);
        assert_eq!(step.close, None);
        Response::decode(&step.answer).unwrap().1
    };
    let leaf = crate::ratls::random_key().unwrap().public_key();
    let public_key = p384::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&leaf, false)
        .as_bytes()
        .try_into()
        .unwrap();
    assert!(matches!(
        ask(&Request::IssueLeaf { public_key }),
        Response::Leaf { .. }
    ));
    assert!(matches!(
        ask(&Request::Evidence { nonce: [1; 32] }),
        Response::Evidence { .. }
    ));
    let Response::HandoffNonce { nonce } = ask(&Request::HandoffNonce) else {
        panic!("no nonce");
    };
    // A refused request leaves the leaf in use.
    let receiver = Receiver::new(&genesis.doc.genesis_id, &[9; 32], RELEASE, &authority).unwrap();
    let unknown = offer_request(receiver.offer(), &ReportFields::default());
    assert_eq!(
        ask(&Request::Grant(Box::new(unknown))),
        Response::Refused(Refusal::Denied)
    );
    assert!(matches!(
        ask(&Request::Evidence { nonce: [2; 32] }),
        Response::Evidence { .. }
    ));
    let receiver = Receiver::new(&genesis.doc.genesis_id, &nonce, RELEASE, &authority).unwrap();
    let request = offer_request(receiver.offer(), &ReportFields::default());
    let Response::Grant {
        record,
        report,
        vcek,
        sealed,
    } = ask(&Request::Grant(Box::new(request)))
    else {
        panic!("no grant");
    };
    let granted = Granted {
        record,
        report,
        vcek,
        sealed,
    };
    let expect = Expect {
        measurement: ReportFields::default().measurement,
        chip_id: testing::chip_id(),
        senders: vec![ReportFields::default().measurement],
        min_tcb: ZERO_TCB,
    };
    receiver
        .accept(&expect, &granted, genesis, &testing::roots())
        .unwrap();
    assert_eq!(disk.state().grants, 1);
    // The leaf of this channel names the count before the grant: it gets no more evidence.
    assert_eq!(
        ask(&Request::Evidence { nonce: [3; 32] }),
        Response::Refused(Refusal::Spent)
    );
}

/// The front's routes over a real channel: the driver's JSON reaches the sender and the grant
/// comes back.
#[tokio::test(flavor = "multi_thread")]
async fn the_front_routes_carry_a_handoff() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;
    use triton_kbs_front::handoff::{
        GRANT_PATH, GrantRequest, GrantResponse, NONCE_PATH, NonceResponse, router,
    };

    let f = fixture(Setup::default());
    let keys = crate::keys::DerivedKeys::derive(&f.tmk, 0);
    let names = ServerNames::parse("kbs-a.ontriton.io").unwrap();
    let issuer = Issuer::new(&keys, 0, &f.genesis.hash().unwrap(), RELEASE, &names).unwrap();
    let reports: Arc<dyn ReportSource> = Arc::new(FakeReports::new(ReportFields::default()));
    let context = crate::front::Context::new(
        issuer,
        reports,
        testing::roots(),
        b"{}".to_vec(),
        crate::front::Limits::default(),
    )
    .with_handoff(f.sender.clone());
    let (ours, theirs) = crate::front::pair().unwrap();
    let context = Arc::new(context);
    std::thread::spawn(move || crate::front::serve(&triton_kbs_ipc::Channel::new(ours), context));
    let broken: fn(&triton_kbs_front::Error) = |e| panic!("the channel broke: {e}");
    let client = triton_kbs_front::keyd::Client::new(triton_kbs_ipc::Channel::new(theirs), broken);
    let routes = router(Arc::new(client.unwrap()), || {});
    let call = |method: &'static str, path: &'static str, body: Vec<u8>| {
        let routes = routes.clone();
        async move {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .body(Body::from(body))
                .unwrap();
            let response = routes.oneshot(request).await.unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 1 << 20).await;
            (status, body.unwrap().to_vec())
        }
    };

    let (status, body) = call("GET", NONCE_PATH, Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    let parsed: NonceResponse = serde_json::from_slice(&body).unwrap();
    let mut nonce = [0u8; 32];
    hex::decode_to_slice(&parsed.nonce, &mut nonce).unwrap();
    let peer = f.peer_for(&nonce, RELEASE, &ReportFields::default());
    let json = serde_json::to_vec(&GrantRequest::encode(&peer.request)).unwrap();
    let (status, body) = call("POST", GRANT_PATH, json.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let granted = serde_json::from_slice::<GrantResponse>(&body)
        .unwrap()
        .decode()
        .unwrap();
    let granted = Granted {
        record: granted.record,
        report: granted.report,
        vcek: granted.vcek,
        sealed: granted.sealed,
    };
    assert_eq!(*f.accept(&peer, &granted).unwrap().tmk, f.tmk);
    // The replay, and an upgrade with no signature at all, get 403 and an empty body.
    let (status, body) = call("POST", GRANT_PATH, json).await;
    assert_eq!((status, body.len()), (StatusCode::FORBIDDEN, 0));
    let mut upgrade = f.upgrade(&f.next());
    upgrade.request.approval.clear();
    upgrade.request.bundle.clear();
    let json = serde_json::to_vec(&GrantRequest::encode(&upgrade.request)).unwrap();
    let (status, body) = call("POST", GRANT_PATH, json).await;
    assert_eq!((status, body.len()), (StatusCode::FORBIDDEN, 0));
    assert_eq!(f.disk.state().grants, 1);
}

#[test]
fn a_header_replayed_under_a_running_sender_gets_no_grant() {
    let f = fixture(Setup::default());
    let before = *f.disk.inner.lock().unwrap().0.slots.borrow();
    f.grant(&f.same_build().request).unwrap();
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 1);
    // The host writes the authentic header from before the grant back under the instance.
    *f.disk.inner.lock().unwrap().0.slots.borrow_mut() = before;
    let writes = f.disk.writes();
    let peer = f.same_build();
    match f.sender.grant(&peer.request, f.start + GRANT_INTERVAL * 2) {
        Err(Refused::Failed(why)) => {
            assert!(why.contains("holds generation 0 with 0 grants"), "{why}");
            assert!(
                why.contains("this instance holds generation 0 with 1 grants"),
                "{why}"
            );
        }
        other => panic!("{other:?}"),
    }
    // No slot write, no reused count and no ciphertext.
    assert_eq!(f.disk.writes(), writes);
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 1);
    assert_eq!(*f.disk.inner.lock().unwrap().0.slots.borrow(), before);
}

#[test]
fn a_header_of_another_identity_under_a_running_sender_gets_no_grant() {
    let f = fixture(Setup::default());
    // Another identity on the same chip and build, at the same generation and grant count.
    let dir = f.dir.join("other");
    std::fs::create_dir(&dir).unwrap();
    let other = FakeDisk::new(dir);
    let psp = FakePsp::new([0x5a; 32], &f.disk.me);
    let header = boot::read_header(&other).unwrap();
    let booted = boot::start(
        &other,
        &header,
        &psp,
        &f.disk.me,
        RELEASE,
        &ZERO_TCB,
        Some("a"),
    )
    .unwrap();
    assert_ne!(*booted.state.tmk, f.tmk);
    assert_eq!((booted.state.generation, booted.state.grants), (0, 0));
    // The host puts that authentic header under the running instance.
    let swapped = *other.slots.borrow();
    *f.disk.inner.lock().unwrap().0.slots.borrow_mut() = swapped;
    let writes = f.disk.writes();
    match f.grant(&f.same_build().request) {
        Err(Refused::Failed(why)) => assert!(why.contains("holds another identity"), "{why}"),
        other => panic!("{other:?}"),
    }
    // No slot write, no count and no ciphertext of the other key.
    assert_eq!(f.disk.writes(), writes);
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 0);
    assert_eq!(*f.disk.inner.lock().unwrap().0.slots.borrow(), swapped);
}

#[test]
fn a_count_that_lands_with_a_flush_failure_is_adopted() {
    let f = fixture(Setup::default());
    assert_eq!(f.disk.floor(), (0, 0));
    let writes = f.disk.writes();
    f.disk.unsynced.store(true, Ordering::SeqCst);
    match f.grant(&f.same_build().request) {
        Err(Refused::Failed(why)) => assert!(why.contains("flush failed"), "{why}"),
        other => panic!("{other:?}"),
    }
    // The header holds one grant. The sender names it, so the old leaf is spent.
    assert_eq!(f.disk.read().unwrap().grants, 1);
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 1);
    // The slot was written a second time, and the floor holds the count that the sender names.
    assert_eq!(f.disk.writes(), writes + 2);
    assert_eq!(f.disk.floor(), (0, 1));
    // The next grant counts from the header.
    let peer = f.same_build();
    f.sender
        .grant(&peer.request, f.start + GRANT_INTERVAL * 2)
        .unwrap();
    assert_eq!(f.disk.read().unwrap().grants, 2);
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 2);
    assert_eq!(f.disk.floor(), (0, 2));
}

/// After the sender named a landed count, a boot that finds only the older slot is refused.
#[test]
fn a_boot_below_an_adopted_count_is_refused() {
    let f = fixture(Setup::default());
    f.disk.unsynced.store(true, Ordering::SeqCst);
    assert!(matches!(
        f.grant(&f.same_build().request),
        Err(Refused::Failed(_))
    ));
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 1);
    // The slot with the landed count is lost, and the other slot holds no grant.
    let err = f.disk.boot_without(f.disk.last_written()).unwrap_err();
    assert!(matches!(err, Error::Rollback(_)), "{err}");
    assert!(err.to_string().contains("with 0 grants"), "{err}");
}

/// The floor never passes the durable slot: a landed count whose second write fails too is
/// not named, the floor stays, and the disk boots from either slot.
#[test]
fn a_landed_count_that_is_not_durable_is_not_adopted() {
    for lost_newer in [false, true] {
        let f = fixture(Setup::default());
        f.disk.unsynced.store(true, Ordering::SeqCst);
        f.disk.landed_unsynced.store(true, Ordering::SeqCst);
        assert!(matches!(
            f.grant(&f.same_build().request),
            Err(Refused::Failed(_))
        ));
        assert_eq!(f.disk.read().unwrap().grants, 1);
        assert_eq!(f.chain.grants.load(Ordering::SeqCst), 0);
        assert_eq!(f.disk.floor(), (0, 0));
        let newer = f.disk.last_written();
        let lost = if lost_newer { newer } else { newer.other() };
        let state = f.disk.boot_without(lost).unwrap();
        assert_eq!(state.grants, u64::from(!lost_newer));
    }
}

/// A landed count that was not adopted is adopted by the next grant request, floor first.
#[test]
fn a_later_grant_adopts_a_landed_count_that_was_left() {
    let f = fixture(Setup::default());
    f.disk.unsynced.store(true, Ordering::SeqCst);
    f.disk.landed_unsynced.store(true, Ordering::SeqCst);
    assert!(matches!(
        f.grant(&f.same_build().request),
        Err(Refused::Failed(_))
    ));
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 0);
    // The header is one grant ahead of the sender, so this request gets no ciphertext.
    let peer = f.same_build();
    match f.sender.grant(&peer.request, f.start + GRANT_INTERVAL * 2) {
        Err(Refused::Failed(why)) => assert!(why.contains("with 1 grants"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(f.disk.read().unwrap().grants, 1);
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 1);
    assert_eq!(f.disk.floor(), (0, 1));
    let peer = f.same_build();
    f.sender
        .grant(&peer.request, f.start + GRANT_INTERVAL * 4)
        .unwrap();
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 2);
    assert_eq!(f.disk.floor(), (0, 2));
}

#[test]
fn a_torn_count_is_not_adopted() {
    let f = fixture(Setup::default());
    let writes = f.disk.writes();
    f.disk.torn.store(true, Ordering::SeqCst);
    assert!(matches!(
        f.grant(&f.same_build().request),
        Err(Refused::Failed(_))
    ));
    assert_eq!(f.disk.read().unwrap().grants, 0);
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 0);
    // The header does not hold the count, so no slot is written again and the floor stays.
    assert_eq!(f.disk.writes(), writes + 1);
    assert_eq!(f.disk.floor(), (0, 0));
}

/// The host replaces the landed slot between the header read and the second write. The
/// recovery writes the bytes that it checked, so the disk still boots at the named count.
#[test]
fn a_slot_replaced_during_the_recovery_gets_the_checked_bytes() {
    for stale in ["blank", "older"] {
        let f = fixture(Setup::default());
        if stale == "older" {
            // Two grants first, so the slot of the third count holds the first count.
            for i in 0..2 {
                let peer = f.same_build();
                let at = f.start + GRANT_INTERVAL * (2 * i + 2);
                f.sender.grant(&peer.request, at).unwrap();
            }
        }
        let before = f.chain.grants.load(Ordering::SeqCst);
        // The slot that the next count goes to, as it reads now.
        let target = f.disk.last_written().other();
        let old = f.disk.inner.lock().unwrap().0.slots.borrow()[target as usize];
        *f.disk.landed_replaced.lock().unwrap() = Some((target, old));
        f.disk.unsynced.store(true, Ordering::SeqCst);
        let peer = f.same_build();
        assert!(matches!(
            f.sender.grant(&peer.request, f.start + GRANT_INTERVAL * 8),
            Err(Refused::Failed(_))
        ));
        assert_eq!(f.chain.grants.load(Ordering::SeqCst), before + 1, "{stale}");
        assert_eq!(f.disk.floor(), (0, before + 1), "{stale}");
        assert_eq!(f.disk.last_written(), target);
        // The other slot is lost, and the slot of the named count opens.
        let state = f.disk.boot_without(target.other()).unwrap();
        assert_eq!(state.grants, before + 1, "{stale}");
    }
}

/// A floor write whose directory sync failed is visible and may not be durable. The next
/// recovery writes the floor again before the sender names the count.
#[test]
fn a_floor_whose_sync_failed_is_written_again_before_the_count_is_named() {
    let f = fixture(Setup::default());
    f.disk.unsynced.store(true, Ordering::SeqCst);
    f.disk.landed_floor_unsynced.store(true, Ordering::SeqCst);
    assert!(matches!(
        f.grant(&f.same_build().request),
        Err(Refused::Failed(_))
    ));
    // The floor file names the count, its rename is not synced, and the sender names nothing.
    assert_eq!(f.disk.floor(), (0, 1));
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 0);
    let synced = boot::DIR_SYNCS.get();
    let peer = f.same_build();
    assert!(matches!(
        f.sender.grant(&peer.request, f.start + GRANT_INTERVAL * 2),
        Err(Refused::Failed(_))
    ));
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 1);
    assert!(
        boot::DIR_SYNCS.get() > synced,
        "the sender named a count whose floor was never synced"
    );
    // A recovery whose floor sync keeps failing names nothing.
    let g = fixture(Setup::default());
    g.disk.unsynced.store(true, Ordering::SeqCst);
    g.disk.landed_floor_unsynced.store(true, Ordering::SeqCst);
    assert!(g.grant(&g.same_build().request).is_err());
    g.disk.landed_floor_unsynced.store(true, Ordering::SeqCst);
    let peer = g.same_build();
    assert!(
        g.sender
            .grant(&peer.request, g.start + GRANT_INTERVAL * 2)
            .is_err()
    );
    assert_eq!(g.chain.grants.load(Ordering::SeqCst), 0);
}

/// A floor that already holds the state is written and synced again: the earlier write may
/// have failed after its rename.
#[test]
fn hold_floor_syncs_a_floor_that_already_holds_the_state() {
    let f = fixture(Setup::default());
    let me = f.disk.me.clone();
    let mut state = State::genesis(zeroize::Zeroizing::new(f.tmk), RELEASE);
    state.grants = 4;
    boot::FAIL_DIR_SYNCS.set(1);
    assert!(boot::hold_floor(&f.dir, &me, &state).is_err());
    assert_eq!(f.disk.floor(), (0, 4));
    let synced = boot::DIR_SYNCS.get();
    // The floor file is synced as it is: a full data area still boots.
    use std::os::unix::fs::MetadataExt as _;
    let path = f.dir.join(format!(
        "seal-floor-{}.json",
        hex::encode(&me.measurement[..16])
    ));
    let inode = std::fs::metadata(&path).unwrap().ino();
    boot::hold_floor(&f.dir, &me, &state).unwrap();
    assert!(boot::DIR_SYNCS.get() > synced);
    assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
    assert_eq!(std::fs::read_dir(&f.dir).unwrap().count(), {
        boot::hold_floor(&f.dir, &me, &state).unwrap();
        std::fs::read_dir(&f.dir).unwrap().count()
    });
    // A sync that fails again is an error again, and a state below the floor is still refused.
    boot::FAIL_DIR_SYNCS.set(1);
    assert!(boot::hold_floor(&f.dir, &me, &state).is_err());
    state.grants = 3;
    let synced = boot::DIR_SYNCS.get();
    let err = boot::hold_floor(&f.dir, &me, &state).unwrap_err();
    assert!(matches!(err, Error::Rollback(_)), "{err}");
    assert_eq!(boot::DIR_SYNCS.get(), synced);
    assert_eq!(f.disk.floor(), (0, 4));
}

/// A header at another position than the landed count gets no write and no floor.
#[test]
fn a_header_that_is_not_the_landed_count_gets_no_write_and_no_floor() {
    let f = fixture(Setup::default());
    let held = |generation, grants| Held {
        genesis_id: f.sender.me.genesis_id.clone(),
        genesis_hash: f.sender.me.genesis_hash,
        generation,
        grants,
        head: f.chain.head,
    };
    f.grant(&f.same_build().request).unwrap();
    assert_eq!(f.disk.floor(), (0, 1));
    let writes = f.disk.writes();
    for (generation, grants) in [(0, 0), (0, 2), (1, 1)] {
        let err = f.disk.hold_landed(&held(generation, grants)).unwrap_err();
        assert!(matches!(err, Error::Handoff(_)), "{err}");
    }
    let mut other = held(0, 1);
    other.genesis_id = "another".into();
    assert!(f.disk.hold_landed(&other).is_err());
    assert_eq!(f.disk.writes(), writes);
    assert_eq!(f.disk.floor(), (0, 1));
    // The position that the header holds is written again and keeps the floor.
    f.disk.hold_landed(&held(0, 1)).unwrap();
    assert_eq!(f.disk.writes(), writes + 1);
    assert_eq!(f.disk.floor(), (0, 1));
}

/// A front session on the sender of `f`, with its own leaf.
fn session_with_leaf(f: &Fixture) -> crate::front::Session {
    session_on(f, Arc::new(FakeReports::new(ReportFields::default())))
}

/// Reports that raise the grant count while armed, as a grant on another channel would.
struct Racing {
    inner: FakeReports,
    chain: Arc<Chain>,
    armed: std::sync::atomic::AtomicBool,
}

impl ReportSource for Racing {
    fn report(&self, report_data: &[u8; 64]) -> Result<crate::snp::Evidence> {
        if self.armed.swap(false, Ordering::SeqCst) {
            self.chain.grants.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.report(report_data)
    }
}

#[test]
fn a_grant_during_the_evidence_report_spends_the_leaf() {
    use triton_kbs_ipc::{Refusal, Request, Response};

    let f = fixture(Setup::default());
    let racing = Arc::new(Racing {
        inner: FakeReports::new(ReportFields::default()),
        chain: f.chain.clone(),
        armed: false.into(),
    });
    let mut session = session_on(&f, racing.clone());
    let mut evidence = || {
        let step = session.handle(
            &Request::Evidence { nonce: [3; 32] }.encode(2),
            Instant::now(),
        );
        Response::decode(&step.answer).unwrap().1
    };
    assert!(matches!(evidence(), Response::Evidence { .. }));
    // The count rises after the check and before the report returns. The report is dropped.
    racing.armed.store(true, Ordering::SeqCst);
    assert_eq!(evidence(), Response::Refused(Refusal::Spent));
    assert_eq!(evidence(), Response::Refused(Refusal::Spent));
}

/// A front session on the sender of `f` that reads `reports`, with its own leaf.
fn session_on(f: &Fixture, reports: Arc<dyn ReportSource>) -> crate::front::Session {
    use crate::front::{Context, Limits, Session};
    use triton_kbs_ipc::{Request, Response};

    let keys = crate::keys::DerivedKeys::derive(&f.tmk, 0);
    let names = ServerNames::parse("kbs-a.ontriton.io").unwrap();
    let issuer = Issuer::new(&keys, 0, &f.genesis.hash().unwrap(), RELEASE, &names)
        .unwrap()
        .with_chain(f.chain.clone());
    let context = Context::new(
        issuer,
        reports,
        testing::roots(),
        b"{}".to_vec(),
        Limits::default(),
    );
    let mut session = Session::new(Arc::new(context.with_handoff(f.sender.clone())));
    let leaf = crate::ratls::random_key().unwrap().public_key();
    let public_key = p384::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&leaf, false)
        .as_bytes()
        .try_into()
        .unwrap();
    let step = session.handle(&Request::IssueLeaf { public_key }.encode(1), Instant::now());
    assert!(matches!(
        Response::decode(&step.answer).unwrap().1,
        Response::Leaf { .. }
    ));
    session
}

#[test]
fn a_grant_on_one_channel_spends_the_leaf_of_another() {
    use triton_kbs_ipc::{Refusal, Request, Response};

    let f = fixture(Setup::default());
    let evidence = |session: &mut crate::front::Session| {
        let step = session.handle(
            &Request::Evidence { nonce: [3; 32] }.encode(2),
            Instant::now(),
        );
        Response::decode(&step.answer).unwrap().1
    };
    // A new front gets its leaf while the grant of the front before it still runs.
    let mut stale = session_with_leaf(&f);
    assert!(matches!(evidence(&mut stale), Response::Evidence { .. }));
    f.grant(&f.same_build().request).unwrap();
    // Its leaf names the count before the grant, so it gets no more evidence.
    assert_eq!(evidence(&mut stale), Response::Refused(Refusal::Spent));
    // A leaf issued after the grant names the new count.
    let mut fresh = session_with_leaf(&f);
    assert!(matches!(evidence(&mut fresh), Response::Evidence { .. }));
}

#[test]
fn a_grant_that_fails_after_the_count_spends_the_leaf() {
    use crate::front::{Context, Limits, Session};
    use triton_kbs_ipc::{Refusal, Request, Response};

    // The sender's grant report fails after the sealed count rose.
    let failing = Arc::new(Failing {
        inner: FakeReports::new(ReportFields::default()),
        left: AtomicUsize::new(0),
    });
    let f = fixture(Setup {
        reports: Some(failing),
        ..Setup::default()
    });
    let keys = crate::keys::DerivedKeys::derive(&f.tmk, 0);
    let names = ServerNames::parse("kbs-a.ontriton.io").unwrap();
    let issuer = Issuer::new(&keys, 0, &f.genesis.hash().unwrap(), RELEASE, &names)
        .unwrap()
        .with_chain(f.chain.clone());
    let reports: Arc<dyn ReportSource> = Arc::new(FakeReports::new(ReportFields::default()));
    let context = Context::new(
        issuer,
        reports,
        testing::roots(),
        b"{}".to_vec(),
        Limits::default(),
    );
    let mut session = Session::new(Arc::new(context.with_handoff(f.sender.clone())));
    let now = Instant::now();
    let mut ask = |request: &Request| {
        let step = session.handle(&request.encode(5), now);
        assert_eq!(step.close, None);
        Response::decode(&step.answer).unwrap().1
    };
    let leaf = crate::ratls::random_key().unwrap().public_key();
    let public_key = p384::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&leaf, false)
        .as_bytes()
        .try_into()
        .unwrap();
    assert!(matches!(
        ask(&Request::IssueLeaf { public_key }),
        Response::Leaf { .. }
    ));
    let Response::HandoffNonce { nonce } = ask(&Request::HandoffNonce) else {
        panic!("no nonce");
    };
    let authority = f.authority();
    let receiver = Receiver::new(&f.genesis.doc.genesis_id, &nonce, RELEASE, &authority).unwrap();
    let request = offer_request(receiver.offer(), &ReportFields::default());
    // The front learns that the leaf is spent, and the leaf gets no more evidence.
    assert_eq!(
        ask(&Request::Grant(Box::new(request))),
        Response::Refused(Refusal::Spent)
    );
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 1);
    assert_eq!(
        ask(&Request::Evidence { nonce: [3; 32] }),
        Response::Refused(Refusal::Spent)
    );
}
