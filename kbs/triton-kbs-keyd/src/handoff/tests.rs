//! The sender against receivers that each test makes up: one test per rule and per refusal.

use std::collections::BTreeMap;
use std::sync::RwLock;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::SecretKey;
use p384::ecdsa::signature::Signer as _;
use p384::ecdsa::{Signature, SigningKey};
use p384::pkcs8::EncodePublicKey as _;
use sha2::{Digest as _, Sha384};
use triton_attest::authority::{self, Authority};
use triton_attest::handoff::chain::Chain as Links;
use triton_attest::testing::{self, ReportFields};
use triton_attest::{BindingDoc, GenesisRecord};

use super::*;
use crate::boot::{self, Blank};
use crate::doubles::{FakeDisk, FakePsp, FakeReports};
use crate::ratls::{Issuer, ServerNames, spki_b64};

mod station;

const RELEASE: &str = "kbs-v1.2.3";
const NEXT: &str = "kbs-v1.3.0";
const ZERO_TCB: Tcb = Tcb {
    bootloader: 0,
    tee: 0,
    snp: 0,
    microcode: 0,
    fmc: None,
};
const TURIN_ZERO_TCB: Tcb = Tcb {
    fmc: Some(0),
    ..ZERO_TCB
};
/// The MEASUREMENT of the successor build in these tests.
const NEXT_MEASUREMENT: [u8; 48] = [0x22; 48];

/// A data disk with its chip and build. It outlives the boots of its VM.
struct Disk {
    inner: Mutex<(FakeDisk, FakePsp)>,
    me: Identity,
    dir: PathBuf,
}

impl Drop for Disk {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Sealed for Disk {
    fn change(
        &self,
        apply: &mut dyn FnMut(&Contents) -> Result<Role>,
    ) -> std::result::Result<Contents, NoChange> {
        let inner = self.inner.lock().unwrap();
        boot::change(&inner.0, &inner.1, &self.me, self.min_tcb(), apply)
    }

    fn dir(&self) -> &Path {
        &self.dir
    }
}

impl Disk {
    /// A new disk in the VM that `reports` come from.
    fn blank(reports: &dyn ReportSource) -> Self {
        let mut name = [0u8; 8];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut name);
        let dir = std::env::temp_dir().join(format!("triton-kbs-handoff-{}", hex::encode(name)));
        std::fs::create_dir(&dir).unwrap();
        let me = Identity::from_report(&reports.report(&[0; 64]).unwrap().report).unwrap();
        let psp = FakePsp::new([0x5a; 32], &me);
        Self {
            inner: Mutex::new((FakeDisk::new(dir.clone()), psp)),
            me,
            dir,
        }
    }

    fn min_tcb(&self) -> &'static Tcb {
        if self.me.turin {
            &TURIN_ZERO_TCB
        } else {
            &ZERO_TCB
        }
    }

    fn boot(&self, release: &str, blank: Blank<'_>) -> Result<boot::Booted> {
        let inner = self.inner.lock().unwrap();
        let header = boot::read_header(&inner.0)?;
        let min_tcb = self.min_tcb();
        boot::start(
            &inner.0, &header, &inner.1, &self.me, release, min_tcb, blank,
        )
    }

    /// The sealed content in the newest slot that opens, with no write.
    fn contents(&self) -> Contents {
        let inner = self.inner.lock().unwrap();
        boot::sealed_contents(&inner.0, &inner.1, &self.me, self.min_tcb()).unwrap()
    }

    fn state(&self) -> State {
        self.contents().state().unwrap().clone()
    }

    fn writes(&self) -> usize {
        self.inner.lock().unwrap().0.writes.borrow().len()
    }

    fn slots(&self) -> [[u8; crate::header::SECTOR]; 2] {
        *self.inner.lock().unwrap().0.slots.borrow()
    }

    fn put_slots(&self, slots: [[u8; crate::header::SECTOR]; 2]) {
        *self.inner.lock().unwrap().0.slots.borrow_mut() = slots;
    }

    /// The files that a handoff moves, with their content.
    fn data(&self) -> BTreeMap<String, Vec<u8>> {
        fn walk(dir: &Path, name: &str, out: &mut BTreeMap<String, Vec<u8>>) {
            let Ok(listed) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in listed {
                let entry = entry.unwrap();
                let name = format!("{name}/{}", entry.file_name().to_str().unwrap());
                if entry.file_type().unwrap().is_dir() {
                    walk(&entry.path(), &name, out);
                } else {
                    out.insert(name, std::fs::read(entry.path()).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(&self.dir.join("trustee"), "trustee", &mut out);
        let genesis = std::fs::read(self.dir.join(boot::GENESIS_RECORD_FILE));
        out.extend(genesis.ok().map(|raw| ("genesis.json".to_owned(), raw)));
        out
    }
}

/// The services of a sender: a write holds the lock, and a freeze waits for it.
#[derive(Default)]
struct Writers {
    frozen: RwLock<bool>,
}

impl Services for Writers {
    fn freeze(&self) -> Result<()> {
        *self.frozen.write().unwrap() = true;
        Ok(())
    }

    fn thaw(&self) {
        *self.frozen.write().unwrap() = false;
    }
}

impl Writers {
    fn frozen(&self) -> bool {
        *self.frozen.read().unwrap()
    }
}

/// A serving VM: its sender, its disk and what it is.
struct Fixture {
    sender: Arc<Sender>,
    disk: Arc<Disk>,
    chain: Arc<Chain>,
    links: Links,
    services: Arc<Writers>,
    genesis: GenesisRecord,
    tmk: [u8; 32],
    approval: SigningKey,
    build: Build,
    reports: Arc<dyn ReportSource>,
    start: Instant,
    /// Seconds after `start` of the last nonce that [`Fixture::peer`] asked for.
    ticks: std::cell::Cell<u64>,
    /// The digest of the last snapshot that [`Fixture::data`] read.
    sent: std::cell::RefCell<([u8; 16], String)>,
}

/// How a test changes the sender before it starts.
#[derive(Default)]
struct Setup {
    release: Option<&'static str>,
    pipeline_only: bool,
    floor: Option<Tcb>,
    min_release: Option<&'static str>,
    /// The sender's reports in place of [`FakeReports`].
    reports: Option<Arc<dyn ReportSource>>,
}

fn approval_descriptor(key: &SigningKey) -> Descriptor {
    let spki = key.verifying_key().to_public_key_der().unwrap();
    let spki = URL_SAFE_NO_PAD.encode(spki.as_bytes());
    authority::descriptor_with(Some(("test-only:v1", &spki)))
}

fn roots() -> Roots {
    testing::roots().and(testing::turin::roots())
}

fn approval_key() -> SigningKey {
    SigningKey::from_slice(&[0x17; 48]).unwrap()
}

/// The files that the disk of a new fixture holds. One is empty and one spans several pieces.
fn stored() -> [(&'static str, Vec<u8>); 4] {
    let long = (0..100_000u32).map(|i| (i * 7) as u8).collect();
    [
        ("default/key/one", b"secret one".to_vec()),
        ("default/key/empty", Vec::new()),
        ("policy", b"package policy".to_vec()),
        ("team/images/long", long),
    ]
}

fn put(disk: &Disk, path: &str, content: &[u8]) {
    let path = disk.dir.join("trustee").join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

/// A VM that ran genesis of series a.
fn fixture(setup: Setup) -> Fixture {
    let release = setup.release.unwrap_or(RELEASE);
    let own: Arc<dyn ReportSource> = Arc::new(FakeReports::new(ReportFields::default()));
    let disk = Arc::new(Disk::blank(own.as_ref()));
    let booted = disk.boot(release, Blank::Genesis(Some("a"))).unwrap();
    let state = booted.contents.state().unwrap().clone();
    let descriptor = if setup.pipeline_only {
        authority::descriptor_with(None)
    } else {
        approval_descriptor(&approval_key())
    };
    // The genesis doc names the authority of the build that ran genesis: this sender's.
    let doc = triton_attest::GenesisDoc {
        handoff_authority: hex::encode(descriptor.hash().unwrap()),
        ..boot::genesis_doc(&state.tmk, release, "a").unwrap()
    };
    let evidence = own.report(&doc.hash().unwrap()).unwrap();
    let record = GenesisRecord {
        doc,
        report: evidence.report,
        vcek: Some(evidence.vcek),
    };
    let path = disk.dir.join(boot::GENESIS_RECORD_FILE);
    std::fs::write(path, record.to_json().unwrap()).unwrap();
    std::fs::remove_file(disk.dir.join(boot::GENESIS_PENDING_FILE)).unwrap();
    for (path, content) in stored() {
        put(&disk, path, &content);
    }
    if let Some(min_release) = setup.min_release {
        disk.change(&mut |contents| {
            let state = contents.state().unwrap().clone();
            Ok(Role::Holding(State {
                min_release: min_release.into(),
                state_version: state.state_version + 1,
                ..state
            }))
        })
        .unwrap();
    }
    let build = Build {
        release: release.to_owned(),
        known: vec![descriptor.clone()],
        descriptor,
        floors: vec![
            (Product::Milan, setup.floor.unwrap_or(ZERO_TCB)),
            (Product::Turin, TURIN_ZERO_TCB),
        ],
        predecessors: Vec::new(),
    };
    serve(disk, build, setup.reports.unwrap_or(own))
}

/// Boots a disk that holds an identity, or that gave it away.
fn serve(disk: Arc<Disk>, build: Build, reports: Arc<dyn ReportSource>) -> Fixture {
    let booted = disk.boot(&build.release, Blank::Receive).unwrap();
    let role = booted.contents.role;
    let (Role::Holding(state) | Role::Granted { state, .. }) = &role else {
        panic!("the disk holds no identity");
    };
    let genesis = boot::load_genesis_record(&disk.dir, &state.tmk).unwrap();
    let approvers = chain::Approvers::of(&genesis.doc, &build);
    let hash = genesis.hash().unwrap();
    let links = chain::load_chain(&disk.dir, &hash, state, &roots(), &approvers).unwrap();
    let services = Arc::new(Writers::default());
    *services.frozen.write().unwrap() = matches!(role, Role::Granted { .. });
    let (sender, chain) = Sender::start(
        build.clone(),
        &role,
        &genesis,
        disk.clone(),
        reports.clone(),
        services.clone(),
        roots(),
    )
    .unwrap();
    Fixture {
        sender,
        chain,
        links,
        services,
        genesis,
        tmk: *state.tmk,
        approval: approval_key(),
        build,
        reports,
        start: Instant::now(),
        ticks: 0.into(),
        sent: Default::default(),
        disk,
    }
}

/// A receiver with its own key, and its request.
struct Peer {
    key: SecretKey,
    offer: Offer,
    request: Grant,
}

/// The entry for a successor release with `measurement`.
fn successor(f: &Fixture, release: &str, measurement: [u8; 48]) -> SuccessorEntry {
    SuccessorEntry {
        genesis_id: f.genesis.doc.genesis_id.clone(),
        release: ReleaseTag::parse(release).unwrap(),
        measurement,
        policy: GuestPolicy(0x30000),
    }
}

fn sign(key: &SigningKey, entry: &SuccessorEntry) -> Vec<u8> {
    let signature: Signature = key.sign(&entry.approval_message().unwrap());
    signature.normalize_s().to_bytes().to_vec()
}

impl Fixture {
    /// The same disk after a reboot of its VM.
    fn reboot(&self) -> Fixture {
        serve(self.disk.clone(), self.build.clone(), self.reports.clone())
    }

    fn authority(&self) -> [u8; 64] {
        self.sender.build.descriptor.hash().unwrap()
    }

    fn phase(&self) -> Phase {
        self.sender.status().unwrap().phase
    }

    /// Every piece of the frozen data.
    fn pieces(&self) -> ([u8; 16], Vec<Vec<u8>>) {
        self.sender.freeze().unwrap();
        let status = self.sender.status().unwrap();
        let read = |index| self.sender.piece(&status.snapshot, index).unwrap();
        (status.snapshot, (0..status.pieces).map(read).collect())
    }

    /// Freezes the data, reads all of it and gives its digest.
    fn data(&self) -> String {
        let phase = self.phase();
        let kept = self.sent.borrow().clone();
        let current = self.sender.status().unwrap().snapshot;
        if phase == Phase::Granted || phase == Phase::Frozen && kept.0 == current {
            return kept.1;
        }
        let (snapshot, pieces) = self.pieces();
        let digest = hex::encode(Sha384::digest(pieces.concat()));
        *self.sent.borrow_mut() = (snapshot, digest.clone());
        digest
    }

    /// A new nonce, two seconds after the last and so inside the nonce rate.
    fn nonce(&self) -> [u8; 32] {
        self.ticks.set(self.ticks.get() + 2);
        let at = self.start + Duration::from_secs(self.ticks.get());
        self.sender.nonce(at).unwrap()
    }

    /// A receiver whose reports carry `fields`, with an offer for a new nonce under `release`.
    fn peer(&self, release: &str, fields: &ReportFields) -> Peer {
        self.peer_for(&self.nonce(), release, fields)
    }

    fn peer_for(&self, nonce: &[u8; 32], release: &str, fields: &ReportFields) -> Peer {
        let genesis_id = &self.genesis.doc.genesis_id;
        self.peer_of(genesis_id, nonce, release, &self.authority(), fields)
    }

    fn peer_of(
        &self,
        genesis_id: &str,
        nonce: &[u8; 32],
        release: &str,
        authority: &[u8; 64],
        fields: &ReportFields,
    ) -> Peer {
        let key = crate::ratls::random_key().unwrap();
        let offer = Offer {
            data: self.data(),
            genesis_id: genesis_id.into(),
            handoff_authority: hex::encode(authority),
            hpke_pub: spki_b64(&key).unwrap(),
            nonce: hex::encode(nonce),
            release: release.into(),
            v: triton_attest::handoff::VERSION,
        };
        let request = offer_request(&offer, fields);
        Peer {
            key,
            offer,
            request,
        }
    }

    /// A receiver of the sender's own build.
    fn same_build(&self) -> Peer {
        self.peer(&self.sender.build.release, &ReportFields::default())
    }

    /// A receiver of `successor`, with the entry and its approval.
    fn upgrade(&self, successor: &SuccessorEntry) -> Peer {
        let fields = ReportFields {
            measurement: successor.measurement,
            ..ReportFields::default()
        };
        let mut peer = self.peer(successor.release.as_str(), &fields);
        peer.request = Grant {
            entry: successor.canonical_json().unwrap(),
            approval: sign(&self.approval, successor),
            ..peer.request
        };
        peer
    }

    fn next(&self) -> SuccessorEntry {
        successor(self, NEXT, NEXT_MEASUREMENT)
    }

    fn grant(&self, request: &Grant) -> std::result::Result<Granted, Refused> {
        self.sender.grant(request)
    }

    /// The request is denied with `why`, and nothing changed: no slot write and no count.
    fn denied(&self, request: &Grant, why: &str) {
        let (slots, grants) = (self.disk.slots(), self.disk.state().grants);
        match self.grant(request) {
            Err(Refused::Denied(got)) => assert!(got.contains(why), "{got:?} lacks {why:?}"),
            other => panic!("{other:?}, want a denial with {why:?}"),
        }
        assert_eq!(self.disk.slots(), slots);
        assert_eq!(self.chain.grants.load(Ordering::SeqCst), grants);
    }

    /// The state that `granted` gives to `peer`, and the key of the data.
    fn open(&self, peer: &Peer, granted: &Granted) -> Result<(State, [u8; 32])> {
        let record = Record::from_canonical_json(&granted.record)?;
        let bound = record.grant_report_data()?;
        checked_report(&granted.report, &granted.vcek, &bound, &roots())?;
        let hash = record.hash()?;
        let info = [SEAL_INFO, &hash].concat();
        let payload = hpke::open(&peer.key, &info, &hash, &granted.sealed)?;
        assert_eq!(payload[0], PAYLOAD_VERSION);
        let state = State::decode(&payload[33..])?;
        Ok((state, payload[1..33].try_into().unwrap()))
    }

    fn accept(&self, peer: &Peer, granted: &Granted) -> Result<State> {
        Ok(self.open(peer, granted)?.0)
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
fn the_compiled_build_follows_the_key_file() {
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
}

#[test]
fn a_handoff_to_the_same_build_needs_no_signature() {
    let f = fixture(Setup::default());
    let peer = f.same_build();
    let writes = f.disk.writes();
    let granted = f.grant(&peer.request).unwrap();
    // The seal and the binding doc changed before the ciphertext left.
    assert_eq!(f.disk.writes(), writes + 1);
    assert!(matches!(
        f.disk.contents().role,
        Role::Granted {
            accepted: false,
            ..
        }
    ));
    assert_eq!(f.disk.state().grants, 1);
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 1);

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
    assert_eq!(record.data, f.data());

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
    assert_eq!(before.state_version, 0);
    assert_eq!(before.chain_head, hex::encode(f.genesis.hash().unwrap()));
    f.grant(&f.same_build().request).unwrap();
    let after = binding(&issuer);
    assert_eq!((after.generation, after.grants), (0, 1));
    assert_eq!(after.state_version, 1);
    assert_eq!(after.chain_head, before.chain_head);
}

#[test]
fn an_upgrade_needs_the_approved_entry() {
    let f = fixture(Setup::default());
    let next = f.next();
    let peer = f.upgrade(&next);
    let granted = f.grant(&peer.request).unwrap();
    let record = Record::from_canonical_json(&granted.record).unwrap();
    assert_eq!(record.entry, hex::encode(next.hash().unwrap()));
    assert_eq!(record.to.release, NEXT);
    assert_eq!(record.to.measurement, hex::encode(NEXT_MEASUREMENT));
    assert_eq!(record.from.release, RELEASE);
    let state = f.accept(&peer, &granted).unwrap();
    assert_eq!(*state.tmk, f.tmk);
    assert_eq!((state.generation, state.grants), (1, 1));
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
    // An entry that an approval key signed is still refused.
    let next = f.next();
    f.denied(&f.upgrade(&next).request, "no approval key");
    // The same build still moves.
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
    other_entry.measurement = [0x23; 48];
    let bare: Signature = f.approval.sign(&next.canonical_json().unwrap());
    let good = sign(&f.approval, &next);
    let mut flipped = good.clone();
    flipped[7] ^= 1;
    for approval in [
        Vec::new(),
        sign(&other_key, &next),
        sign(&f.approval, &other_entry),
        bare.to_bytes().to_vec(),
        good[..95].to_vec(),
        flipped,
        vec![0; 96],
    ] {
        let mut peer = f.upgrade(&next);
        peer.request.approval = approval;
        f.denied(&peer.request, "approval signature");
    }
}

/// An entry as JSON with one text change, signed as it is.
fn edited(f: &Fixture, next: &SuccessorEntry, from: &str, to: &str) -> (Vec<u8>, Vec<u8>) {
    let json = String::from_utf8(next.canonical_json().unwrap()).unwrap();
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
    let mut offer = peer.offer.clone();
    offer.release = "kbs-v1.2.3+x".into();
    let json = String::from_utf8(peer.request.offer.clone())
        .unwrap()
        .replace(RELEASE, "kbs-v1.2.3+x");
    let request = Grant {
        offer: json.into_bytes(),
        ..peer.request
    };
    f.denied(&request, "release tag");
}

#[test]
fn a_successor_that_is_not_newer_is_refused() {
    let f = fixture(Setup::default());
    for (tag, why) in [
        // The sealed floor is the genesis release, so a lower tag fails there first.
        ("kbs-v1.2.2", "below the lowest release"),
        ("kbs-v1.0.0", "below the lowest release"),
        ("kbs-v0.9.9", "below the lowest release"),
        // Another build under the sender's own tag.
        ("kbs-v1.2.3", "is not newer"),
        // A pre-release never succeeds a stable release, whatever its version.
        ("kbs-v1.2.3-rc.1", "below the lowest release"),
        ("kbs-v1.2.4-rc.1", "never succeeds the stable"),
        ("kbs-v9.0.0-rc.9", "never succeeds the stable"),
    ] {
        let lower = successor(&f, tag, NEXT_MEASUREMENT);
        f.denied(&f.upgrade(&lower).request, why);
    }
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

/// The request of `peer` from a VM on the Turin test chip with `measurement`.
fn on_turin(peer: Peer, measurement: [u8; 48]) -> Grant {
    let fields = ReportFields {
        measurement,
        report_data: peer.offer.report_data().unwrap(),
        ..testing::turin::fields()
    };
    Grant {
        report: testing::turin::signed_report(&fields),
        vcek: testing::turin::VCEK_DER.to_vec(),
        ..peer.request
    }
}

#[test]
fn a_receiver_of_this_build_on_another_cpu_generation_needs_no_entry() {
    let f = fixture(Setup::default());
    let own = ReportFields::default().measurement;
    // Another build on that chip is no receiver.
    f.denied(
        &on_turin(f.same_build(), NEXT_MEASUREMENT),
        "not in the allowlist",
    );
    let granted = f.grant(&on_turin(f.same_build(), own)).unwrap();
    let record = Record::from_canonical_json(&granted.record).unwrap();
    assert_eq!(record.entry, "");
    assert_eq!(record.from.chip_id, hex::encode(testing::chip_id()));
    assert_eq!(record.to.chip_id, hex::encode(testing::turin::chip_id()));
    assert_eq!(record.to.measurement, record.from.measurement);
}

/// The floor is the one of the chip that the report comes from, with or without an entry.
#[test]
fn each_receiver_meets_the_floor_of_its_own_chip() {
    let turin_floor = |microcode| {
        let mut f = fixture(Setup::default());
        let floors = &mut Arc::get_mut(&mut f.sender).unwrap().build.floors;
        floors[1].1.microcode = microcode;
        f
    };
    let own = ReportFields::default().measurement;
    let f = turin_floor(testing::turin::TCB.microcode + 1);
    f.denied(&on_turin(f.same_build(), own), "below the minimum");
    let next = f.next();
    f.denied(
        &on_turin(f.upgrade(&next), NEXT_MEASUREMENT),
        "below the minimum",
    );
    // The same floor does not touch a receiver on a Milan chip.
    f.grant(&f.same_build().request).unwrap();
    let f = turin_floor(testing::turin::TCB.microcode);
    let next = f.next();
    f.grant(&on_turin(f.upgrade(&next), NEXT_MEASUREMENT))
        .unwrap();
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
    let fields = ReportFields::default();
    let peer = f.peer_of(other, &nonce, RELEASE, &f.authority(), &fields);
    f.denied(&peer.request, "the offer names another identity");
    // An entry for another identity, with a valid approval.
    let mut next = f.next();
    next.genesis_id = other.into();
    f.denied(
        &f.upgrade(&next).request,
        "the entry names another identity",
    );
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
    f.denied(&peer.request, "no unused nonce");
    assert_eq!(f.disk.writes(), writes);
    assert_eq!(f.disk.state().grants, 1);
    // The grant itself opens once more for the same receiver, and for no other key.
    f.accept(&peer, &granted).unwrap();
    let other = f.peer_for(&[1; 32], RELEASE, &ReportFields::default());
    assert!(f.accept(&other, &granted).is_err());
}

#[test]
fn the_nonce_rate_is_bounded() {
    let f = fixture(Setup::default());
    for _ in 0..8 {
        f.sender.nonce(f.start).unwrap();
    }
    assert!(matches!(f.sender.nonce(f.start), Err(Refused::Busy)));
    f.sender.nonce(f.start + Duration::from_secs(1)).unwrap();
}

#[test]
fn oversize_input_is_refused() {
    let f = fixture(Setup::default());
    let next = f.next();
    // Each field one byte over its bound never reaches the sender through the channel.
    type Field = fn(&mut Grant) -> (&mut Vec<u8>, usize);
    let fields: [Field; 5] = [
        |g| (&mut g.offer, triton_kbs_ipc::MAX_OFFER),
        |g| (&mut g.report, triton_kbs_ipc::MAX_REPORT),
        |g| (&mut g.vcek, triton_kbs_ipc::MAX_VCEK_DER),
        |g| (&mut g.entry, triton_kbs_ipc::MAX_ENTRY),
        |g| (&mut g.approval, triton_kbs_ipc::MAX_APPROVAL),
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
    // A padded offer and a padded entry inside the bounds are not canonical.
    let mut peer = f.upgrade(&next);
    peer.request.entry.push(b' ');
    f.denied(&peer.request, "entry");
    let mut peer = f.same_build();
    peer.request.offer.push(b'\n');
    f.denied(&peer.request, "offer");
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
    // An approved upgrade meets the compiled floor and the policy of its entry too.
    let mut peer = f.upgrade(&f.next());
    let offer = peer.offer.report_data().unwrap();
    let next_fields = |fields| ReportFields {
        measurement: NEXT_MEASUREMENT,
        report_data: offer,
        ..fields
    };
    peer.request.report = testing::signed_report(&next_fields(ReportFields {
        committed_tcb: low,
        ..good.clone()
    }));
    f.denied(&peer.request, "committed TCB");
    let mut other_policy = f.next();
    other_policy.policy = GuestPolicy(0x20000);
    f.denied(&f.upgrade(&other_policy).request, "policy");
    // The VM runs another build than the entry names.
    let mut other_build = f.next();
    other_build.measurement = [0x23; 48];
    let mut peer = f.upgrade(&other_build);
    let offer = peer.offer.report_data().unwrap();
    peer.request.report = testing::signed_report(&ReportFields {
        measurement: NEXT_MEASUREMENT,
        report_data: offer,
        ..good.clone()
    });
    f.denied(&peer.request, "not in the allowlist");
    // The offer names another authority than this build, with no entry.
    let nonce = f.sender.nonce(f.start).unwrap();
    let id = &f.genesis.doc.genesis_id;
    let peer = f.peer_of(id, &nonce, RELEASE, &[0x44; 64], &good);
    f.denied(&peer.request, "another handoff authority");
    // An offer for the successor release with no entry.
    let peer = f.peer(NEXT, &good);
    f.denied(&peer.request, "this handoff goes to kbs-v1.2.3");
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
    f.denied(&peer.request, "this handoff goes to kbs-v1.3.0");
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
            hpke_pub,
            ..f.peer_for(&nonce, RELEASE, &ReportFields::default()).offer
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

#[test]
fn a_grant_without_a_report_changes_nothing() {
    let fails = Arc::new(FakeReports::new(ReportFields::default()));
    let f = fixture(Setup {
        reports: Some(fails.clone()),
        ..Setup::default()
    });
    let peer = f.same_build();
    // The report that the firmware gives now is of another guest policy.
    fails.fields.lock().unwrap().policy = 0xb0000;
    let slots = f.disk.slots();
    assert!(matches!(f.grant(&peer.request), Err(Refused::Failed(_))));
    assert_eq!(f.disk.slots(), slots);
    // The data did not move, so the writes can go on.
    f.sender.abort().unwrap();
    assert!(!f.services.frozen());
    assert_eq!(f.phase(), Phase::Serving);
}

#[test]
fn a_failed_slot_write_stops_the_sender() {
    let f = fixture(Setup::default());
    let peer = f.same_build();
    f.disk.inner.lock().unwrap().0.torn.set(true);
    assert!(matches!(f.grant(&peer.request), Err(Refused::Failed(_))));
    // The content of the disk is unknown, so no step goes on and the writes stay frozen.
    let stopped = |r: std::result::Result<(), Refused>| match r {
        Err(Refused::Failed(why)) => assert!(why.contains("must start again"), "{why}"),
        other => panic!("{other:?}"),
    };
    stopped(f.sender.abort());
    stopped(f.sender.status().map(drop));
    stopped(f.grant(&peer.request).map(drop));
    assert!(f.services.frozen());
    // The torn slot does not open, so the next boot holds the identity.
    let f = f.reboot();
    assert_eq!((f.phase(), f.disk.state().grants), (Phase::Serving, 0));
    assert!(!f.disk.dir.join(GRANT_FILE).exists());
}

#[test]
fn one_step_runs_at_a_time() {
    let f = fixture(Setup::default());
    let peer = f.same_build();
    let held = f.sender.stage.lock().unwrap();
    assert!(matches!(f.grant(&peer.request), Err(Refused::Busy)));
    assert!(matches!(f.sender.abort(), Err(Refused::Busy)));
    drop(held);
    // The busy answer came before the nonce check, so the nonce is still good.
    f.grant(&peer.request).unwrap();
}

#[test]
fn a_header_replayed_under_a_running_sender_gets_no_change() {
    let f = fixture(Setup::default());
    let before = f.disk.slots();
    let peer = f.same_build();
    let granted = f.grant(&peer.request).unwrap();
    // The host writes the authentic header from before the grant back under the instance.
    f.disk.put_slots(before);
    let report = accept_report(&granted, &ReportFields::default());
    match f.sender.settle(&report, testing::VCEK_DER) {
        Err(Refused::Failed(why)) => assert!(why.contains("this disk held"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(f.disk.slots(), before);
    // A boot from it is refused: the data area holds the floor.
    match f.disk.boot(RELEASE, Blank::Receive) {
        Err(Error::Rollback(why)) => assert!(why.contains("version 0"), "{why}"),
        other => panic!("{other:?}"),
    }
}

/// The acceptance report of the receiver that `granted` names, with `fields`.
fn accept_report(granted: &Granted, fields: &ReportFields) -> Vec<u8> {
    let record = Record::from_canonical_json(&granted.record).unwrap();
    testing::signed_report(&ReportFields {
        report_data: record.accept_report_data().unwrap(),
        ..fields.clone()
    })
}

#[test]
fn a_header_of_another_identity_under_a_running_sender_gets_no_grant() {
    let f = fixture(Setup::default());
    // Another identity on the same chip and build, at the same position.
    let other = fixture(Setup::default());
    assert_ne!(other.tmk, f.tmk);
    let peer = f.same_build();
    let swapped = other.disk.slots();
    f.disk.put_slots(swapped);
    match f.grant(&peer.request) {
        Err(Refused::Failed(why)) => assert!(why.contains("another identity"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(f.disk.slots(), swapped);
    assert_eq!(f.chain.grants.load(Ordering::SeqCst), 0);
}

#[test]
fn a_frozen_sender_gives_the_data_that_was_there() {
    let f = fixture(Setup::default());
    let plain: usize = f.disk.data().values().map(Vec::len).sum();
    let serving = f.sender.status().unwrap();
    assert!(serving.bytes > 2 * plain as u64);
    // No piece without a freeze, and none of another snapshot.
    assert!(f.sender.piece(&[0; 16], 0).is_err());
    let (snapshot, pieces) = f.pieces();
    assert!(f.services.frozen());
    let status = f.sender.status().unwrap();
    assert_eq!((status.phase, status.snapshot), (Phase::Frozen, snapshot));
    assert_eq!(status.bytes, serving.bytes);
    assert_eq!(pieces.len() as u64, status.pieces);
    // The same piece again is the same bytes, and nothing of the content is in the clear.
    assert_eq!(f.sender.piece(&snapshot, 1).unwrap(), pieces[1]);
    let stream = pieces.concat();
    assert!(!stream.windows(10).any(|w| w == b"secret one"));
    // A second freeze keeps the snapshot. An abort drops it for good.
    f.sender.freeze().unwrap();
    assert_eq!(f.sender.status().unwrap().snapshot, snapshot);
    f.sender.abort().unwrap();
    assert!(!f.services.frozen());
    assert!(f.sender.piece(&snapshot, 0).is_err());
    assert_ne!(f.pieces().0, snapshot);
}

#[test]
fn a_grant_needs_the_data_that_the_sender_gave() {
    let f = fixture(Setup::default());
    let first = f.same_build();
    // The offer names the data of a snapshot that an abort dropped.
    f.sender.abort().unwrap();
    f.denied(&first.request, "no data was sent");
    let first = f.same_build();
    f.sender.abort().unwrap();
    f.sender.freeze().unwrap();
    f.denied(&first.request, "does not hold the data");
    // Some pieces of the new snapshot never left.
    let snapshot = f.sender.status().unwrap().snapshot;
    let piece = f.sender.piece(&snapshot, 0).unwrap();
    let offer = Offer {
        data: hex::encode(Sha384::digest(&piece)),
        nonce: hex::encode(f.nonce()),
        ..first.offer
    };
    let request = offer_request(&offer, &ReportFields::default());
    f.denied(&request, "does not hold the data");
    f.grant(&f.same_build().request).unwrap();
}

#[test]
fn a_granted_sender_repeats_its_grant_to_the_same_receiver_alone() {
    let f = fixture(Setup::default());
    let peer = f.same_build();
    let granted = f.grant(&peer.request).unwrap();
    let slots = f.disk.slots();
    let again = |nonce: [u8; 32]| {
        let offer = Offer {
            nonce: hex::encode(nonce),
            ..peer.offer.clone()
        };
        offer_request(&offer, &ReportFields::default())
    };
    assert_eq!(f.grant(&again(f.nonce())).unwrap(), granted);
    // Another key, and other data under the same key.
    f.denied(&f.same_build().request, "another receiver");
    let offer = Offer {
        nonce: hex::encode(f.nonce()),
        data: "ab".repeat(48),
        ..peer.offer.clone()
    };
    let other = offer_request(&offer, &ReportFields::default());
    f.denied(&other, "another receiver");
    // The sender after a reboot does the same, and takes no write.
    let f = f.reboot();
    assert_eq!(f.phase(), Phase::Granted);
    assert_eq!(f.sender.status().unwrap().record, granted.record);
    assert!(f.services.frozen());
    assert!(matches!(f.sender.abort(), Err(Refused::Denied(_))));
    assert!(matches!(f.sender.freeze(), Err(Refused::Denied(_))));
    assert_eq!(f.grant(&again(f.nonce())).unwrap(), granted);
    assert_eq!(f.disk.slots(), slots);
    assert_eq!(f.disk.state().grants, 1);
}

/// The canonical void statement for `granted`, signed by `key`.
fn void_of(f: &Fixture, granted: &Granted, key: &SigningKey) -> (Vec<u8>, Vec<u8>) {
    let record = Record::from_canonical_json(&granted.record).unwrap();
    let doc = &f.genesis.doc;
    let void = Void::of(&record, &doc.genesis_id, &doc.series).unwrap();
    (void.canonical_json().unwrap(), sign_void(key, &void))
}

fn sign_void(key: &SigningKey, void: &Void) -> Vec<u8> {
    let signature: Signature = key.sign(&void.message().unwrap());
    signature.normalize_s().to_bytes().to_vec()
}

#[test]
fn a_signed_void_statement_ends_the_grant_that_it_names() {
    let f = fixture(Setup::default());
    let first = f.grant(&f.same_build().request).unwrap();
    let (statement, signature) = void_of(&f, &first, &f.approval);
    let denied = |f: &Fixture, statement: &[u8], signature: &[u8], why: &str| {
        let slots = f.disk.slots();
        match f.sender.void(statement, signature) {
            Err(Refused::Denied(got)) => assert!(got.contains(why), "{got:?} lacks {why:?}"),
            other => panic!("{other:?}, want {why:?}"),
        }
        assert_eq!(f.disk.slots(), slots);
        assert!(f.services.frozen());
    };
    // Another key, no signature, and a statement for another series or identity.
    let stranger = SigningKey::from_slice(&[0x29; 48]).unwrap();
    let (_, forged) = void_of(&f, &first, &stranger);
    denied(&f, &statement, &forged, "");
    denied(&f, &statement, &[], "");
    let record = Record::from_canonical_json(&first.record).unwrap();
    let id = &f.genesis.doc.genesis_id;
    for (id, series) in [(id.as_str(), "b"), (&"0f".repeat(16), "a")] {
        let void = Void::of(&record, id, series).unwrap();
        let signature = sign_void(&f.approval, &void);
        let json = void.canonical_json().unwrap();
        denied(&f, &json, &signature, "names another grant");
    }
    // The right one works, also after a reboot. The writes go on, and the count stays.
    let f = f.reboot();
    f.sender.void(&statement, &signature).unwrap();
    assert!(!f.services.frozen());
    assert_eq!(f.phase(), Phase::Serving);
    let state = f.disk.state();
    assert_eq!((state.grants, state.state_version), (1, 2));
    assert!(matches!(f.disk.contents().role, Role::Holding(_)));
    assert!(!f.disk.dir.join(GRANT_FILE).exists());
    assert!(matches!(
        f.sender.void(&statement, &signature),
        Err(Refused::Denied(_))
    ));
    // The next grant has another count, and the old statement does not fit it.
    let f = f.reboot();
    let second = f.grant(&f.same_build().request).unwrap();
    denied(&f, &statement, &signature, "names another grant");
    let (statement, signature) = void_of(&f, &second, &f.approval);
    f.sender.void(&statement, &signature).unwrap();
}

#[test]
fn an_accepted_grant_has_no_void() {
    let f = fixture(Setup::default());
    let granted = f.grant(&f.same_build().request).unwrap();
    let (statement, signature) = void_of(&f, &granted, &f.approval);
    let settle = |report: &[u8]| f.sender.settle(report, testing::VCEK_DER);
    // A report of another build, and one over the grant in place of the acceptance.
    let other = ReportFields {
        measurement: NEXT_MEASUREMENT,
        ..ReportFields::default()
    };
    for bad in [accept_report(&granted, &other), granted.report.clone()] {
        assert!(matches!(settle(&bad), Err(Refused::Denied(_))));
        assert_eq!(f.phase(), Phase::Granted);
    }
    let good = accept_report(&granted, &ReportFields::default());
    settle(&good).unwrap();
    // Again is no error and no write.
    let slots = f.disk.slots();
    settle(&good).unwrap();
    let refused = |f: &Fixture| {
        assert_eq!(f.phase(), Phase::Accepted);
        match f.sender.void(&statement, &signature) {
            Err(Refused::Denied(why)) => assert!(why.contains("receiver holds"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert!(f.services.frozen());
        assert_eq!(f.disk.slots(), slots);
    };
    refused(&f);
    refused(&f.reboot());
}

#[test]
fn a_build_without_an_approval_key_voids_nothing() {
    let f = fixture(Setup {
        pipeline_only: true,
        ..Setup::default()
    });
    let granted = f.grant(&f.same_build().request).unwrap();
    let (statement, signature) = void_of(&f, &granted, &f.approval);
    match f.sender.void(&statement, &signature) {
        Err(Refused::Denied(why)) => assert!(why.contains("no approval key"), "{why}"),
        other => panic!("{other:?}"),
    }
}

/// Runs `step` on a new sender in `stage` and stops it after each of its writes. `check` sees the
/// VM after the reboot, and whether the step had reported success.
fn stopped_at_each_write(
    prepare: impl Fn() -> Fixture,
    step: impl Fn(&Fixture) -> bool,
    check: impl Fn(&Fixture, bool),
) {
    for writes in 0.. {
        let f = prepare();
        let run = {
            let _off = PowerLoss::after(writes);
            step(&f)
        };
        check(&f.reboot(), run);
        if run {
            assert!(writes > 2, "the step has {writes} writes");
            return;
        }
    }
}

/// This thread loses power after some writes, until the value drops.
struct PowerLoss;

impl PowerLoss {
    fn after(writes: u32) -> Self {
        boot::WRITES_LEFT.set(Some(writes));
        Self
    }
}

impl Drop for PowerLoss {
    fn drop(&mut self) {
        boot::WRITES_LEFT.set(None);
    }
}

#[test]
fn a_sender_that_stops_at_any_write_of_a_grant_is_whole() {
    let requests = std::cell::RefCell::new(None);
    stopped_at_each_write(
        || {
            let f = fixture(Setup::default());
            *requests.borrow_mut() = Some((f.same_build(), f.disk.data()));
            f
        },
        |f| {
            f.grant(&requests.borrow().as_ref().unwrap().0.request)
                .is_ok()
        },
        |f, given| {
            let requests = requests.borrow();
            let (peer, data) = requests.as_ref().unwrap();
            assert_eq!(f.disk.data(), *data);
            match f.phase() {
                // No grant left, and the identity is where it was.
                Phase::Serving => {
                    assert!(!given && !f.services.frozen());
                    assert!(!f.disk.dir.join(GRANT_FILE).exists());
                    f.grant(&f.same_build().request).unwrap();
                }
                Phase::Granted => {
                    assert!(f.services.frozen());
                    let offer = Offer {
                        nonce: hex::encode(f.nonce()),
                        ..peer.offer.clone()
                    };
                    let request = offer_request(&offer, &ReportFields::default());
                    let state = f.accept(peer, &f.grant(&request).unwrap()).unwrap();
                    assert_eq!((*state.tmk, state.grants), (f.tmk, 1));
                }
                other => panic!("{other:?}"),
            }
        },
    );
}

#[test]
fn a_sender_that_stops_at_any_write_of_a_void_or_a_settle_is_whole() {
    let given = std::cell::RefCell::new(None);
    let prepare = || {
        let f = fixture(Setup::default());
        *given.borrow_mut() = Some(f.grant(&f.same_build().request).unwrap());
        f
    };
    let void = |f: &Fixture| {
        let (statement, signature) = void_of(f, given.borrow().as_ref().unwrap(), &f.approval);
        f.sender.void(&statement, &signature).is_ok()
    };
    stopped_at_each_write(prepare, void, |f, done| match f.phase() {
        Phase::Granted => assert!(!done && f.services.frozen() && void(f)),
        Phase::Serving => {
            assert!(!f.services.frozen());
            f.grant(&f.same_build().request).unwrap();
        }
        other => panic!("{other:?}"),
    });
    let settle = |f: &Fixture| {
        let report = accept_report(given.borrow().as_ref().unwrap(), &ReportFields::default());
        f.sender.settle(&report, testing::VCEK_DER).is_ok()
    };
    stopped_at_each_write(prepare, settle, |f, done| {
        assert!(!done || f.phase() == Phase::Accepted);
        assert!(f.services.frozen() && settle(f));
        assert_eq!(f.phase(), Phase::Accepted);
    });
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
    let limits = Limits::default();
    let context = Context::new(issuer, reports, roots(), b"{}".to_vec(), limits);
    let mut session = Session::new(Arc::new(context.with_handoff(f.sender.clone())));
    let leaf = crate::ratls::random_key().unwrap().public_key();
    let public_key = p384::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&leaf, false)
        .as_bytes()
        .try_into()
        .unwrap();
    assert!(matches!(
        ask(&mut session, &Request::IssueLeaf { public_key }),
        Response::Leaf { .. }
    ));
    session
}

fn ask(
    session: &mut crate::front::Session,
    request: &triton_kbs_ipc::Request,
) -> triton_kbs_ipc::Response {
    let step = session.handle(&request.encode(5), Instant::now());
    assert_eq!(step.close, None);
    triton_kbs_ipc::Response::decode(&step.answer).unwrap().1
}

fn evidence(session: &mut crate::front::Session) -> triton_kbs_ipc::Response {
    ask(
        session,
        &triton_kbs_ipc::Request::Evidence { nonce: [3; 32] },
    )
}

#[test]
fn a_sealed_change_spends_every_leaf_that_names_the_old_version() {
    use triton_kbs_ipc::{Refusal, Request, Response};

    let f = fixture(Setup::default());
    let (mut own, mut other) = (
        session_on(&f, f.reports.clone()),
        session_on(&f, f.reports.clone()),
    );
    // Steps that seal nothing, and a refused grant, leave the leaves in use.
    assert_eq!(ask(&mut own, &Request::Freeze), Response::Done);
    let Response::HandoffNonce { nonce } = ask(&mut own, &Request::HandoffNonce) else {
        panic!("no nonce");
    };
    let fields = ReportFields::default();
    let stray = f.peer_for(&[9; 32], RELEASE, &fields).request;
    assert_eq!(
        ask(&mut own, &Request::Grant(Box::new(stray))),
        Response::Refused(Refusal::Denied)
    );
    assert!(matches!(evidence(&mut own), Response::Evidence { .. }));
    assert!(matches!(evidence(&mut other), Response::Evidence { .. }));
    let peer = f.peer_for(&nonce, RELEASE, &fields);
    let Response::Grant {
        record,
        report,
        vcek,
        sealed,
    } = ask(&mut own, &Request::Grant(Box::new(peer.request.clone())))
    else {
        panic!("no grant");
    };
    let granted = Granted {
        record,
        report,
        vcek,
        sealed,
    };
    assert_eq!(*f.accept(&peer, &granted).unwrap().tmk, f.tmk);
    let spent = Response::Refused(Refusal::Spent);
    assert_eq!(evidence(&mut own), spent);
    assert_eq!(evidence(&mut other), spent);
    // So does a settle, for a leaf from after the grant.
    let mut own = session_on(&f, f.reports.clone());
    assert!(matches!(evidence(&mut own), Response::Evidence { .. }));
    let settle = Request::Settle {
        report: accept_report(&granted, &fields),
        vcek: testing::VCEK_DER.to_vec(),
    };
    assert_eq!(ask(&mut own, &settle), Response::Done);
    assert_eq!(evidence(&mut own), spent);
    // A sender takes no step of a receiver.
    let offer = Request::Offer {
        genesis_id: [0; 16],
        nonce: [0; 32],
    };
    assert_eq!(
        ask(&mut own, &offer),
        Response::Refused(Refusal::Unsupported)
    );
}

/// Reports that raise the state version while armed, as a grant on another channel would.
struct Racing {
    inner: FakeReports,
    chain: Arc<Chain>,
    armed: AtomicBool,
}

impl ReportSource for Racing {
    fn report(&self, report_data: &[u8; 64]) -> Result<crate::snp::Evidence> {
        if self.armed.swap(false, Ordering::SeqCst) {
            self.chain.version.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.report(report_data)
    }
}

#[test]
fn a_change_during_the_evidence_report_spends_the_leaf() {
    use triton_kbs_ipc::{Refusal, Response};

    let f = fixture(Setup::default());
    let racing = Arc::new(Racing {
        inner: FakeReports::new(ReportFields::default()),
        chain: f.chain.clone(),
        armed: false.into(),
    });
    let mut session = session_on(&f, racing.clone());
    assert!(matches!(evidence(&mut session), Response::Evidence { .. }));
    // The version rises after the check and before the report returns. The report is dropped.
    racing.armed.store(true, Ordering::SeqCst);
    assert_eq!(evidence(&mut session), Response::Refused(Refusal::Spent));
    assert_eq!(evidence(&mut session), Response::Refused(Refusal::Spent));
}
