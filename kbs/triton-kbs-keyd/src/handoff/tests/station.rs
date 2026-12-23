//! The receiver of a VM in receive mode against the sender, and the adopting boot.

use triton_attest::Report;
use triton_attest::handoff::chain::{Chain as Records, Link};
use triton_attest::release::Measurements;
use triton_kbs_ipc::Accept;

use super::super::adopt::{self, Adopt};
use super::super::receive::{Accepted, Station};
use super::*;

const CHIP_SECRET: [u8; 32] = [0x5a; 32];

/// A VM in receive mode whose reports carry `fields`, with the sender's authority.
fn station_with(f: &Fixture, release: &str, fields: &ReportFields, build: Build) -> Station {
    let reports = Arc::new(FakeReports::new(fields.clone()));
    let identity = Identity::from_report(&reports.report(&[0; 64]).unwrap().report).unwrap();
    let psp = Arc::new(FakePsp::new(CHIP_SECRET, &identity));
    let build = Build {
        release: release.to_owned(),
        descriptor: f.sender.build.descriptor.clone(),
        ..build
    };
    let roots = testing::roots().and(testing::turin::roots());
    Station::start(build, psp, reports, roots).unwrap()
}

fn plain() -> Build {
    Build {
        release: String::new(),
        descriptor: authority::descriptor_with(None),
        floors: vec![(Product::Milan, ZERO_TCB)],
        predecessors: Vec::new(),
    }
}

fn station(f: &Fixture) -> Station {
    station_with(f, RELEASE, &ReportFields::default(), plain())
}

fn genesis_id(f: &Fixture) -> [u8; 16] {
    let mut id = [0u8; 16];
    hex::decode_to_slice(&f.genesis.doc.genesis_id, &mut id).unwrap();
    id
}

/// The station's offer for a new nonce of the sender, as a grant request.
fn request(f: &Fixture, station: &Station) -> Grant {
    f.ticks.set(f.ticks.get() + 2);
    let nonce = f
        .sender
        .nonce(f.start + Duration::from_secs(f.ticks.get()))
        .unwrap();
    let offered = station
        .offer(&genesis_id(f), &nonce, Instant::now())
        .unwrap();
    Grant {
        offer: offered.offer,
        report: offered.report,
        vcek: offered.vcek,
        ..Grant::default()
    }
}

fn accept_of(f: &Fixture, granted: &Granted) -> Accept {
    Accept {
        record: granted.record.clone(),
        report: granted.report.clone(),
        vcek: granted.vcek.clone(),
        sealed: granted.sealed.clone(),
        genesis: f.genesis.to_json().unwrap(),
        entry: Vec::new(),
    }
}

fn not_accepted(station: &Station, accept: &Accept, why: &str) {
    match station.accept(accept) {
        Err(Refused::Denied(got)) => assert!(got.contains(why), "{got:?} lacks {why:?}"),
        other => panic!("{other:?}, want a denial with {why:?}"),
    }
    assert!(!station.accepted());
}

/// The adoption file for one accepted grant.
fn adoption(granted: &Granted, accepted: &Accepted, request: &Grant) -> Adopt {
    let link = Link {
        accept_report: accepted.report.clone(),
        accept_vcek: accepted.vcek.clone(),
        approval: request.approval.clone(),
        entry: request.entry.clone(),
        record: granted.record.clone(),
        report: granted.report.clone(),
        vcek: granted.vcek.clone(),
    };
    // The file round-trips through its bytes, as the host passes it.
    Adopt::parse(&Adopt::encode(&accepted.seal, &link).unwrap()).unwrap()
}

/// The chain of generation 1: the record of `adopt` after genesis.
fn whole(f: &Fixture, adopt: &Adopt) -> Records {
    Records {
        genesis: f.genesis.hash().unwrap(),
        records: vec![adopt.link.clone()],
    }
}

/// The approvers that the adopting boot of these tests knows: the sender's descriptor.
fn approvers(f: &Fixture) -> adopt::Approvers {
    adopt::Approvers {
        genesis: f.genesis.doc.handoff_authority.clone(),
        known: vec![f.sender.build.descriptor.clone()],
    }
}

/// One same-build handoff: the grant, the acceptance and the adoption file.
fn moved(f: &Fixture) -> (Granted, Accepted, Adopt) {
    let station = station(f);
    let request = request(f, &station);
    let granted = f.grant(&request).unwrap();
    let accepted = station.accept(&accept_of(f, &granted)).unwrap();
    assert!(station.accepted());
    let adopt = adoption(&granted, &accepted, &request);
    (granted, accepted, adopt)
}

fn adopt_on(f: &Fixture, me: &Identity, release: &str, adopt: &Adopt) -> Result<boot::Booted> {
    adopt_as(f, me, release, adopt, None)
}

/// [`adopt_on`] with the series label that the host passes to the adopting boot.
fn adopt_as(
    f: &Fixture,
    me: &Identity,
    release: &str,
    adopt: &Adopt,
    series: Option<&str>,
) -> Result<boot::Booted> {
    adopt_with(f, CHIP_SECRET, me, release, adopt, series)
}

/// [`adopt_as`] on the chip with `secret`.
fn adopt_with(
    f: &Fixture,
    secret: [u8; 32],
    me: &Identity,
    release: &str,
    adopt: &Adopt,
    series: Option<&str>,
) -> Result<boot::Booted> {
    let inner = f.disk.inner.lock().unwrap();
    let psp = FakePsp::new(secret, me);
    let header = boot::read_header(&inner.0)?;
    boot::start_adopting(
        &inner.0,
        &header,
        &psp,
        me,
        release,
        &ZERO_TCB,
        adopt,
        &testing::roots(),
        &approvers(f).known,
        series,
    )
}

/// The chip of another host.
const OTHER_SECRET: [u8; 32] = [0x6b; 32];

/// The whole boot with the file: the adoption, then the chain that the instance serves.
fn boots(f: &Fixture, secret: [u8; 32], adopt: &Adopt) -> Result<(State, Records)> {
    let state = adopt_with(f, secret, &f.disk.me, RELEASE, adopt, None)?.state;
    let genesis = f.genesis.hash().unwrap();
    let (roots, approvers) = (testing::roots(), approvers(f));
    let offered = Some(&adopt.link);
    let chain = adopt::load_chain(&f.dir, &genesis, &state, offered, &roots, &approvers)?;
    Ok((state, chain))
}

/// Everything on the disk: both header slots and every file of the data area.
type Image = (
    [[u8; crate::header::SECTOR]; 2],
    std::collections::BTreeMap<std::ffi::OsString, Vec<u8>>,
);

fn image(f: &Fixture) -> Image {
    let files = std::fs::read_dir(&f.dir).unwrap().map(|entry| {
        let entry = entry.unwrap();
        (entry.file_name(), std::fs::read(entry.path()).unwrap())
    });
    let slots = *f.disk.inner.lock().unwrap().0.slots.borrow();
    (slots, files.collect())
}

fn restore(f: &Fixture, (slots, files): &Image) {
    for entry in std::fs::read_dir(&f.dir).unwrap() {
        std::fs::remove_file(entry.unwrap().path()).unwrap();
    }
    for (name, data) in files {
        std::fs::write(f.dir.join(name), data).unwrap();
    }
    *f.disk.inner.lock().unwrap().0.slots.borrow_mut() = *slots;
}

/// One more same-build handoff from the instance on the disk, to the chip with `secret`.
fn next_move(f: &mut Fixture, secret: [u8; 32]) -> Adopt {
    let chain = Arc::new(Chain::of(
        &f.disk.read().unwrap(),
        &f.genesis.hash().unwrap(),
    ));
    f.sender = Arc::new(Sender::new(
        f.sender.build.clone(),
        f.sender.me.clone(),
        f.disk.clone(),
        f.sender.reports.clone(),
        testing::roots(),
        chain.clone(),
    ));
    f.chain = chain;
    let build = Build {
        release: RELEASE.into(),
        descriptor: f.sender.build.descriptor.clone(),
        ..plain()
    };
    let psp = Arc::new(FakePsp::new(secret, &f.disk.me));
    let station = Station::start(build, psp, f.sender.reports.clone(), testing::roots()).unwrap();
    let request = request(f, &station);
    let granted = f.sender.grant(&request, f.start).unwrap();
    let accepted = station.accept(&accept_of(f, &granted)).unwrap();
    adoption(&granted, &accepted, &request)
}

/// A disk at generation 1 whose sender granted generation 2 to the chip with `secret`.
fn at_generation_one(secret: [u8; 32]) -> (Fixture, Adopt) {
    let mut f = fixture(Setup::default());
    let first = next_move(&mut f, CHIP_SECRET);
    boots(&f, CHIP_SECRET, &first).unwrap();
    let second = next_move(&mut f, secret);
    (f, second)
}

#[test]
fn the_file_stays_one_record_long_and_the_disk_brings_the_rest() {
    let (f, second) = at_generation_one(OTHER_SECRET);
    let (state, chain) = boots(&f, OTHER_SECRET, &second).unwrap();
    assert_eq!((state.generation, state.grants), (2, 2));
    assert_eq!(chain.records.len(), 2);
    assert_eq!(chain.records[1], second.link);
    assert_eq!(chain.head().unwrap(), state.chain_head);
    // The same file again changes nothing.
    let before = image(&f);
    assert_eq!(boots(&f, OTHER_SECRET, &second).unwrap().1, chain);
    assert_eq!(image(&f), before);
}

#[test]
fn a_disk_whose_chain_does_not_lead_to_the_file_is_refused() {
    let (mut f, second) = at_generation_one(CHIP_SECRET);
    let good = image(&f);
    let genesis = f.genesis.hash().unwrap();
    let stored = Records::from_json(&good.1[std::ffi::OsStr::new(adopt::CHAIN_FILE)]).unwrap();
    // The disk after generation 3, and another first record of the same genesis.
    boots(&f, CHIP_SECRET, &second).unwrap();
    let third = next_move(&mut f, CHIP_SECRET);
    let newer = boots(&f, CHIP_SECRET, &third).unwrap().1;
    let mut record = stored.records[0].record().unwrap();
    record.grants += 1;
    let fork = resign(&record);
    let mut other_proofs = newer.prefix(2).unwrap();
    other_proofs.records[1].accept_report = other_proofs.records[1].report.clone();
    let mut damaged = stored.clone();
    damaged.records[0].report = damaged.records[0].accept_report.clone();
    let of = |genesis, records| Records { genesis, records };
    let cases = [
        (None, "no usable chain"),
        (Some(b"{".to_vec()), "no usable chain"),
        (
            Some(of([3; 64], Vec::new()).to_json().unwrap()),
            "another genesis",
        ),
        (
            Some(of(genesis, Vec::new()).to_json().unwrap()),
            "the data disk is at generation 0",
        ),
        (
            Some(of(genesis, vec![fork]).to_json().unwrap()),
            "follows another record",
        ),
        (Some(newer.to_json().unwrap()), "newer than generation 2"),
        (
            Some(other_proofs.to_json().unwrap()),
            "another record for generation 2",
        ),
        (Some(damaged.to_json().unwrap()), "does not bind the record"),
    ];
    for (chain, why) in cases {
        restore(&f, &good);
        let path = f.dir.join(adopt::CHAIN_FILE);
        match chain {
            None => std::fs::remove_file(&path).unwrap(),
            Some(chain) => std::fs::write(&path, chain).unwrap(),
        }
        let before = image(&f);
        let err = boots(&f, CHIP_SECRET, &second).unwrap_err().to_string();
        assert!(err.contains(why), "{why}: {err}");
        assert_eq!(image(&f), before, "{why}");
    }
    // The identical record on the disk is the one that the file brings.
    restore(&f, &good);
    let whole = newer.prefix(2).unwrap();
    std::fs::write(f.dir.join(adopt::CHAIN_FILE), whole.to_json().unwrap()).unwrap();
    assert_eq!(boots(&f, CHIP_SECRET, &second).unwrap().1, whole);
}

#[test]
fn a_header_past_the_file_or_with_another_record_is_refused() {
    let (mut f, second) = at_generation_one(CHIP_SECRET);
    let good = image(&f);
    // Another grant for the same generation.
    let other = next_move(&mut f, CHIP_SECRET);
    boots(&f, CHIP_SECRET, &other).unwrap();
    let before = image(&f);
    let err = boots(&f, CHIP_SECRET, &second).unwrap_err().to_string();
    assert!(err.contains("another generation 2"), "{err}");
    assert_eq!(image(&f), before);
    // A file of an earlier handoff.
    restore(&f, &good);
    boots(&f, CHIP_SECRET, &second).unwrap();
    let third = next_move(&mut f, CHIP_SECRET);
    boots(&f, CHIP_SECRET, &third).unwrap();
    let before = image(&f);
    let err = boots(&f, CHIP_SECRET, &second).unwrap_err().to_string();
    assert!(err.contains("start without the file"), "{err}");
    assert_eq!(image(&f), before);
}

#[test]
fn a_damaged_seal_never_starts_the_old_generation() {
    // On the sender's own chip its slot opens. On a copy for another host none does.
    for secret in [CHIP_SECRET, OTHER_SECRET] {
        let (f, mut second) = at_generation_one(secret);
        let before = image(&f);
        let last = second.seal.len() - 1;
        second.seal[last] ^= 1;
        let opens = f.disk.inner.lock().unwrap().0.opens.borrow().len();
        let err = boots(&f, secret, &second).unwrap_err().to_string();
        assert!(err.contains("the adoption file is damaged"), "{err}");
        assert_eq!(image(&f), before);
        assert_eq!(f.disk.inner.lock().unwrap().0.opens.borrow().len(), opens);
    }
}

#[test]
fn an_adoption_that_stops_after_any_write_continues_with_the_same_file() {
    for secret in [CHIP_SECRET, OTHER_SECRET] {
        let (f, second) = at_generation_one(secret);
        let good = image(&f);
        let mut stops = 0;
        let mut slot_without_chain = false;
        loop {
            restore(&f, &good);
            boot::WRITES_LEFT.set(Some(stops));
            let stopped = boots(&f, secret, &second);
            boot::WRITES_LEFT.set(None);
            if stopped.is_ok() {
                break;
            }
            let now = image(&f);
            let chain = std::ffi::OsStr::new(adopt::CHAIN_FILE);
            slot_without_chain |= now.0 != good.0 && now.1[chain] == good.1[chain];
            let (state, chain) = boots(&f, secret, &second).unwrap();
            assert_eq!((state.generation, chain.records.len()), (2, 2), "{stops}");
            assert_eq!(chain.head().unwrap(), state.chain_head, "{stops}");
            // The next boot needs no file.
            let genesis = f.genesis.hash().unwrap();
            let (roots, approvers) = (testing::roots(), approvers(&f));
            let alone = adopt::load_chain(&f.dir, &genesis, &state, None, &roots, &approvers);
            assert_eq!(alone.unwrap(), chain, "{stops}");
            stops += 1;
        }
        // Two writes for each of three files, and the slot.
        assert_eq!(stops, 7);
        assert!(slot_without_chain);
    }
}

#[test]
fn a_slot_whose_chain_is_lost_serves_only_the_chain_of_its_head() {
    let (f, second) = at_generation_one(CHIP_SECRET);
    let parent = std::fs::read(f.dir.join(adopt::CHAIN_FILE)).unwrap();
    let (_, whole) = boots(&f, CHIP_SECRET, &second).unwrap();
    // The slot is durable, and the disk has the chain before it alone.
    let path = f.dir.join(adopt::CHAIN_FILE);
    std::fs::write(&path, &parent).unwrap();
    assert_eq!(boots(&f, CHIP_SECRET, &second).unwrap().1, whole);
    assert_eq!(std::fs::read(&path).unwrap(), whole.to_json().unwrap());
    // A chain that does not lead to the sealed head stops the boot.
    let mut record = whole.records[0].record().unwrap();
    record.grants += 1;
    let fork = Records {
        genesis: whole.genesis,
        records: vec![resign(&record)],
    };
    std::fs::write(&path, fork.to_json().unwrap()).unwrap();
    let err = boots(&f, CHIP_SECRET, &second).unwrap_err().to_string();
    assert!(err.contains("follows another record"), "{err}");
}

/// A receiver holds no series until it adopts one, and then it presents the series of the
/// adopted genesis record. No host label gives it the name of another series.
#[test]
fn a_receiver_presents_the_series_that_it_adopted_alone() {
    use triton_attest::check_server_name;
    use triton_attest::series::HOST_TEMPLATE;

    let f = fixture(Setup::default());
    assert_eq!(f.genesis.doc.series, "a");
    let leaf_key = crate::ratls::random_key().unwrap().public_key();

    // In receive mode the leaf names no series.
    let waiting = ServerNames::for_receive(HOST_TEMPLATE).unwrap();
    let tls = crate::ratls::Unattested::new(&waiting).unwrap();
    let (leaf, _) = tls.issue(&leaf_key).unwrap();
    check_server_name(&leaf, "kbs-receive-mode.ontriton.io").unwrap();
    for series in ["kbs-a.ontriton.io", "kbs-b.ontriton.io", "kbs.ontriton.io"] {
        assert!(check_server_name(&leaf, series).is_err(), "{series}");
    }

    // A station that the host started for series b refuses the key of series a.
    let other = fixture(Setup::default());
    let guarded = station(&other).for_series(Some("b".into()));
    let granted = other.grant(&request(&other, &guarded)).unwrap();
    not_accepted(
        &guarded,
        &accept_of(&other, &granted),
        "the host passed series b",
    );

    // A host label for series b stops the adopting boot before it writes a slot or a chain.
    let (_, _, adopt) = moved(&f);
    let me = f.disk.me.clone();
    let err = adopt_as(&f, &me, RELEASE, &adopt, Some("b")).unwrap_err();
    assert!(matches!(err, Error::Series(_)), "{err}");
    assert_eq!(f.disk.state().generation, 0);
    assert!(!f.dir.join(adopt::STAGED_CHAIN_FILE).exists());

    // The adopting boot names its leaf from the genesis record on the disk: series a.
    let booted = adopt_as(&f, &me, RELEASE, &adopt, Some("a")).unwrap();
    assert_eq!(booted.origin, boot::Origin::Adopted);
    let record = boot::load_genesis_record(&f.dir, &booted.state.tmk).unwrap();
    assert_eq!(record.hash().unwrap(), f.genesis.hash().unwrap());
    boot::check_series(&record.doc, Some("b")).unwrap_err();
    let names = ServerNames::for_series(HOST_TEMPLATE, &record.doc.series).unwrap();
    let keys = crate::keys::DerivedKeys::derive(&booted.state.tmk, 0);
    let issuer = Issuer::new(&keys, 0, &record.hash().unwrap(), RELEASE, &names).unwrap();
    let reports = FakeReports::new(ReportFields::default());
    let leaf = issuer
        .issue(&leaf_key, &reports, &testing::roots())
        .unwrap()
        .leaf_der;
    check_server_name(&leaf, "kbs-a.ontriton.io").unwrap();
    for other in [
        "kbs-b.ontriton.io",
        "kbs.ontriton.io",
        "kbs-receive-mode.ontriton.io",
    ] {
        assert!(check_server_name(&leaf, other).is_err(), "{other}");
    }
}

#[test]
fn a_receiver_takes_the_identity_and_adopts_it_on_the_disk() {
    let f = fixture(Setup::default());
    let (granted, _, adopt) = moved(&f);
    let record = Record::from_canonical_json(&granted.record).unwrap();
    assert_eq!((record.generation, record.grants), (1, 1));

    let me = f.disk.me.clone();
    let booted = adopt_on(&f, &me, RELEASE, &adopt).unwrap();
    assert_eq!(booted.origin, boot::Origin::Adopted);
    assert_eq!((booted.state.generation, booted.state.grants), (1, 1));
    assert_eq!(booted.state.chain_head, record.hash().unwrap());
    assert_eq!(*booted.state.tmk, f.tmk);
    // Genesis wrote slot A, the grant slot B. The adoption goes to the slot that is not open.
    assert_eq!((booted.slot, booted.generation), (Slot::A, 3));

    // The next boot needs no file: the slot and the stored chain carry the generation.
    let state = f.disk.state();
    assert_eq!((state.generation, state.grants), (1, 1));
    let genesis_hash = f.genesis.hash().unwrap();
    let chain = adopt::load_chain(
        &f.dir,
        &genesis_hash,
        &state,
        None,
        &testing::roots(),
        &approvers(&f),
    )
    .unwrap();
    assert_eq!(chain.records.len(), 1);
    assert_eq!(chain.head().unwrap(), state.chain_head);
    let floor = boot::read_floor(&f.dir, &me).unwrap().unwrap();
    assert_eq!((floor.generation, floor.grants), (1, 1));
    boot::check_authority(&f.genesis.doc, state.generation).unwrap();

    // The same file again changes nothing.
    let again = adopt_on(&f, &me, RELEASE, &adopt).unwrap();
    assert_eq!(again.origin, boot::Origin::Unsealed { resealed: false });
    assert_eq!(again.state.generation, 1);
}

#[test]
fn a_successor_build_takes_the_identity_with_an_entry() {
    let f = fixture(Setup::default());
    let successor = f.next();
    let fields = ReportFields {
        measurement: NEXT_MEASUREMENT,
        ..ReportFields::default()
    };
    let build = |predecessors| Build {
        predecessors,
        ..plain()
    };
    let old = ReportFields::default().measurement;
    let upgrade = |station: &Station| Grant {
        entry: successor.canonical_json().unwrap(),
        approval: sign(&f.approval, &successor),
        ..request(&f, station)
    };

    // A build that does not list the sender as a predecessor refuses it.
    let stranger = station_with(&f, NEXT, &fields, build(Vec::new()));
    let request = upgrade(&stranger);
    let granted = f.grant(&request).unwrap();
    let accept = Accept {
        entry: request.entry.clone(),
        ..accept_of(&f, &granted)
    };
    not_accepted(&stranger, &accept, "no predecessor");

    let station = station_with(&f, NEXT, &fields, build(vec![old]));
    f.sender.live.lock().unwrap().last_grant = None;
    let request = upgrade(&station);
    let granted = f.grant(&request).unwrap();
    let good = Accept {
        entry: request.entry.clone(),
        ..accept_of(&f, &granted)
    };
    // The entry is the one that the record names, for this build.
    not_accepted(&station, &accept_of(&f, &granted), "successor entry");
    let other = super::successor(&f, NEXT, [0x33; 48]);
    let wrong = Accept {
        entry: other.canonical_json().unwrap(),
        ..good.clone()
    };
    not_accepted(&station, &wrong, "another entry");
    let accepted = station.accept(&good).unwrap();

    let me = Identity {
        measurement: NEXT_MEASUREMENT,
        ..f.disk.me.clone()
    };
    // The adopting boot stores and serves the chain, so it checks the approval of the entry
    // first. A chain with another approval writes no slot and no chain.
    let writes = f.disk.writes();
    let stranger = SigningKey::from_slice(&[0x29; 48]).unwrap();
    for (approval, why) in [
        (sign(&stranger, &successor), "does not verify"),
        (sign(&f.approval, &other), "does not verify"),
        (vec![0; 96], "the approval signature"),
        (Vec::new(), "96 bytes"),
    ] {
        let forged = Grant {
            approval,
            ..request.clone()
        };
        let adopt = adoption(&granted, &accepted, &forged);
        let err = adopt_on(&f, &me, NEXT, &adopt).unwrap_err().to_string();
        assert!(err.contains("record 0") && err.contains(why), "{err}");
        assert_eq!(f.disk.writes(), writes);
        assert!(!f.dir.join(adopt::STAGED_CHAIN_FILE).exists());
        assert!(!f.dir.join(adopt::CHAIN_FILE).exists());
    }
    let adopt = adoption(&granted, &accepted, &request);
    let booted = adopt_on(&f, &me, NEXT, &adopt).unwrap();
    assert_eq!(booted.origin, boot::Origin::Adopted);
    assert_eq!((booted.state.generation, booted.state.grants), (1, 2));
    // A later boot checks the stored chain the same way. A build that does not know the
    // sender's authority has no chain to serve.
    let genesis_hash = f.genesis.hash().unwrap();
    let load = |known: Vec<Descriptor>| {
        let approvers = adopt::Approvers {
            known,
            ..approvers(&f)
        };
        adopt::load_chain(
            &f.dir,
            &genesis_hash,
            &booted.state,
            None,
            &testing::roots(),
            &approvers,
        )
    };
    assert_eq!(load(approvers(&f).known).unwrap(), whole(&f, &adopt));
    for known in [Vec::new(), vec![authority::descriptor_with(None)]] {
        let err = load(known).unwrap_err().to_string();
        assert!(err.contains("unknown to this build"), "{err}");
    }
    // The sender's slots do not open under the new build. Its older slot goes, its newer stays.
    assert_eq!(booted.slot, Slot::B);
    assert_eq!(f.disk.state().grants, 2);
    assert_eq!(f.disk.state().generation, 0);
}

/// The test chips are of two CPU generations. The same build moves between them on its
/// MEASUREMENT alone, and a client walks the chain.
#[test]
fn the_same_build_moves_to_another_cpu_generation_without_an_entry() {
    let f = fixture(Setup::default());
    let own = ReportFields::default().measurement;
    let reports = Arc::new(TurinReports(own));
    let identity = Identity::from_report(&reports.report(&[0; 64]).unwrap().report).unwrap();
    let build = Build {
        release: RELEASE.into(),
        descriptor: f.sender.build.descriptor.clone(),
        floors: vec![(Product::Milan, ZERO_TCB), (Product::Turin, TURIN_ZERO_TCB)],
        ..plain()
    };
    let roots = testing::roots().and(testing::turin::roots());
    let psp = Arc::new(FakePsp::new(CHIP_SECRET, &identity));
    let station = Station::start(build, psp, reports, roots).unwrap();
    let request = request(&f, &station);
    let granted = f.grant(&request).unwrap();
    let accepted = station.accept(&accept_of(&f, &granted)).unwrap();
    let adopt = adoption(&granted, &accepted, &request);
    let end = walk_end(&f, &whole(&f, &adopt), &[], None).unwrap();
    assert_eq!(end.chip_id, hex::encode(testing::turin::chip_id()));
    assert_eq!(end.measurement, hex::encode(own));
    assert!(!end.steps[0].upgrade);
}

/// Reports of a VM with this MEASUREMENT on the Turin test chip.
struct TurinReports([u8; 48]);

impl ReportSource for TurinReports {
    fn report(&self, report_data: &[u8; 64]) -> Result<crate::snp::Evidence> {
        Ok(crate::snp::Evidence {
            report: testing::turin::signed_report(&ReportFields {
                measurement: self.0,
                report_data: *report_data,
                ..testing::turin::fields()
            }),
            vcek: testing::turin::VCEK_DER.to_vec(),
        })
    }
}

/// A predecessor under this build's tag needs an entry: only the MEASUREMENT names a build.
#[test]
fn a_predecessor_without_an_entry_is_refused() {
    let f = fixture(Setup::default());
    let old = [0x44; 48];
    let build = Build {
        predecessors: vec![old],
        ..plain()
    };
    let station = station_with(&f, RELEASE, &ReportFields::default(), build);
    let granted = f.grant(&request(&f, &station)).unwrap();
    let mut record = Record::from_canonical_json(&granted.record).unwrap();
    record.from.measurement = hex::encode(old);
    let from_old = Granted {
        record: record.canonical_json().unwrap(),
        report: testing::signed_report(&ReportFields {
            measurement: old,
            report_data: record.grant_report_data().unwrap(),
            ..ReportFields::default()
        }),
        ..granted
    };
    not_accepted(
        &station,
        &accept_of(&f, &from_old),
        "a sender of another build needs a successor entry",
    );
}

#[test]
fn the_receiver_checks_the_grant() {
    let f = fixture(Setup::default());
    let station = station(&f);
    let request = request(&f, &station);
    let granted = f.grant(&request).unwrap();
    let good = accept_of(&f, &granted);

    // A grant for another receiver's key.
    let other = super::station::station(&f);
    not_accepted(&other, &good, "another receiver");
    // A changed record, a changed ciphertext, a report over other data.
    let mut record = Record::from_canonical_json(&good.record).unwrap();
    record.grants += 1;
    let changed = Accept {
        record: record.canonical_json().unwrap(),
        ..good.clone()
    };
    not_accepted(&station, &changed, "does not bind the record");
    let mut sealed = good.clone();
    *sealed.sealed.last_mut().unwrap() ^= 1;
    not_accepted(&station, &sealed, "");
    let mut vcek = good.clone();
    vcek.vcek = vec![0x30, 0x00];
    not_accepted(&station, &vcek, "");
    // The genesis record of another identity.
    let elsewhere = fixture(Setup::default());
    let foreign = Accept {
        genesis: elsewhere.genesis.to_json().unwrap(),
        ..good.clone()
    };
    not_accepted(&station, &foreign, "another genesis");
    let no_genesis = Accept {
        genesis: b"{}".to_vec(),
        ..good.clone()
    };
    not_accepted(&station, &no_genesis, "");
    // An entry beside a record that names none.
    let with_entry = Accept {
        entry: f.next().canonical_json().unwrap(),
        ..good.clone()
    };
    not_accepted(&station, &with_entry, "came with one");

    // After one acceptance this boot gives no offer and takes no grant.
    station.accept(&good).unwrap();
    assert!(matches!(station.accept(&good), Err(Refused::Denied(_))));
    assert!(matches!(
        station.offer(&genesis_id(&f), &[0; 32], Instant::now()),
        Err(Refused::Denied(_))
    ));
}

#[test]
fn the_receiver_checks_the_sender_build_floor_and_release() {
    let f = fixture(Setup::default());
    // A floor above the sender's TCB.
    let high = Build {
        floors: vec![(
            Product::Milan,
            Tcb {
                snp: 200,
                ..testing::TCB
            },
        )],
        ..plain()
    };
    // The receiver's own committed TCB meets that floor, and the sender's does not.
    let above = ReportFields {
        committed_tcb: Tcb {
            snp: 200,
            ..testing::TCB
        },
        ..ReportFields::default()
    };
    let strict = station_with(&f, RELEASE, &above, high.clone());
    let granted = f.grant(&request(&f, &strict)).unwrap();
    not_accepted(&strict, &accept_of(&f, &granted), "TCB");

    // A receiver below the seal floor of its own build gives no offer and accepts nothing.
    let low = station_with(&f, RELEASE, &ReportFields::default(), high);
    let nonce = f.sender.nonce(f.start + Duration::from_secs(600)).unwrap();
    match low.offer(&genesis_id(&f), &nonce, Instant::now()) {
        Err(Refused::Denied(why)) => assert!(why.contains("below the seal floor"), "{why}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
    not_accepted(&low, &accept_of(&f, &granted), "below the seal floor");
    assert!(!low.accepted());

    // Another release than the sender's, with no entry.
    f.sender.live.lock().unwrap().last_grant = None;
    let later = station_with(&f, NEXT, &ReportFields::default(), plain());
    let mut request = request(&f, &later);
    // The sender refuses the offer itself, so the record comes from an offer under its tag.
    f.denied_after(&request, "this handoff goes to kbs-v1.2.3");
    let same = station(&f);
    request = super::station::request(&f, &same);
    let granted = f.grant(&request).unwrap();
    not_accepted(&later, &accept_of(&f, &granted), "another receiver");

    // No product floor at all.
    let none = Build {
        floors: Vec::new(),
        ..plain()
    };
    let bare = station_with(&f, RELEASE, &ReportFields::default(), none);
    not_accepted(&bare, &accept_of(&f, &granted), "no TCB floor");
}

#[test]
fn the_offer_rate_is_bounded() {
    let f = fixture(Setup::default());
    let station = station(&f);
    let now = Instant::now();
    let id = genesis_id(&f);
    let given = (0..10)
        .filter(|_| station.offer(&id, &[1; 32], now).is_ok())
        .count();
    assert_eq!(given, 4);
    assert!(matches!(
        station.offer(&id, &[1; 32], now),
        Err(Refused::Busy)
    ));
    assert!(
        station
            .offer(&id, &[1; 32], now + Duration::from_secs(1))
            .is_ok()
    );
}

#[test]
fn the_adopting_boot_checks_the_seal_and_the_chain() {
    let f = fixture(Setup::default());
    let (_, accepted, adopt) = moved(&f);
    let me = f.disk.me.clone();
    let writes = f.disk.writes();
    let head_of = |f: &Fixture| f.disk.state().generation;

    // An acceptance report that is the grant report.
    let mut forged = adopt.clone();
    forged.link.accept_report = forged.link.report.clone();
    assert!(adopt_on(&f, &me, RELEASE, &forged).is_err());
    assert_eq!(f.disk.writes(), writes);
    assert_eq!(head_of(&f), 0);

    // A header slot blob is no transfer seal.
    let slot_blob = {
        let inner = f.disk.inner.lock().unwrap();
        let state = State::genesis(zeroize::Zeroizing::new(f.tmk), RELEASE);
        seal::seal(&inner.1, &me, &state, 9).unwrap()
    };
    let not_transfer = Adopt {
        seal: slot_blob,
        ..adopt.clone()
    };
    let err = adopt_on(&f, &me, RELEASE, &not_transfer).unwrap_err();
    assert!(err.to_string().contains("no transfer seal"), "{err}");
    assert_eq!(f.disk.writes(), writes);

    // The transfer seal of another identity never lands on this disk, and neither does its file.
    let elsewhere = fixture(Setup::default());
    let (_, _, theirs) = moved(&elsewhere);
    let crossed = Adopt {
        seal: theirs.seal.clone(),
        ..adopt.clone()
    };
    let err = adopt_on(&f, &me, RELEASE, &crossed).unwrap_err();
    assert!(err.to_string().contains("another record"), "{err}");
    let err = adopt_on(&f, &me, RELEASE, &theirs).unwrap_err();
    assert!(err.to_string().contains("another identity"), "{err}");
    assert_eq!(f.disk.writes(), writes);

    // A blank disk adopts nothing and runs no genesis.
    let blank = FakeDisk::new(elsewhere.dir.join("blank"));
    let header = boot::read_header(&blank).unwrap();
    let psp = FakePsp::new(CHIP_SECRET, &me);
    let err = boot::start_adopting(
        &blank,
        &header,
        &psp,
        &me,
        RELEASE,
        &ZERO_TCB,
        &adopt,
        &testing::roots(),
        &approvers(&f).known,
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains("blank"), "{err}");
    assert!(blank.writes.borrow().is_empty() && blank.opens.borrow().is_empty());
    assert_eq!(accepted.seal, adopt.seal);
}

#[test]
fn a_chain_with_an_oversized_record_is_refused_before_adoption() {
    use triton_attest::handoff::chain::MAX_LINK_LEN;

    let f = fixture(Setup::default());
    let (_, _, adopt) = moved(&f);
    let good = adopt.link.to_json().unwrap();
    // The approval bytes are outside the sealed chain head and outside both reports.
    let padding = URL_SAFE_NO_PAD.encode(vec![0u8; MAX_LINK_LEN]);
    let json = String::from_utf8(good.clone()).unwrap().replacen(
        r#""approval":"""#,
        &format!(r#""approval":"{padding}""#),
        1,
    );
    let mut file = Adopt::encode(&adopt.seal, &adopt.link).unwrap();
    file.truncate(file.len() - good.len());
    file.extend_from_slice(json.as_bytes());
    let err = Adopt::parse(&file).unwrap_err();
    assert!(err.to_string().contains("too long"), "{err}");
}

#[test]
fn a_transfer_seal_below_the_floor_writes_nothing() {
    let f = fixture(Setup::default());
    let (_, _, adopt) = moved(&f);
    let me = f.disk.me.clone();
    // This build sealed generation 1 with three grants here, and the newer slots are lost.
    let mut later = State::genesis(zeroize::Zeroizing::new(f.tmk), RELEASE);
    (later.generation, later.grants) = (1, 3);
    boot::hold_floor(&f.dir, &me, &later).unwrap();
    let writes = f.disk.writes();
    // The transfer seal holds generation 1 with one grant: above the slot, below the floor.
    let err = adopt_on(&f, &me, RELEASE, &adopt).unwrap_err();
    assert!(matches!(err, Error::Rollback(_)), "{err}");
    assert_eq!(f.disk.writes(), writes);
    assert!(!f.dir.join(adopt::CHAIN_FILE).exists());
}

#[test]
fn a_transfer_seal_below_the_count_of_the_open_slot_writes_nothing() {
    let f = fixture(Setup::default());
    let (_, _, adopt) = moved(&f);
    let me = f.disk.me.clone();
    // A second grant reaches its slot, and the crash comes before the floor write.
    let floor = f.dir.join(format!(
        "seal-floor-{}.json",
        hex::encode(&me.measurement[..16])
    ));
    let before = std::fs::read(&floor).unwrap();
    f.sender.live.lock().unwrap().last_grant = None;
    f.grant(&request(&f, &station(&f))).unwrap();
    std::fs::write(&floor, before).unwrap();
    let held = boot::read_floor(&f.dir, &me).unwrap().unwrap();
    assert_eq!((held.generation, held.grants), (0, 1));
    let writes = f.disk.writes();
    // The first transfer seal holds one grant, and the slot that opens holds two.
    let err = adopt_on(&f, &me, RELEASE, &adopt).unwrap_err();
    assert!(matches!(err, Error::Rollback(_)), "{err}");
    assert!(err.to_string().contains("holds 1 grants"), "{err}");
    assert_eq!(f.disk.writes(), writes);
    assert!(!f.dir.join(adopt::CHAIN_FILE).exists());
    assert!(!f.dir.join(adopt::STAGED_CHAIN_FILE).exists());
}

#[test]
fn the_stored_chain_stays_until_the_adopted_slot_is_durable() {
    let f = fixture(Setup::default());
    let (_, _, adopt) = moved(&f);
    let me = f.disk.me.clone();
    let stored = f.dir.join(adopt::CHAIN_FILE);
    let staged = f.dir.join(adopt::STAGED_CHAIN_FILE);
    // The slot write of the adoption tears. The chain that was stored before is untouched.
    let before = Records {
        genesis: f.genesis.hash().unwrap(),
        records: Vec::new(),
    };
    let before = before.to_json().unwrap();
    std::fs::write(&stored, &before).unwrap();
    f.disk.inner.lock().unwrap().0.torn.set(true);
    assert!(adopt_on(&f, &me, RELEASE, &adopt).is_err());
    assert_eq!(std::fs::read(&stored).unwrap(), before);
    // The next adopting boot lands, stores the chain and leaves nothing staged.
    adopt_on(&f, &me, RELEASE, &adopt).unwrap();
    assert!(!staged.exists());
    let state = f.disk.state();
    let genesis_hash = f.genesis.hash().unwrap();
    let roots = testing::roots();
    let load = || adopt::load_chain(&f.dir, &genesis_hash, &state, None, &roots, &approvers(&f));
    assert_eq!(load().unwrap().records.len(), 1);
    // A crash after the slot write leaves the chain staged. The next boot takes it.
    std::fs::rename(&stored, &staged).unwrap();
    assert_eq!(load().unwrap().records.len(), 1);
    assert!(stored.exists() && !staged.exists());
}

#[test]
fn the_floor_holds_the_generation_and_the_grant_count_apart() {
    let f = fixture(Setup::default());
    let me = f.disk.me.clone();
    let at = |generation, grants| {
        let mut state = State::genesis(zeroize::Zeroizing::new(f.tmk), RELEASE);
        (state.generation, state.grants) = (generation, grants);
        state
    };
    boot::hold_floor(&f.dir, &me, &at(0, 5)).unwrap();
    // A later generation with a lower grant count is an older branch of this disk.
    let err = boot::hold_floor(&f.dir, &me, &at(1, 1)).unwrap_err();
    assert!(matches!(err, Error::Rollback(_)), "{err}");
    let floor = boot::read_floor(&f.dir, &me).unwrap().unwrap();
    assert_eq!((floor.generation, floor.grants), (0, 5));
    boot::hold_floor(&f.dir, &me, &at(1, 5)).unwrap();
    assert!(boot::hold_floor(&f.dir, &me, &at(0, 9)).is_err());
    boot::hold_floor(&f.dir, &me, &at(1, 6)).unwrap();
}

#[test]
fn a_sender_at_the_last_generation_gives_no_grant() {
    use triton_attest::handoff::chain::MAX_RECORDS;

    let f = fixture(Setup::default());
    let at = |generation| {
        let chain = Chain {
            generation,
            grants: 0.into(),
            head: f.chain.head,
        };
        Sender::new(
            f.sender.build.clone(),
            f.sender.me.clone(),
            f.disk.clone(),
            f.sender.reports.clone(),
            testing::roots(),
            Arc::new(chain),
        )
    };
    let writes = f.disk.writes();
    let last = at(MAX_RECORDS as u64);
    let nonce = last.nonce(f.start).unwrap();
    let peer = f.peer_for(&nonce, RELEASE, &ReportFields::default());
    match last.grant(&peer.request, f.start) {
        Err(Refused::Denied(why)) => assert!(why.contains("last generation"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(f.disk.writes(), writes);
    // One generation earlier passes that check and reaches the sealed count.
    let before = at(MAX_RECORDS as u64 - 1);
    let nonce = before.nonce(f.start).unwrap();
    let peer = f.peer_for(&nonce, RELEASE, &ReportFields::default());
    assert!(matches!(
        before.grant(&peer.request, f.start),
        Err(Refused::Failed(_))
    ));
}

#[test]
fn a_client_applies_its_policy_to_every_holder_in_the_chain() {
    use triton_attest::handoff::chain::{Holder, Walk};

    let f = fixture(Setup::default());
    let (_, _, adopt) = moved(&f);
    let genesis = Report::from_bytes(&f.genesis.report).unwrap();
    let walk = |holder: &dyn Fn(&Holder<'_>) -> triton_attest::Result<()>| {
        Walk {
            genesis: &f.genesis.doc,
            genesis_measurement: *genesis.measurement(),
            genesis_chip: *genesis.chip_id(),
            genesis_policy: genesis.policy(),
            roots: &testing::roots(),
            authorities: &[],
            release: &|_| None,
            holder,
        }
        .verify(&whole(&f, &adopt))
    };
    // The walk shows the sender and the receiver of the record, with product and TCB.
    let seen = std::cell::RefCell::new(Vec::new());
    walk(&|h| {
        seen.borrow_mut()
            .push((h.release.to_owned(), h.product, h.tcb));
        Ok(())
    })
    .unwrap();
    let holder = (RELEASE.to_owned(), Product::Milan, testing::TCB);
    assert_eq!(*seen.borrow(), vec![holder.clone(), holder]);
    // A holder that the client's policy refuses fails the chain.
    let refuse = |h: &Holder<'_>| {
        Err(triton_attest::Error::Handoff(format!(
            "{} refused",
            h.release
        )))
    };
    let err = walk(&refuse).unwrap_err();
    assert!(err.to_string().contains("record 0"), "{err}");
    assert!(err.to_string().contains("refused"), "{err}");
}

#[test]
fn a_later_generation_needs_its_chain_on_the_data_area() {
    let f = fixture(Setup::default());
    let (_, _, adopt) = moved(&f);
    let me = f.disk.me.clone();
    adopt_on(&f, &me, RELEASE, &adopt).unwrap();
    let state = f.disk.state();
    let genesis_hash = f.genesis.hash().unwrap();
    let roots = testing::roots();
    let load = |offered| {
        adopt::load_chain(
            &f.dir,
            &genesis_hash,
            &state,
            offered,
            &roots,
            &approvers(&f),
        )
    };

    std::fs::remove_file(f.dir.join(adopt::CHAIN_FILE)).unwrap();
    let err = load(None).unwrap_err();
    assert!(err.to_string().contains("adoption file again"), "{err}");
    // The adoption file brings the chain back.
    assert_eq!(load(Some(&adopt.link)).unwrap().records.len(), 1);
    assert_eq!(load(None).unwrap().records.len(), 1);
    // A stored chain that does not parse stops the boot, with the file and without it.
    std::fs::write(f.dir.join(adopt::CHAIN_FILE), b"{").unwrap();
    assert!(load(None).is_err());
    assert!(load(Some(&adopt.link)).is_err());
    // Generation 0 has the empty chain and reads no file.
    let zero = State::genesis(zeroize::Zeroizing::new(f.tmk), RELEASE);
    let chain =
        adopt::load_chain(&f.dir, &genesis_hash, &zero, None, &roots, &approvers(&f)).unwrap();
    assert!(chain.records.is_empty());
}

#[test]
fn the_adoption_file_is_parsed_strictly() {
    let f = fixture(Setup::default());
    let (_, _, adopt) = moved(&f);
    let raw = Adopt::encode(&adopt.seal, &adopt.link).unwrap();
    assert!(Adopt::parse(&raw).is_ok());
    assert!(Adopt::parse(&raw[..raw.len() - 1]).is_err());
    assert!(Adopt::parse(&raw[..11]).is_err());
    let mut magic = raw.clone();
    magic[0] ^= 1;
    assert!(Adopt::parse(&magic).is_err());
    let mut long = raw.clone();
    long[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(Adopt::parse(&long).is_err());
    let mut zero = raw.clone();
    zero[8..12].copy_from_slice(&0u32.to_le_bytes());
    assert!(Adopt::parse(&zero).is_err());
    assert!(Adopt::encode(&[], &adopt.link).is_err());
    assert!(Adopt::encode(&[0; 1024], &adopt.link).is_err());
}

/// The committed list is part of the measured build, and each MEASUREMENT of a listed release sends.
#[test]
fn the_build_compiles_the_committed_predecessors() {
    let committed = include_str!("../../../../handoff/predecessors.json");
    let list = triton_attest::predecessors::Predecessors::parse(committed).unwrap();
    let compiled = Build::compiled("kbs-v0.0.0-dev").unwrap().predecessors;
    assert_eq!(compiled, list.measurements());
    assert!(!compiled.is_empty());
}

/// What a front serves over a real channel to `served`. Nothing answers behind its proxy.
fn front(served: crate::front::Served) -> triton_kbs_front::Front {
    let receive = matches!(served, crate::front::Served::Receive(_));
    let (ours, theirs) = crate::front::pair().unwrap();
    std::thread::spawn(move || crate::front::serve(&triton_kbs_ipc::Channel::new(ours), served));
    let broken: fn(&triton_kbs_front::Error) = |e| panic!("the channel broke: {e}");
    let client = triton_kbs_front::keyd::Client::new(triton_kbs_ipc::Channel::new(theirs), broken);
    let client = Arc::new(client.unwrap());
    if receive {
        return triton_kbs_front::prepare_receive(client, || {}).unwrap();
    }
    let nowhere = "127.0.0.1:1".parse().unwrap();
    let upstreams = triton_kbs_front::proxy::Upstreams {
        trustee: nowhere,
        writer: nowhere,
    };
    triton_kbs_front::prepare(client, upstreams, || {}).unwrap()
}

/// The front of a VM in receive mode.
fn receiver_front(station: Arc<Station>) -> triton_kbs_front::Front {
    let names = ServerNames::for_receive(triton_attest::series::HOST_TEMPLATE).unwrap();
    let tls = crate::ratls::Unattested::new(&names).unwrap();
    let reception = crate::front::Reception { station, tls };
    front(crate::front::Served::Receive(Arc::new(reception)))
}

async fn call(routes: &axum::Router, method: &str, uri: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
    use tower::ServiceExt as _;
    let request = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .body(axum::body::Body::from(body))
        .unwrap();
    let response = routes.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body = axum::body::to_bytes(response.into_body(), 1 << 22).await;
    (status, body.unwrap().to_vec())
}

fn sender_context(f: &Fixture, chain: Option<&Records>) -> crate::front::Served {
    let keys = crate::keys::DerivedKeys::derive(&f.tmk, 0);
    let names = ServerNames::parse("kbs-a.ontriton.io").unwrap();
    let issuer = Issuer::new(&keys, 0, &f.genesis.hash().unwrap(), RELEASE, &names).unwrap();
    let reports: Arc<dyn ReportSource> = Arc::new(FakeReports::new(ReportFields::default()));
    let mut context = crate::front::Context::new(
        issuer,
        reports,
        testing::roots(),
        f.genesis.to_json().unwrap(),
        crate::front::Limits::default(),
    )
    .with_handoff(f.sender.clone());
    if let Some(chain) = chain {
        context = context.with_chain(chain).unwrap();
    }
    crate::front::Served::Identity(Arc::new(context))
}

/// The public listener answers every handoff path as an unknown one and reaches no key holder
/// state. A VM in receive mode has no public listener.
#[tokio::test(flavor = "multi_thread")]
async fn the_public_listener_has_no_handoff_route() {
    use triton_kbs_front::handoff::{GRANT_PATH, GrantRequest, NONCE_PATH};
    use triton_kbs_front::receive::{ACCEPT_PATH, OFFER_PATH};

    let f = fixture(Setup::default());
    let sender = front(sender_context(&f, None));
    let public = sender.public.unwrap();
    // This request gets a grant on the handoff listener.
    let nonce = f.sender.nonce(Instant::now()).unwrap();
    let peer = f.peer_for(&nonce, RELEASE, &ReportFields::default());
    let json = serde_json::to_vec(&GrantRequest::encode(&peer.request)).unwrap();
    let offer = format!(
        "{OFFER_PATH}?genesis_id={}&nonce={}",
        f.genesis.doc.genesis_id,
        "5c".repeat(32)
    );
    for method in ["GET", "POST", "PUT", "HEAD"] {
        for path in [NONCE_PATH, GRANT_PATH, &offer, ACCEPT_PATH] {
            let (status, body) = call(&public, method, path, json.clone()).await;
            assert_eq!((status, body), (404, Vec::new()), "{method} {path}");
        }
    }
    assert_eq!(f.sender.grants(), 0);
    let (status, _) = call(&sender.handoff, "POST", GRANT_PATH, json).await;
    assert_eq!((status, f.sender.grants()), (200, 1));
    assert!(receiver_front(Arc::new(station(&f))).public.is_none());
}

/// The handoff listener has the handoff routes and no other.
#[tokio::test(flavor = "multi_thread")]
async fn the_handoff_listener_has_no_public_route() {
    let f = fixture(Setup::default());
    let handoff = front(sender_context(&f, None)).handoff;
    let evidence = format!(
        "{}?nonce={}",
        triton_kbs_front::evidence::PATH,
        "5c".repeat(32)
    );
    for path in [
        &evidence,
        triton_kbs_front::genesis::PATH,
        triton_kbs_front::chain::PATH,
        "/kbs/v0/auth",
        "/triton/v1/secrets",
    ] {
        assert_eq!(call(&handoff, "GET", path, vec![]).await.0, 404, "{path}");
    }
}

/// The driver's four messages through the routes of both fronts, then the adoption and the
/// chain route of the receiver.
#[tokio::test(flavor = "multi_thread")]
async fn a_driver_relays_a_handoff_between_two_fronts() {
    use triton_kbs_front::handoff::{GRANT_PATH, GrantRequest, GrantResponse, NONCE_PATH};
    use triton_kbs_front::receive::{
        ACCEPT_PATH, AcceptRequest, AcceptResponse, OFFER_PATH, OfferResponse,
    };
    let b64 = |text: &str| URL_SAFE_NO_PAD.decode(text).unwrap();

    let f = fixture(Setup::default());
    let sender = front(sender_context(&f, None));
    let (public, old) = (sender.public.unwrap(), sender.handoff);
    let station = Arc::new(station(&f));
    let new = receiver_front(station.clone()).handoff;

    // The old instance serves the empty chain, and a receiver has no sender routes.
    let (status, body) = call(&public, "GET", triton_kbs_front::chain::PATH, vec![]).await;
    assert_eq!(status, 200);
    assert!(Records::from_json(&body).unwrap().records.is_empty());
    assert_eq!(call(&old, "GET", OFFER_PATH, vec![]).await.0, 404);
    assert_eq!(call(&new, "GET", NONCE_PATH, vec![]).await.0, 404);

    let (_, body) = call(&old, "GET", NONCE_PATH, vec![]).await;
    let nonce: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let uri = format!(
        "{OFFER_PATH}?genesis_id={}&nonce={}",
        f.genesis.doc.genesis_id,
        nonce["nonce"].as_str().unwrap()
    );
    let (status, body) = call(&new, "GET", &uri, vec![]).await;
    assert_eq!(status, 200);
    let offer: OfferResponse = serde_json::from_slice(&body).unwrap();
    let request = Grant {
        offer: b64(&offer.offer),
        report: b64(&offer.report),
        vcek: b64(&offer.vcek),
        ..Grant::default()
    };
    let json = serde_json::to_vec(&GrantRequest::encode(&request)).unwrap();
    let (status, body) = call(&old, "POST", GRANT_PATH, json).await;
    assert_eq!(status, 200);
    let grant: GrantResponse = serde_json::from_slice(&body).unwrap();
    let granted = Granted {
        record: b64(&grant.record),
        report: b64(&grant.report),
        vcek: b64(&grant.vcek),
        sealed: b64(&grant.sealed),
    };
    let accept = accept_of(&f, &granted);
    // A changed record gets 403 and leaves the receiver open for the true grant.
    let mut changed = accept.clone();
    changed.record[10] ^= 1;
    let json = serde_json::to_vec(&AcceptRequest::encode(&changed)).unwrap();
    assert_eq!(call(&new, "POST", ACCEPT_PATH, json).await.0, 403);
    assert!(!station.accepted());
    let json = serde_json::to_vec(&AcceptRequest::encode(&accept)).unwrap();
    let (status, body) = call(&new, "POST", ACCEPT_PATH, json.clone()).await;
    assert_eq!(status, 200);
    assert!(station.accepted());
    let answer: AcceptResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(call(&new, "POST", ACCEPT_PATH, json).await.0, 403);
    assert_eq!(call(&new, "GET", &uri, vec![]).await.0, 403);

    let accepted = Accepted {
        seal: b64(&answer.seal),
        report: b64(&answer.report),
        vcek: b64(&answer.vcek),
    };
    let adopt = adoption(&granted, &accepted, &request);
    let me = f.disk.me.clone();
    let booted = adopt_on(&f, &me, RELEASE, &adopt).unwrap();
    assert_eq!(booted.state.generation, 1);

    // The receiver's own front serves the chain with the one record, as the driver built it.
    let chain = adopt::load_chain(
        &f.dir,
        &f.genesis.hash().unwrap(),
        &booted.state,
        None,
        &testing::roots(),
        &approvers(&f),
    )
    .unwrap();
    let serving = front(sender_context(&f, Some(&chain))).public.unwrap();
    let (status, body) = call(&serving, "GET", triton_kbs_front::chain::PATH, vec![]).await;
    assert_eq!(status, 200);
    let served = Records::from_json(&body).unwrap();
    assert_eq!(served, whole(&f, &adopt));
    assert_eq!(served.head().unwrap(), booted.state.chain_head);
    served.records[0].verify_reports(&testing::roots()).unwrap();
}

/// A walk over the fixture's genesis that knows `authorities` and the signed files `signed`.
fn walk_end(
    f: &Fixture,
    chain: &Records,
    authorities: &[Descriptor],
    signed: Option<(&str, Measurements)>,
) -> triton_attest::Result<triton_attest::handoff::chain::End> {
    let release = move |tag: &str| {
        signed
            .as_ref()
            .filter(|(t, _)| *t == tag)
            .map(|(_, s)| s.clone())
    };
    let genesis = Report::from_bytes(&f.genesis.report).unwrap();
    triton_attest::handoff::chain::Walk {
        genesis: &f.genesis.doc,
        genesis_measurement: *genesis.measurement(),
        genesis_chip: *genesis.chip_id(),
        genesis_policy: genesis.policy(),
        roots: &testing::roots().and(testing::turin::roots()),
        authorities,
        release: &release,
        holder: &|_| Ok(()),
    }
    .verify(chain)
}

#[test]
fn a_client_walks_a_same_build_chain() {
    let f = fixture(Setup::default());
    let (_, _, adopt) = moved(&f);
    let end = walk_end(&f, &whole(&f, &adopt), &[], None).unwrap();
    assert_eq!(end.generation, 1);
    assert_eq!(end.head, whole(&f, &adopt).head().unwrap());
    assert_eq!(end.release, RELEASE);
    assert_eq!(end.handoff_authority, f.genesis.doc.handoff_authority);
    assert!(!end.steps[0].upgrade);
    // The empty chain ends at genesis.
    let empty = Records {
        genesis: f.genesis.hash().unwrap(),
        records: Vec::new(),
    };
    let start = walk_end(&f, &empty, &[], None).unwrap();
    assert_eq!(
        (start.generation, start.head),
        (0, f.genesis.hash().unwrap())
    );

    // A record whose receiver names another authority, signed for both reports.
    let mut record = Record::from_canonical_json(&adopt.link.record).unwrap();
    record.to.handoff_authority = "cd".repeat(64);
    let resigned = resign(&record);
    let other = Records {
        records: vec![resigned],
        ..whole(&f, &adopt)
    };
    let err = walk_end(&f, &other, &[], None).unwrap_err();
    assert!(err.to_string().contains("another build"), "{err}");
    // A sender that is not the genesis instance.
    record = Record::from_canonical_json(&adopt.link.record).unwrap();
    record.from.release = "kbs-v9.0.0".into();
    record.to.release = "kbs-v9.0.0".into();
    let other = Records {
        records: vec![resign(&record)],
        ..whole(&f, &adopt)
    };
    let err = walk_end(&f, &other, &[], None).unwrap_err();
    assert!(err.to_string().contains("not the instance"), "{err}");
    // The chain of another genesis.
    let foreign = Records {
        genesis: [5; 64],
        ..whole(&f, &adopt)
    };
    assert!(walk_end(&f, &foreign, &[], None).is_err());
}

/// The link of `record` with both reports from the test chain over it.
fn resign(record: &Record) -> Link {
    let report = |data: [u8; 64]| {
        testing::signed_report(&ReportFields {
            report_data: data,
            ..ReportFields::default()
        })
    };
    Link {
        accept_report: report(record.accept_report_data().unwrap()),
        accept_vcek: testing::VCEK_DER.to_vec(),
        approval: Vec::new(),
        entry: Vec::new(),
        record: record.canonical_json().unwrap(),
        report: report(record.grant_report_data().unwrap()),
        vcek: testing::VCEK_DER.to_vec(),
    }
}

#[test]
fn a_client_walks_an_upgrade_only_with_its_approval_and_signed_release() {
    let f = fixture(Setup::default());
    let successor = f.next();
    let fields = ReportFields {
        measurement: NEXT_MEASUREMENT,
        ..ReportFields::default()
    };
    let old = ReportFields::default().measurement;
    let station = station_with(
        &f,
        NEXT,
        &fields,
        Build {
            predecessors: vec![old],
            ..plain()
        },
    );
    let request = Grant {
        entry: successor.canonical_json().unwrap(),
        approval: sign(&f.approval, &successor),
        ..request(&f, &station)
    };
    let granted = f.grant(&request).unwrap();
    let accepted = station
        .accept(&Accept {
            entry: request.entry.clone(),
            ..accept_of(&f, &granted)
        })
        .unwrap();
    let adopt = adoption(&granted, &accepted, &request);
    let descriptor = f.sender.build.descriptor.clone();
    let published = |entry: &SuccessorEntry| Measurements {
        measurements: vec![entry.measurement],
        policy: entry.policy,
    };
    let signed = published(&successor);
    let good = || Some((NEXT, signed.clone()));
    let end = walk_end(
        &f,
        &whole(&f, &adopt),
        std::slice::from_ref(&descriptor),
        good(),
    )
    .unwrap();
    assert!(end.steps[0].upgrade);
    assert_eq!(end.release, NEXT);
    assert_eq!(end.measurement, hex::encode(NEXT_MEASUREMENT));

    let err = |chain: &Records, authorities: &[Descriptor], signed| {
        walk_end(&f, chain, authorities, signed)
            .unwrap_err()
            .to_string()
    };
    // An authority that this client does not know, or one without an approval key.
    assert!(err(&whole(&f, &adopt), &[], good()).contains("unknown"));
    let pipeline_only = authority::descriptor_with(None);
    assert!(err(&whole(&f, &adopt), &[pipeline_only], good()).contains("unknown"));
    // The signed release: missing, or with another MEASUREMENT.
    assert!(err(&whole(&f, &adopt), std::slice::from_ref(&descriptor), None).contains("missing"));
    let other = Measurements {
        measurements: vec![[0x33; 48]],
        ..signed.clone()
    };
    assert!(
        err(
            &whole(&f, &adopt),
            std::slice::from_ref(&descriptor),
            Some((NEXT, other))
        )
        .contains("the MEASUREMENT of the release")
    );
    // An approval by another key.
    let mut forged = whole(&f, &adopt);
    let stranger = SigningKey::from_slice(&[0x29; 48]).unwrap();
    forged.records[0].approval = sign(&stranger, &successor);
    assert!(err(&forged, std::slice::from_ref(&descriptor), good()).contains("does not verify"));
    // An entry swapped out of the link.
    let mut swapped = whole(&f, &adopt);
    swapped.records[0].entry = super::successor(&f, NEXT, [0x33; 48])
        .canonical_json()
        .unwrap();
    assert!(err(&swapped, std::slice::from_ref(&descriptor), good()).contains("another entry"));

    // A chain whose record names `other`, approved and signed like the real one.
    let base = Record::from_canonical_json(&adopt.link.record).unwrap();
    let resigned = |other: &SuccessorEntry| {
        let mut record = base.clone();
        record.entry = hex::encode(other.hash().unwrap());
        record.to.release = other.release.as_str().to_owned();
        let report = |data: [u8; 64], measurement| {
            testing::signed_report(&ReportFields {
                report_data: data,
                measurement,
                ..ReportFields::default()
            })
        };
        let link = Link {
            accept_report: report(record.accept_report_data().unwrap(), NEXT_MEASUREMENT),
            approval: sign(&f.approval, other),
            entry: other.canonical_json().unwrap(),
            record: record.canonical_json().unwrap(),
            report: report(record.grant_report_data().unwrap(), old),
            ..adopt.link.clone()
        };
        let chain = Records {
            records: vec![link],
            ..whole(&f, &adopt)
        };
        (chain, published(other))
    };
    let walked = |other: &SuccessorEntry, tag: &'static str| {
        let (chain, signed) = resigned(other);
        walk_end(
            &f,
            &chain,
            std::slice::from_ref(&descriptor),
            Some((tag, signed)),
        )
    };
    // The helper makes a chain that verifies.
    walked(&successor, NEXT).unwrap();
    // The sender's order rule: no older release, and no pre-release after a stable one.
    let older = super::successor(&f, "kbs-v1.2.2", NEXT_MEASUREMENT);
    let why = walked(&older, "kbs-v1.2.2").unwrap_err().to_string();
    assert!(why.contains("below the lowest release"), "{why}");
    let candidate = super::successor(&f, "kbs-v1.4.0-rc.1", NEXT_MEASUREMENT);
    let why = walked(&candidate, "kbs-v1.4.0-rc.1")
        .unwrap_err()
        .to_string();
    assert!(why.contains("never succeeds the stable"), "{why}");
}

#[test]
fn the_receiver_refuses_a_record_past_the_last_generation() {
    let f = fixture(Setup::default());
    let station = station(&f);
    let granted = f.grant(&request(&f, &station)).unwrap();
    // The sender's report binds a record one past the limit of a chain.
    let mut record = Record::from_canonical_json(&granted.record).unwrap();
    record.generation = triton_attest::handoff::chain::MAX_RECORDS as u64 + 1;
    let past = Granted {
        record: record.canonical_json().unwrap(),
        report: testing::signed_report(&ReportFields {
            report_data: record.grant_report_data().unwrap(),
            ..ReportFields::default()
        }),
        ..granted.clone()
    };
    not_accepted(&station, &accept_of(&f, &past), "past the last generation");
    assert!(!station.accepted());
    station.accept(&accept_of(&f, &granted)).unwrap();
}

#[test]
fn a_slot_that_does_not_open_sets_no_generation() {
    let f = fixture(Setup::default());
    let (_, _, adopt) = moved(&f);
    let me = f.disk.me.clone();
    // Slot A is the older slot. Its header now names the highest generation and does not open.
    {
        let inner = f.disk.inner.lock().unwrap();
        let sector = inner.0.slots.borrow()[0];
        let blob = crate::header::decode(&sector).unwrap().unwrap().blob;
        inner.0.slots.borrow_mut()[0] = crate::header::encode(u64::MAX, blob).unwrap();
    }
    // The transfer seal lands one generation after slot B, the slot that opens.
    let booted = adopt_on(&f, &me, RELEASE, &adopt).unwrap();
    assert_eq!(booted.origin, boot::Origin::Adopted);
    assert_eq!((booted.slot, booted.generation), (Slot::A, 3));
}

/// The host can write any generation into a slot header. With no slot that opens, a value
/// near the top would leave no generation for the commits after the adoption.
#[test]
fn a_planted_slot_generation_leaves_room_for_later_commits() {
    let top = boot::UNSEALED_GENERATION_MAX;
    for (planted, want) in [(u64::MAX - 1, 41), (top + 1, 41), (top, top + 1), (7, 41)] {
        let f = fixture(Setup::default());
        let (_, _, adopt) = moved(&f);
        let me = f.disk.me.clone();
        // Neither slot opens: the seal binds the generation that the header names.
        {
            let inner = f.disk.inner.lock().unwrap();
            for (slot, generation) in [(0, planted), (1, 40)] {
                let sector = inner.0.slots.borrow()[slot];
                let blob = crate::header::decode(&sector).unwrap().unwrap().blob;
                inner.0.slots.borrow_mut()[slot] = crate::header::encode(generation, blob).unwrap();
            }
        }
        let booted = adopt_on(&f, &me, RELEASE, &adopt).unwrap();
        assert_eq!(booted.origin, boot::Origin::Adopted);
        assert_eq!(booted.generation, want, "planted {planted}");
        // The next commit has a generation, and it takes the place of the other slot.
        let inner = f.disk.inner.lock().unwrap();
        let psp = FakePsp::new(CHIP_SECRET, &me);
        let (slot, generation) = boot::commit(
            &inner.0,
            &psp,
            &me,
            &booted.state,
            booted.slot,
            booted.generation,
        )
        .unwrap();
        assert_eq!((slot, generation), (booted.slot.other(), want + 1));
    }
}
