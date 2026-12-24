//! A receiver on its own disk against the sender: the data and the identity move together.

use triton_attest::handoff::chain::{Chain as Records, Link};
use triton_attest::release::Measurements;
use triton_kbs_ipc::Accept;

use super::super::receive::Station;
use super::*;
use crate::header::Slot;

/// A VM that waits for an identity. Its disk outlives its boots.
struct Vm {
    disk: Arc<Disk>,
    build: Build,
    reports: Arc<dyn ReportSource>,
    series: Option<String>,
}

impl Vm {
    fn new(f: &Fixture, release: &str, reports: Arc<dyn ReportSource>, build: Build) -> Self {
        Self {
            disk: Arc::new(Disk::blank(reports.as_ref())),
            build: Build {
                release: release.to_owned(),
                descriptor: f.build.descriptor.clone(),
                known: f.build.known.clone(),
                ..build
            },
            reports,
            series: None,
        }
    }

    /// Boots the VM. A disk that holds no identity yet is a receiver.
    fn boot(&self) -> Option<Station> {
        let booted = self.disk.boot(&self.build.release, Blank::Receive).unwrap();
        let Role::Receiving(key) = booted.contents.role else {
            return None;
        };
        let station = Station::start(
            self.build.clone(),
            key,
            self.disk.clone(),
            self.reports.clone(),
            roots(),
            self.series.clone(),
        );
        Some(station.unwrap())
    }

    /// The VM after the acceptance, as it serves the identity.
    fn serve(&self) -> Fixture {
        serve(self.disk.clone(), self.build.clone(), self.reports.clone())
    }
}

fn milan(fields: ReportFields) -> Arc<dyn ReportSource> {
    Arc::new(FakeReports::new(fields))
}

/// A build with no predecessor, under the sender's authority once [`Vm::new`] took it.
fn plain() -> Build {
    Build {
        release: String::new(),
        descriptor: authority::descriptor_with(None),
        known: Vec::new(),
        floors: vec![(Product::Milan, ZERO_TCB), (Product::Turin, TURIN_ZERO_TCB)],
        predecessors: Vec::new(),
    }
}

/// A receiver of the sender's own build.
fn receiving(f: &Fixture) -> Vm {
    Vm::new(f, &f.build.release, milan(ReportFields::default()), plain())
}

/// A receiver of [`NEXT`] that lists `predecessors`.
fn next_receiver(f: &Fixture, predecessors: Vec<[u8; 48]>) -> Vm {
    let fields = ReportFields {
        measurement: NEXT_MEASUREMENT,
        ..ReportFields::default()
    };
    let build = Build {
        predecessors,
        ..plain()
    };
    Vm::new(f, NEXT, milan(fields), build)
}

fn genesis_id(f: &Fixture) -> [u8; 16] {
    let mut id = [0u8; 16];
    hex::decode_to_slice(&f.genesis.doc.genesis_id, &mut id).unwrap();
    id
}

/// Relays the data that the receiver does not have, as the driver does.
fn relay(f: &Fixture, station: &Station) {
    f.data();
    let status = f.sender.status().unwrap();
    if status.phase != Phase::Frozen {
        return;
    }
    let held = station.status().unwrap();
    let from = if held.snapshot == status.snapshot {
        held.pieces
    } else {
        0
    };
    for index in from..status.pieces {
        let piece = f.sender.piece(&status.snapshot, index).unwrap();
        station.take(&status.snapshot, index, &piece).unwrap();
    }
}

/// The station's offer for a new nonce of the sender, as a grant request.
fn offer(f: &Fixture, station: &Station) -> Grant {
    let offered = station
        .offer(&genesis_id(f), &f.nonce(), Instant::now())
        .unwrap();
    Grant {
        offer: offered.offer,
        report: offered.report,
        vcek: offered.vcek,
        ..Grant::default()
    }
}

/// The data, and then the offer.
fn request(f: &Fixture, station: &Station) -> Grant {
    relay(f, station);
    offer(f, station)
}

/// [`request`] with the entry for [`NEXT`] and its approval.
fn upgrade(f: &Fixture, station: &Station) -> Grant {
    Grant {
        entry: f.next().canonical_json().unwrap(),
        approval: sign(&f.approval, &f.next()),
        ..request(f, station)
    }
}

fn accept_of(granted: &Granted, request: &Grant) -> Accept {
    Accept {
        record: granted.record.clone(),
        report: granted.report.clone(),
        vcek: granted.vcek.clone(),
        sealed: granted.sealed.clone(),
        entry: request.entry.clone(),
        approval: request.approval.clone(),
    }
}

/// The receiver refuses `accept` with `why`, and its disk still waits.
fn not_accepted(vm: &Vm, station: &Station, accept: &Accept, why: &str) {
    let slots = vm.disk.slots();
    match station.accept(accept) {
        Err(Refused::Denied(got)) => assert!(got.contains(why), "{got:?} lacks {why:?}"),
        other => panic!("{other:?}, want a denial with {why:?}"),
    }
    assert!(!station.accepted());
    assert_eq!(vm.disk.slots(), slots);
}

/// Moves the identity of `f` to `vm` with `request`, and boots the new holder.
fn moved_with(f: &Fixture, vm: &Vm, request: impl Fn(&Fixture, &Station) -> Grant) -> Fixture {
    let station = vm.boot().unwrap();
    let request = request(f, &station);
    let granted = f.grant(&request).unwrap();
    station.accept(&accept_of(&granted, &request)).unwrap();
    assert!(station.accepted());
    vm.serve()
}

fn moved(f: &Fixture, vm: &Vm) -> Fixture {
    moved_with(f, vm, request)
}

/// Settles the sender with the acceptance that the new holder serves in its chain.
fn settle(old: &Fixture, new: &Fixture) {
    let last = new.links.records.last().unwrap();
    old.sender
        .settle(&last.accept_report, &last.accept_vcek)
        .unwrap();
    assert_eq!(old.phase(), Phase::Accepted);
}

#[test]
fn an_identity_moves_with_all_of_its_data() {
    let f = fixture(Setup::default());
    let data = f.disk.data();
    assert_eq!(data.len(), stored().len() + 1);
    let vm = receiving(&f);
    let new = moved(&f, &vm);
    assert_eq!(new.disk.data(), data);
    assert_eq!(new.tmk, f.tmk);
    assert_eq!((new.chain.generation, new.phase()), (1, Phase::Serving));
    assert!(!new.services.frozen());
    assert_eq!(new.genesis, f.genesis);
    assert_eq!(new.links.records.len(), 1);
    assert_eq!(new.links.head().unwrap(), new.chain.head);
    // Each disk has its own key, and nothing of the stream is left.
    assert_ne!(*new.disk.contents().disk, *f.disk.contents().disk);
    stream::clear(&new.disk.dir).unwrap();
    let floor = boot::read_floor(&new.disk.dir).unwrap().unwrap();
    assert_eq!((floor.generation, floor.state_version), (1, 1));
    // The sender keeps its data and takes no write.
    assert_eq!(f.disk.data(), data);
    assert!(f.services.frozen());
    settle(&f, &new);

    // The identity moves on to a third disk, with what the second one stored.
    put(&new.disk, "default/key/later", b"later");
    let data = new.disk.data();
    let third = moved(&new, &receiving(&new));
    let same = |d: &BTreeMap<String, Vec<u8>>| {
        let mut d = d.clone();
        d.remove("handoff-chain.json");
        d
    };
    assert_eq!(same(&third.disk.data()), same(&data));
    assert_eq!((third.chain.generation, third.links.records.len()), (2, 2));
    settle(&new, &third);
    let end = walk_end(&third, &third.links, &[], None).unwrap();
    assert_eq!((end.generation, end.head), (2, third.chain.head));
}

/// A write that the sender confirmed is on the receiver, whenever the freeze came.
#[test]
fn no_confirmed_write_is_lost_at_the_freeze() {
    let f = fixture(Setup::default());
    let vm = receiving(&f);
    let (disk, services) = (&f.disk, &f.services);
    let started = std::sync::Barrier::new(5);
    let (new, confirmed) = std::thread::scope(|scope| {
        let write = |writer: usize| {
            let mut confirmed = Vec::new();
            for n in 0.. {
                let open = services.frozen.read().unwrap();
                if *open {
                    break;
                }
                let name = format!("default/race/{writer}-{n}");
                put(disk, &name, name.as_bytes());
                confirmed.push(name);
                drop(open);
                if n == 0 {
                    started.wait();
                }
            }
            confirmed
        };
        let writers: Vec<_> = (0..4)
            .map(|writer| scope.spawn(move || write(writer)))
            .collect();
        started.wait();
        f.sender.freeze().unwrap();
        let confirmed: Vec<_> = writers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect();
        (moved(&f, &vm), confirmed)
    });
    assert!(confirmed.len() >= 4);
    let data = new.disk.data();
    for name in confirmed {
        assert_eq!(data[&format!("trustee/{name}")], name.as_bytes());
    }
    assert_eq!(data, f.disk.data());
}

#[test]
fn a_successor_build_takes_the_identity_with_an_entry() {
    let f = fixture(Setup::default());
    let data = f.disk.data();
    let old = ReportFields::default().measurement;
    let vm = next_receiver(&f, vec![old]);
    let station = vm.boot().unwrap();
    let request = upgrade(&f, &station);
    let granted = f.grant(&request).unwrap();
    let good = accept_of(&granted, &request);
    // The entry is the one that the record names, with an approval of this identity's authority.
    let bare = Accept {
        entry: Vec::new(),
        ..good.clone()
    };
    not_accepted(&vm, &station, &bare, "successor entry");
    let other = super::successor(&f, NEXT, [0x33; 48]);
    let wrong = Accept {
        entry: other.canonical_json().unwrap(),
        ..good.clone()
    };
    not_accepted(&vm, &station, &wrong, "another entry");
    let stranger = SigningKey::from_slice(&[0x29; 48]).unwrap();
    for (approval, why) in [
        (sign(&stranger, &f.next()), "does not verify"),
        (sign(&f.approval, &other), "does not verify"),
        (vec![0; 96], "the approval signature"),
        (Vec::new(), "96 bytes"),
    ] {
        let forged = Accept {
            approval,
            ..good.clone()
        };
        not_accepted(&vm, &station, &forged, why);
    }
    station.accept(&good).unwrap();
    let new = vm.serve();
    assert_eq!(new.disk.data(), data);
    assert_eq!((new.chain.generation, new.tmk), (1, f.tmk));
    settle(&f, &new);
    // A build that does not know the sender's authority has no chain to serve.
    let hash = f.genesis.hash().unwrap();
    for known in [Vec::new(), vec![authority::descriptor_with(None)]] {
        let approvers = chain::Approvers {
            genesis: f.genesis.doc.handoff_authority.clone(),
            known,
        };
        let state = new.disk.state();
        let err = chain::load_chain(&new.disk.dir, &hash, &state, &roots(), &approvers);
        let err = err.unwrap_err().to_string();
        assert!(err.contains("unknown to this build"), "{err}");
    }
}

#[test]
fn a_build_refuses_a_sender_that_is_no_predecessor() {
    let f = fixture(Setup::default());
    let vm = next_receiver(&f, Vec::new());
    let station = vm.boot().unwrap();
    let request = upgrade(&f, &station);
    let granted = f.grant(&request).unwrap();
    let accept = accept_of(&granted, &request);
    not_accepted(&vm, &station, &accept, "no predecessor");
}

/// The test chips are of two CPU generations. The same build moves between them on its
/// MEASUREMENT alone, there and back, and a client walks the chain.
#[test]
fn the_same_build_moves_to_another_cpu_generation_and_back() {
    let f = fixture(Setup::default());
    let own = ReportFields::default().measurement;
    let new = moved(
        &f,
        &Vm::new(&f, RELEASE, Arc::new(TurinReports(own)), plain()),
    );
    settle(&f, &new);
    let end = walk_end(&f, &new.links, &[], None).unwrap();
    assert_eq!(end.chip_id, hex::encode(testing::turin::chip_id()));
    assert_eq!(end.measurement, hex::encode(own));
    assert!(!end.steps[0].upgrade);
    let back = moved(&new, &receiving(&new));
    let end = walk_end(&f, &back.links, &[], None).unwrap();
    assert_eq!(end.chip_id, hex::encode(testing::chip_id()));
    assert_eq!(back.disk.data()["trustee/policy"], b"package policy");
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
    let mut vm = receiving(&f);
    vm.build.predecessors = vec![old];
    let station = vm.boot().unwrap();
    let request = request(&f, &station);
    let granted = f.grant(&request).unwrap();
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
    let accept = accept_of(&from_old, &request);
    let why = "a sender of another build needs a successor entry";
    not_accepted(&vm, &station, &accept, why);
}

#[test]
fn the_receiver_checks_the_grant() {
    let f = fixture(Setup::default());
    let vm = receiving(&f);
    let station = vm.boot().unwrap();
    let request = request(&f, &station);
    let granted = f.grant(&request).unwrap();
    let good = accept_of(&granted, &request);

    // Another receiver holds the same data and gets the same grant.
    let other = receiving(&f);
    let another = other.boot().unwrap();
    for (index, piece) in (0..).zip(incoming(&vm)) {
        another.take(&[3; 16], index, &piece).unwrap();
    }
    not_accepted(&other, &another, &good, "another receiver");
    // A changed record, a changed ciphertext, another VCEK.
    let mut record = Record::from_canonical_json(&good.record).unwrap();
    record.grants += 1;
    let changed = Accept {
        record: record.canonical_json().unwrap(),
        ..good.clone()
    };
    not_accepted(&vm, &station, &changed, "does not bind");
    let mut sealed = good.clone();
    *sealed.sealed.last_mut().unwrap() ^= 1;
    not_accepted(&vm, &station, &sealed, "");
    let mut vcek = good.clone();
    vcek.vcek = vec![0x30, 0x00];
    not_accepted(&vm, &station, &vcek, "");
    // An entry beside a record that names none.
    let with_entry = Accept {
        entry: f.next().canonical_json().unwrap(),
        ..good.clone()
    };
    not_accepted(&vm, &station, &with_entry, "came with one");

    // After one acceptance this boot gives no offer, takes no data and no grant.
    station.accept(&good).unwrap();
    let denied = |r: std::result::Result<(), Refused>| {
        assert!(matches!(r, Err(Refused::Denied(_))));
    };
    denied(station.accept(&good));
    denied(station.take(&[1; 16], 0, &[0; 100]));
    denied(station.status().map(drop));
    let now = Instant::now();
    denied(station.offer(&genesis_id(&f), &[0; 32], now).map(drop));
}

/// The pieces that a receiver has on its disk.
fn incoming(vm: &Vm) -> Vec<Vec<u8>> {
    let raw = std::fs::read(vm.disk.dir.join("incoming")).unwrap();
    raw.chunks(stream::PIECE).map(<[u8]>::to_vec).collect()
}

/// A sender gives no grant for data that is not its own, whole and in order.
#[test]
fn altered_or_stale_data_gets_no_grant() {
    let f = fixture(Setup::default());
    let (stale, old) = f.pieces();
    f.sender.abort().unwrap();
    put(&f.disk, "policy", b"a newer policy");
    let (_, good) = f.pieces();
    assert!(good.len() >= 4);
    let edit = |change: &dyn Fn(&mut Vec<Vec<u8>>)| {
        let mut pieces = good.clone();
        change(&mut pieces);
        pieces
    };
    for (what, pieces) in [
        ("nothing", Vec::new()),
        ("stale", old),
        ("changed", edit(&|p| p[1][9] ^= 1)),
        ("short", edit(&|p| drop(p.pop()))),
        ("reordered", edit(&|p| p.swap(1, 2))),
        ("repeated", edit(&|p| p.insert(1, p[0].clone()))),
        ("missing", edit(&|p| drop(p.remove(1)))),
    ] {
        let vm = receiving(&f);
        let station = vm.boot().unwrap();
        for (index, piece) in (0..).zip(&pieces) {
            station.take(&stale, index, piece).unwrap();
        }
        let (request, slots) = (offer(&f, &station), f.disk.slots());
        assert!(
            matches!(f.grant(&request), Err(Refused::Denied(_))),
            "{what}"
        );
        assert_eq!(f.disk.slots(), slots, "{what}");
    }
    // The grant for the good data opens nothing else.
    let vm = receiving(&f);
    let station = vm.boot().unwrap();
    let request = request(&f, &station);
    let granted = f.grant(&request).unwrap();
    station.take(&[9; 16], 0, &good[0]).unwrap();
    let accept = accept_of(&granted, &request);
    not_accepted(&vm, &station, &accept, "other data");
}

/// The relay stops and both VMs reboot at different points. The same steps finish the move.
#[test]
fn a_stopped_move_goes_on_from_either_side() {
    let f = fixture(Setup::default());
    let data = f.disk.data();
    let vm = receiving(&f);
    // The relay stops with a part of the data, and the same boot takes the rest.
    let station = vm.boot().unwrap();
    let snapshot = {
        f.data();
        let snapshot = f.sender.status().unwrap().snapshot;
        let piece = f.sender.piece(&snapshot, 0).unwrap();
        station.take(&snapshot, 0, &piece).unwrap();
        snapshot
    };
    assert_eq!(station.status().unwrap().pieces, 1);
    relay(&f, &station);
    assert_eq!(station.status().unwrap().snapshot, snapshot);
    offer(&f, &station);
    // A sender that reboots before its grant takes writes again and has a new snapshot.
    let f = f.reboot();
    assert_eq!((f.phase(), f.services.frozen()), (Phase::Serving, false));
    let old = offer(&f, &station);
    f.denied(&old, "no data was sent");
    // The receiver reboots after its offer, keeps its key and its data, and the grant fits.
    let first = request(&f, &station);
    let station = vm.boot().unwrap();
    assert_ne!(station.status().unwrap().pieces, 0);
    let granted = f.grant(&first).unwrap();
    // The answer is lost and both reboot. A new offer gets the same grant.
    let (f, station) = (f.reboot(), vm.boot().unwrap());
    let again = request(&f, &station);
    assert_eq!(f.grant(&again).unwrap(), granted);
    station.accept(&accept_of(&granted, &again)).unwrap();
    let new = vm.serve();
    assert_eq!(new.disk.data(), data);
    settle(&f, &new);
}

/// The receiver loses power after each write of an acceptance. It never serves a part.
#[test]
fn a_receiver_that_stops_at_any_write_finishes_the_same_move() {
    let f = fixture(Setup::default());
    let data = f.disk.data();
    let vm = receiving(&f);
    let station = vm.boot().unwrap();
    let request = request(&f, &station);
    let granted = f.grant(&request).unwrap();
    let accept = accept_of(&granted, &request);
    let waiting = Image::of(&vm);
    let (mut again, mut held) = (0, 0);
    for writes in 0.. {
        waiting.put_back(&vm);
        let station = vm.boot().unwrap();
        let done = {
            let _off = PowerLoss::after(writes);
            station.accept(&accept).is_ok()
        };
        if let Some(station) = vm.boot() {
            assert!(!done, "the disk still waits after write {writes}");
            again += 1;
            station.accept(&accept).unwrap();
        } else {
            held += 1;
        }
        let new = vm.serve();
        assert_eq!(new.disk.data(), data, "write {writes}");
        assert_eq!((new.tmk, new.chain.generation), (f.tmk, 1));
        assert_eq!(new.links.records.len(), 1);
        if done && !vm.disk.dir.join("incoming").exists() {
            break;
        }
    }
    assert!(again > 5 && held > 2, "{again} {held}");
}

/// A copy of a disk: its header and every file of its data area.
struct Image {
    slots: [[u8; crate::header::SECTOR]; 2],
    files: BTreeMap<PathBuf, Vec<u8>>,
}

impl Image {
    fn of(vm: &Vm) -> Self {
        fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, out);
                } else {
                    out.insert(path.clone(), std::fs::read(&path).unwrap());
                }
            }
        }
        let mut files = BTreeMap::new();
        walk(&vm.disk.dir, &mut files);
        Self {
            slots: vm.disk.slots(),
            files,
        }
    }

    fn put_back(&self, vm: &Vm) {
        std::fs::remove_dir_all(&vm.disk.dir).unwrap();
        for (path, content) in &self.files {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        vm.disk.put_slots(self.slots);
    }
}

/// The host puts the header of the waiting disk back under the data of the holder.
#[test]
fn a_holder_never_waits_again() {
    let f = fixture(Setup::default());
    let vm = receiving(&f);
    let station = vm.boot().unwrap();
    let request = request(&f, &station);
    let waiting = vm.disk.slots();
    let granted = f.grant(&request).unwrap();
    station.accept(&accept_of(&granted, &request)).unwrap();
    let holding = vm.disk.slots();
    // The new content went to the slot that was not open.
    assert_eq!(waiting[Slot::A as usize], holding[Slot::A as usize]);
    vm.disk.put_slots(waiting);
    match vm.disk.boot(RELEASE, Blank::Receive) {
        Err(Error::Rollback(why)) => assert!(why.contains("held an identity"), "{why}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_receiver_checks_the_sender_floor_and_release() {
    let f = fixture(Setup::default());
    let high = Tcb {
        snp: 200,
        ..testing::TCB
    };
    // The receiver's own committed TCB meets this floor, and the sender's does not.
    let above = ReportFields {
        committed_tcb: high,
        ..ReportFields::default()
    };
    let mut strict = receiving(&f);
    strict.build.floors = vec![(Product::Milan, high)];
    strict.reports = milan(above);
    strict.disk = Arc::new(Disk::blank(strict.reports.as_ref()));
    let station = strict.boot().unwrap();
    let request = request(&f, &station);
    let granted = f.grant(&request).unwrap();
    let accept = accept_of(&granted, &request);
    not_accepted(&strict, &station, &accept, "TCB");

    // A receiver below the seal floor of its own build gives no offer and accepts nothing.
    let mut low = receiving(&f);
    low.build.floors = vec![(Product::Milan, high)];
    let station = low.boot().unwrap();
    station.take(&[1; 16], 0, &[0; 100]).unwrap();
    match station.offer(&genesis_id(&f), &[0; 32], Instant::now()) {
        Err(Refused::Denied(why)) => assert!(why.contains("below the seal floor"), "{why}"),
        other => panic!("{other:?}"),
    }
    not_accepted(&low, &station, &accept, "below the seal floor");

    // No product floor at all.
    let mut bare = receiving(&f);
    bare.build.floors.clear();
    let station = bare.boot().unwrap();
    not_accepted(&bare, &station, &accept, "no TCB floor");
}

#[test]
fn the_rate_of_offers_is_bounded() {
    let f = fixture(Setup::default());
    let vm = receiving(&f);
    let station = vm.boot().unwrap();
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
    let later = now + Duration::from_secs(1);
    station.offer(&id, &[1; 32], later).unwrap();
}

/// A receiver holds no series until it accepts one, and then it presents the series of the
/// genesis record. No host label gives it the name of another series.
#[test]
fn a_receiver_presents_the_series_that_it_accepted_alone() {
    use triton_attest::check_server_name;
    use triton_attest::series::HOST_TEMPLATE;

    let f = fixture(Setup::default());
    let leaf_key = crate::ratls::random_key().unwrap().public_key();
    // A receiver's leaf names no series.
    let waiting = ServerNames::for_receive(HOST_TEMPLATE).unwrap();
    let tls = crate::ratls::Unattested::new(&waiting).unwrap();
    let (leaf, _) = tls.issue(&leaf_key).unwrap();
    check_server_name(&leaf, "kbs-receive-mode.ontriton.io").unwrap();
    for series in ["kbs-a.ontriton.io", "kbs-b.ontriton.io", "kbs.ontriton.io"] {
        assert!(check_server_name(&leaf, series).is_err(), "{series}");
    }

    // A receiver that the host started for series b refuses the identity of series a.
    let mut vm = receiving(&f);
    vm.series = Some("b".into());
    let station = vm.boot().unwrap();
    assert_eq!(station.status().unwrap().series, "b");
    let request = request(&f, &station);
    let granted = f.grant(&request).unwrap();
    let accept = accept_of(&granted, &request);
    not_accepted(&vm, &station, &accept, "the host passed series b");
    // The host starts it again without the wrong label, and the same grant fits.
    vm.series = Some("a".into());
    vm.boot().unwrap().accept(&accept).unwrap();
    let new = vm.serve();
    boot::check_series(&new.genesis.doc, Some("b")).unwrap_err();
    let names = ServerNames::for_series(HOST_TEMPLATE, &new.genesis.doc.series).unwrap();
    let keys = crate::keys::DerivedKeys::derive(&new.tmk, 0);
    let hash = new.genesis.hash().unwrap();
    let issuer = Issuer::new(&keys, 0, &hash, RELEASE, &names).unwrap();
    let leaf = issuer.issue(&leaf_key, new.reports.as_ref(), &roots());
    let leaf = leaf.unwrap().leaf_der;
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
fn a_chain_with_an_oversized_record_is_refused() {
    use triton_attest::handoff::chain::MAX_LINK_LEN;

    let f = fixture(Setup::default());
    let new = moved(&f, &receiving(&f));
    // The approval bytes are outside the sealed chain head and outside both reports.
    let padding = URL_SAFE_NO_PAD.encode(vec![0u8; MAX_LINK_LEN]);
    let json = String::from_utf8(new.links.to_json().unwrap()).unwrap();
    let field = format!(r#""approval":"{padding}""#);
    let json = json.replacen(r#""approval":"""#, &field, 1);
    let err = Records::from_json(json.as_bytes()).unwrap_err();
    assert!(err.to_string().contains("record 0"), "{err}");
    assert!(err.to_string().contains("too long"), "{err}");
}

#[test]
fn a_sender_at_the_last_generation_gives_no_grant() {
    use triton_attest::handoff::chain::MAX_RECORDS;

    let at = |generation| {
        let f = fixture(Setup::default());
        let genesis_hash = f.genesis.hash().unwrap();
        // A boot never gets here without its chain, so the position is set in place.
        f.disk
            .change(&mut |contents| {
                Ok(Role::Holding(State {
                    generation,
                    chain_head: genesis_hash,
                    state_version: 1,
                    ..contents.state().unwrap().clone()
                }))
            })
            .unwrap();
        let role = f.disk.contents().role;
        let services = f.services.clone();
        let (build, disk, reports) = (f.build.clone(), f.disk.clone(), f.reports.clone());
        let started = Sender::start(build, &role, &f.genesis, disk, reports, services, roots());
        let (sender, chain) = started.unwrap();
        Fixture { sender, chain, ..f }
    };
    let last = at(MAX_RECORDS as u64);
    last.denied(&last.same_build().request, "last generation");
    let before = at(MAX_RECORDS as u64 - 1);
    before.grant(&before.same_build().request).unwrap();
}

#[test]
fn a_client_applies_its_policy_to_every_holder_in_the_chain() {
    use triton_attest::handoff::chain::{Holder, Walk};

    let f = fixture(Setup::default());
    let new = moved(&f, &receiving(&f));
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
        .verify(&new.links)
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
    let new = moved(&f, &receiving(&f));
    let hash = f.genesis.hash().unwrap();
    let approvers = chain::Approvers {
        genesis: f.genesis.doc.handoff_authority.clone(),
        known: Vec::new(),
    };
    let dir = &new.disk.dir;
    let load = |state: &State| chain::load_chain(dir, &hash, state, &roots(), &approvers);
    let state = new.disk.state();
    assert_eq!(load(&state).unwrap(), new.links);
    std::fs::write(dir.join(chain::CHAIN_FILE), b"{").unwrap();
    assert!(load(&state).is_err());
    std::fs::remove_file(dir.join(chain::CHAIN_FILE)).unwrap();
    assert!(load(&state).is_err());
    // Generation 0 has the empty chain and needs no file.
    let zero = State::genesis(zeroize::Zeroizing::new(f.tmk), RELEASE);
    assert!(load(&zero).unwrap().records.is_empty());
}

/// The committed list is part of the measured build, and each MEASUREMENT of a listed release sends.
#[test]
fn the_build_compiles_the_committed_predecessors() {
    let committed = include_str!("../../../../handoff/predecessors.json");
    let list = triton_attest::predecessors::Predecessors::parse(committed).unwrap();
    let compiled = Build::compiled("kbs-v0.0.0-dev").unwrap().predecessors;
    assert_eq!(compiled, list.measurements());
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
fn reception(station: Arc<Station>) -> triton_kbs_front::Front {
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

fn sender_context(f: &Fixture) -> crate::front::Served {
    let keys = crate::keys::DerivedKeys::derive(&f.tmk, 0);
    let names = ServerNames::parse("kbs-a.ontriton.io").unwrap();
    let issuer = Issuer::new(&keys, 0, &f.genesis.hash().unwrap(), RELEASE, &names)
        .unwrap()
        .with_chain(f.chain.clone());
    let context = crate::front::Context::new(
        issuer,
        f.reports.clone(),
        roots(),
        f.genesis.to_json().unwrap(),
        crate::front::Limits::default(),
    )
    .with_handoff(f.sender.clone())
    .with_chain(&f.links)
    .unwrap();
    crate::front::Served::Identity(Arc::new(context))
}

/// The public listener answers every handoff path as an unknown one and reaches no key holder
/// state. A VM in receive mode has no public listener.
#[tokio::test(flavor = "multi_thread")]
async fn the_public_listener_has_no_handoff_route() {
    use triton_kbs_front::handoff::*;

    let f = fixture(Setup::default());
    let sender = front(sender_context(&f));
    let public = sender.public.unwrap();
    let station = Arc::new(receiving(&f).boot().unwrap());
    let receiver = reception(station);
    assert!(receiver.public.is_none());
    for path in [
        STATUS_PATH,
        DATA_PATH,
        NONCE_PATH,
        FREEZE_PATH,
        ABORT_PATH,
        GRANT_PATH,
        SETTLE_PATH,
        VOID_PATH,
        OFFER_PATH,
        ACCEPT_PATH,
    ] {
        for method in ["GET", "POST", "PUT", "HEAD"] {
            let answer = call(&public, method, path, b"{}".to_vec()).await;
            assert_eq!(answer, (404, Vec::new()), "{method} {path}");
        }
        // Each path is on the handoff listener of a sender or of a receiver.
        let mut found = 0;
        for routes in [&sender.handoff, &receiver.handoff] {
            for method in ["GET", "POST"] {
                found += u32::from(call(routes, method, path, vec![]).await.0 != 404);
            }
        }
        assert_ne!(found, 0, "{path}");
    }
    assert_eq!(f.disk.state().grants, 0);
}

/// The handoff listener has the handoff routes and no other.
#[tokio::test(flavor = "multi_thread")]
async fn the_handoff_listener_has_no_public_route() {
    let f = fixture(Setup::default());
    let handoff = front(sender_context(&f)).handoff;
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

/// The driver's messages through the routes of both fronts, then the chain route of the new VM.
#[tokio::test(flavor = "multi_thread")]
async fn a_driver_relays_a_handoff_between_two_fronts() {
    use triton_kbs_front::handoff::*;

    let b64 = |text: &str| URL_SAFE_NO_PAD.decode(text).unwrap();
    let f = fixture(Setup::default());
    let sender = front(sender_context(&f));
    let (public, old) = (sender.public.unwrap(), sender.handoff);
    let vm = receiving(&f);
    let station = Arc::new(vm.boot().unwrap());
    let new = reception(station.clone()).handoff;
    let status = async |routes| -> StatusResponse {
        let (code, body) = call(routes, "GET", STATUS_PATH, vec![]).await;
        assert_eq!(code, 200);
        serde_json::from_slice(&body).unwrap()
    };

    let (code, body) = call(&public, "GET", triton_kbs_front::chain::PATH, vec![]).await;
    assert_eq!(code, 200);
    assert!(Records::from_json(&body).unwrap().records.is_empty());
    assert_eq!(status(&old).await.phase, "serving");
    assert_eq!(status(&new).await.phase, "receiving");
    // No grant and no data before a freeze.
    let none = format!("{DATA_PATH}?snapshot={}&from=0", "0".repeat(32));
    assert_eq!(call(&old, "GET", &none, vec![]).await.0, 403);
    assert_eq!(call(&old, "POST", FREEZE_PATH, vec![]).await.0, 204);
    let frozen = status(&old).await;
    assert_eq!(frozen.phase, "frozen");
    let data = format!("{DATA_PATH}?snapshot={}&from=0", frozen.snapshot);
    let (code, pieces) = call(&old, "GET", &data, vec![]).await;
    let count = pieces.len().div_ceil(stream::PIECE) as u64;
    assert_eq!((code, count), (200, frozen.pieces));
    // A part of the data, and then all of it again.
    let part = pieces[..2 * stream::PIECE].to_vec();
    assert_eq!(call(&new, "POST", &data, part).await.0, 204);
    assert_eq!(status(&new).await.pieces, 2);
    assert_eq!(call(&new, "POST", &data, pieces).await.0, 204);
    let held = status(&new).await;
    assert_eq!(
        (held.pieces, held.snapshot),
        (frozen.pieces, frozen.snapshot)
    );
    for bad in ["", "?snapshot=00&from=0", "?from=0"] {
        let uri = format!("{DATA_PATH}{bad}");
        assert_eq!(call(&old, "GET", &uri, vec![]).await.0, 400, "{bad}");
        assert_eq!(call(&new, "POST", &uri, vec![]).await.0, 400, "{bad}");
    }

    let (_, body) = call(&old, "GET", NONCE_PATH, vec![]).await;
    let nonce: NonceResponse = serde_json::from_slice(&body).unwrap();
    let id = &f.genesis.doc.genesis_id;
    let uri = format!("{OFFER_PATH}?genesis_id={id}&nonce={}", nonce.nonce);
    let (code, body) = call(&new, "GET", &uri, vec![]).await;
    assert_eq!(code, 200);
    let offer: OfferResponse = serde_json::from_slice(&body).unwrap();
    let json = serde_json::to_vec(&GrantRequest {
        offer: offer.offer,
        report: offer.report,
        vcek: offer.vcek,
        ..GrantRequest::default()
    })
    .unwrap();
    let (code, body) = call(&old, "POST", GRANT_PATH, json.clone()).await;
    assert_eq!(code, 200);
    // The used nonce gets 403 and an empty body.
    let replay = call(&old, "POST", GRANT_PATH, json).await;
    assert_eq!(replay, (403, Vec::new()));
    let grant: GrantResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(status(&old).await.record, grant.record);
    assert_eq!(call(&old, "POST", ABORT_PATH, vec![]).await.0, 403);
    let accept = AcceptRequest {
        record: grant.record,
        report: grant.report,
        vcek: grant.vcek,
        sealed: grant.sealed,
        ..AcceptRequest::default()
    };
    // A changed record gets 403 and leaves the receiver open for the true grant.
    let mut record = b64(&accept.record);
    record[10] ^= 1;
    let changed = AcceptRequest {
        record: URL_SAFE_NO_PAD.encode(record),
        ..accept.clone()
    };
    let json = serde_json::to_vec(&changed).unwrap();
    assert_eq!(call(&new, "POST", ACCEPT_PATH, json).await.0, 403);
    assert!(!station.accepted());
    let json = serde_json::to_vec(&accept).unwrap();
    assert_eq!(call(&new, "POST", ACCEPT_PATH, json).await.0, 204);
    assert!(station.accepted());

    // The new VM serves the chain, and its last record settles the sender.
    let holder = vm.serve();
    assert_eq!(holder.disk.data(), f.disk.data());
    let serving = front(sender_context(&holder)).public.unwrap();
    let (code, body) = call(&serving, "GET", triton_kbs_front::chain::PATH, vec![]).await;
    assert_eq!(code, 200);
    let served = Records::from_json(&body).unwrap();
    assert_eq!(served, holder.links);
    let last = &served.records[0];
    last.verify_reports(&roots()).unwrap();
    let request = SettleRequest::encode(&last.accept_report, &last.accept_vcek);
    let json = serde_json::to_vec(&request).unwrap();
    assert_eq!(call(&old, "POST", SETTLE_PATH, json).await.0, 204);
    assert_eq!(status(&old).await.phase, "accepted");
    let json = serde_json::to_vec(&VoidRequest::encode(b"{}", &[0; 96])).unwrap();
    assert_eq!(call(&old, "POST", VOID_PATH, json).await.0, 403);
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
    let new = moved(&f, &receiving(&f));
    let end = walk_end(&f, &new.links, &[], None).unwrap();
    assert_eq!(end.generation, 1);
    assert_eq!(end.head, new.links.head().unwrap());
    assert_eq!(end.release, RELEASE);
    assert_eq!(end.handoff_authority, f.genesis.doc.handoff_authority);
    assert!(!end.steps[0].upgrade);
    // The empty chain ends at genesis.
    let empty = Records {
        genesis: new.links.genesis,
        records: Vec::new(),
    };
    let start = walk_end(&f, &empty, &[], None).unwrap();
    assert_eq!((start.generation, start.head), (0, new.links.genesis));

    // A record whose receiver names another authority, signed for both reports.
    let mut record = Record::from_canonical_json(&new.links.records[0].record).unwrap();
    record.to.handoff_authority = "cd".repeat(64);
    let resigned = resign(&record);
    let other = Records {
        records: vec![resigned],
        ..new.links.clone()
    };
    let err = walk_end(&f, &other, &[], None).unwrap_err();
    assert!(err.to_string().contains("another build"), "{err}");
    // A sender that is not the genesis instance.
    record = Record::from_canonical_json(&new.links.records[0].record).unwrap();
    record.from.release = "kbs-v9.0.0".into();
    record.to.release = "kbs-v9.0.0".into();
    let other = Records {
        records: vec![resign(&record)],
        ..new.links.clone()
    };
    let err = walk_end(&f, &other, &[], None).unwrap_err();
    assert!(err.to_string().contains("not the instance"), "{err}");
    // The chain of another genesis.
    let foreign = Records {
        genesis: [5; 64],
        ..new.links.clone()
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
    let old = ReportFields::default().measurement;
    let new = moved_with(&f, &next_receiver(&f, vec![old]), upgrade);
    let descriptor = f.sender.build.descriptor.clone();
    let published = |entry: &SuccessorEntry| Measurements {
        measurements: vec![entry.measurement],
        policy: entry.policy,
    };
    let signed = published(&successor);
    let good = || Some((NEXT, signed.clone()));
    let end = walk_end(&f, &new.links, std::slice::from_ref(&descriptor), good()).unwrap();
    assert!(end.steps[0].upgrade);
    assert_eq!(end.release, NEXT);
    assert_eq!(end.measurement, hex::encode(NEXT_MEASUREMENT));

    let err = |chain: &Records, authorities: &[Descriptor], signed| {
        walk_end(&f, chain, authorities, signed)
            .unwrap_err()
            .to_string()
    };
    // An authority that this client does not know, or one without an approval key.
    assert!(err(&new.links, &[], good()).contains("unknown"));
    let pipeline_only = authority::descriptor_with(None);
    assert!(err(&new.links, &[pipeline_only], good()).contains("unknown"));
    // The signed release: missing, or with another MEASUREMENT.
    assert!(err(&new.links, std::slice::from_ref(&descriptor), None).contains("missing"));
    let other = Measurements {
        measurements: vec![[0x33; 48]],
        ..signed.clone()
    };
    assert!(
        err(
            &new.links,
            std::slice::from_ref(&descriptor),
            Some((NEXT, other))
        )
        .contains("the MEASUREMENT of the release")
    );
    // An approval by another key.
    let mut forged = new.links.clone();
    let stranger = SigningKey::from_slice(&[0x29; 48]).unwrap();
    forged.records[0].approval = sign(&stranger, &successor);
    assert!(err(&forged, std::slice::from_ref(&descriptor), good()).contains("does not verify"));
    // An entry swapped out of the link.
    let mut swapped = new.links.clone();
    swapped.records[0].entry = super::successor(&f, NEXT, [0x33; 48])
        .canonical_json()
        .unwrap();
    assert!(err(&swapped, std::slice::from_ref(&descriptor), good()).contains("another entry"));

    // A chain whose record names `other`, approved and signed like the real one.
    let base = Record::from_canonical_json(&new.links.records[0].record).unwrap();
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
            ..new.links.records[0].clone()
        };
        let chain = Records {
            records: vec![link],
            ..new.links.clone()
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
    let vm = receiving(&f);
    let station = vm.boot().unwrap();
    let request = request(&f, &station);
    let granted = f.grant(&request).unwrap();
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
    let accept = accept_of(&past, &request);
    not_accepted(&vm, &station, &accept, "past the last generation");
    station.accept(&accept_of(&granted, &request)).unwrap();
}
