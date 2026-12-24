//! A sender and a receiver, each on its own disk: the moves that work and each refusal.

use std::collections::BTreeMap;
use std::path::PathBuf;

use p384::ecdsa::signature::Signer as _;
use p384::ecdsa::{Signature, SigningKey};
use triton_attest::GuestPolicy;
use triton_attest::testing::{self, ReportFields, turin};
use triton_attest::trust::{Signed, message};

use super::receive::Station;
use super::*;
use crate::boot::{self, Blank, GENESIS_FILE};
use crate::doubles::{FakeDisk, FakePsp};

const RELEASE: &str = "kbs-v1.2.3";
const NEXT: &str = "kbs-v1.3.0";
const NEXT_MEASUREMENT: [u8; 48] = [0x22; 48];
/// Longer than one piece.
const LONG: usize = 100_000;

/// A VM without its state: its chip, its build and its data disk. It outlives a reboot.
struct Vm {
    disk: Mutex<(FakeDisk, FakePsp)>,
    fields: ReportFields,
    turin: bool,
    dir: PathBuf,
    frozen: AtomicBool,
}

impl Drop for Vm {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl ReportSource for Vm {
    fn report(&self, report_data: &[u8; 64]) -> Result<Evidence> {
        let fields = ReportFields {
            report_data: *report_data,
            ..self.fields.clone()
        };
        let (report, vcek) = if self.turin {
            (turin::signed_report(&fields), turin::VCEK_DER)
        } else {
            (testing::signed_report(&fields), testing::VCEK_DER)
        };
        Ok(Evidence {
            report,
            vcek: vcek.to_vec(),
        })
    }
}

impl Sealed for Vm {
    fn change(
        &self,
        apply: &mut dyn FnMut(&Role) -> Result<Role>,
    ) -> std::result::Result<(), NoChange> {
        let inner = self.disk.lock().unwrap();
        boot::change(&inner.0, &inner.1, &self.me(), &self.least(), apply)
    }

    fn dir(&self) -> &Path {
        &self.dir
    }
}

impl Services for Vm {
    fn freeze(&self) -> Result<()> {
        self.frozen.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn thaw(&self) {
        self.frozen.store(false, Ordering::SeqCst);
    }
}

fn floor(product: Product) -> Tcb {
    match product {
        Product::Turin => turin::TCB,
        _ => testing::TCB,
    }
}

fn rules() -> Rules {
    Rules {
        roots: testing::roots().and(turin::roots()),
        key: *testing::approval_key().verifying_key(),
        floor,
    }
}

impl Vm {
    fn new(fields: ReportFields, turin: bool) -> Arc<Self> {
        let name = hex::encode(&crate::keys::generate_secret().unwrap()[..8]);
        let dir = std::env::temp_dir().join(format!("triton-kbs-handoff-{name}"));
        std::fs::create_dir(&dir).unwrap();
        let mut fields = fields;
        if turin {
            fields = ReportFields {
                measurement: fields.measurement,
                ..turin::fields()
            };
        }
        let raw = if turin {
            turin::signed_report(&fields)
        } else {
            testing::signed_report(&fields)
        };
        // A VM with a refused report still gets a disk here, so that its messages can be made.
        let me = Identity::from_report(&raw).unwrap();
        Arc::new(Self {
            disk: Mutex::new((FakeDisk::new(dir.clone()), FakePsp::new([0x5a; 32], &me))),
            fields,
            turin,
            dir,
            frozen: AtomicBool::new(false),
        })
    }

    fn me(&self) -> Identity {
        Identity::from_report(&self.report(&[0; 64]).unwrap().report).unwrap()
    }

    fn least(&self) -> Tcb {
        Tcb::from_raw([0; 8], self.turin).unwrap()
    }

    fn boot(&self, blank: Blank<'_>) -> Role {
        let inner = self.disk.lock().unwrap();
        let header = boot::read_header(&inner.0).unwrap();
        let me = self.me();
        let least = self.least();
        boot::start(&inner.0, &header, &inner.1, &me, RELEASE, &least, blank)
            .unwrap()
            .contents
            .role
    }

    /// The sender of this disk after a boot. A new disk runs genesis of series a.
    fn sender(self: &Arc<Self>) -> Arc<Sender> {
        let role = self.boot(Blank::Genesis(Some("a")));
        let granted = matches!(role, Role::Granted(_));
        self.frozen.store(granted, Ordering::SeqCst);
        Sender::start(rules(), &role, self.clone(), self.clone(), self.clone()).unwrap()
    }

    /// The receiver of this disk after a boot. The host passed the label `series`.
    fn station(self: &Arc<Self>, series: &str) -> Station {
        let Role::Receiving(key) = self.boot(Blank::Receive) else {
            panic!("the disk does not wait for an identity");
        };
        Station::start(
            rules(),
            key,
            self.clone(),
            self.clone(),
            Some(series.into()),
        )
        .unwrap()
    }

    fn tmk(&self) -> Tmk {
        self.boot(Blank::Receive).tmk().unwrap().clone()
    }

    fn put(&self, path: &str, content: &[u8]) {
        let path = self.dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn read(&self, path: &str) -> Vec<u8> {
        std::fs::read(self.dir.join(path)).unwrap()
    }
}

/// A VM of [`RELEASE`] that serves series a and holds some data.
fn serving() -> (Arc<Vm>, Arc<Sender>) {
    let vm = Vm::new(ReportFields::default(), false);
    let sender = vm.sender();
    vm.put("trustee/default/key/one", b"secret one");
    vm.put("trustee/default/key/long", &[7; LONG]);
    (vm, sender)
}

fn blank() -> (Arc<Vm>, Station) {
    receiver(ReportFields::default())
}

fn receiver(fields: ReportFields) -> (Arc<Vm>, Station) {
    let vm = Vm::new(fields, false);
    let station = vm.station("a");
    (vm, station)
}

fn upgraded() -> ReportFields {
    ReportFields {
        measurement: NEXT_MEASUREMENT,
        ..ReportFields::default()
    }
}

/// The trust document that lists these releases, signed with `key`.
fn document_by(key: &SigningKey, releases: &[(&str, [u8; 48])]) -> Document {
    let release = |(tag, measurement): &(&str, [u8; 48])| {
        let policy = GuestPolicy(0x30000);
        let measurement = *measurement;
        (
            (*tag).to_owned(),
            Release {
                measurement,
                policy,
            },
        )
    };
    let signed = Signed::new(1, releases.iter().map(release).collect(), BTreeMap::new());
    let json = signed.canonical_json().unwrap();
    let signature: Signature = key.sign(&message(&json));
    Document {
        json,
        signature: signature.to_bytes().to_vec(),
    }
}

fn document(releases: &[(&str, [u8; 48])]) -> Document {
    document_by(&testing::approval_key(), releases)
}

fn both() -> Document {
    document(&[(RELEASE, [0x11; 48]), (NEXT, NEXT_MEASUREMENT)])
}

/// Freezes the sender and moves every piece.
fn copy(sender: &Sender, station: &Station) {
    sender.freeze().unwrap();
    let status = sender.status().unwrap();
    for index in 0..status.pieces {
        let piece = sender.piece(&status.snapshot, index).unwrap();
        station.take(&status.snapshot, index, &piece).unwrap();
    }
}

fn hand_over(sender: &Sender, station: &Station, document: &Document) -> Answer<()> {
    copy(sender, station);
    let granted = sender.grant(&station.offer()?, document)?;
    station.accept(&granted, document)
}

/// The receiver holds the identity and the data, and it can hand them on.
fn check_moved(from: &Vm, to: &Arc<Vm>) {
    assert_eq!(from.tmk(), to.tmk());
    for path in [
        GENESIS_FILE,
        "trustee/default/key/one",
        "trustee/default/key/long",
    ] {
        assert_eq!(from.read(path), to.read(path), "{path}");
    }
    assert_eq!(to.sender().status().unwrap().phase, Phase::Serving);
}

fn why<T: std::fmt::Debug>(answer: Answer<T>) -> String {
    match answer.unwrap_err() {
        Refused::Denied(why) => why,
        other => panic!("{other}"),
    }
}

#[test]
fn the_same_build_takes_the_identity_and_its_data_without_a_document() {
    let (old, sender) = serving();
    let (new, station) = blank();
    hand_over(&sender, &station, &Document::default()).unwrap();
    assert!(station.accepted());
    check_moved(&old, &new);
    assert!(why(station.offer()).contains("holds the identity"));

    // The sender never serves writes again, also after a reboot.
    for sender in [sender, old.sender()] {
        assert_eq!(sender.status().unwrap().phase, Phase::Granted);
        assert!(why(sender.abort()).contains("gave the identity away"));
        assert!(old.frozen.load(Ordering::SeqCst));
    }
}

#[test]
fn an_upgrade_moves_to_the_other_cpu_generation_and_on() {
    let (old, sender) = serving();
    let new = Vm::new(upgraded(), true);
    hand_over(&sender, &new.station("a"), &both()).unwrap();
    check_moved(&old, &new);
    let third = Vm::new(upgraded(), false);
    hand_over(&new.sender(), &third.station("a"), &Document::default()).unwrap();
    check_moved(&old, &third);
}

/// The first receiver is lost, before or after its grant left. A new one takes its place.
#[test]
fn a_granted_sender_hands_over_to_a_new_receiver() {
    let (old, sender) = serving();
    let (_, lost) = blank();
    copy(&sender, &lost);
    sender
        .grant(&lost.offer().unwrap(), &Document::default())
        .unwrap();
    let (new, station) = blank();
    hand_over(&sender, &station, &Document::default()).unwrap();
    check_moved(&old, &new);
    let (new, station) = blank();
    hand_over(&old.sender(), &station, &Document::default()).unwrap();
    check_moved(&old, &new);
}

#[test]
fn an_abort_lets_the_writes_go_on() {
    let (old, sender) = serving();
    let (_, station) = blank();
    copy(&sender, &station);
    assert!(old.frozen.load(Ordering::SeqCst));
    sender.abort().unwrap();
    assert!(!old.frozen.load(Ordering::SeqCst));
    assert_eq!(sender.status().unwrap().phase, Phase::Serving);
    // The offer names data that the sender no longer freezes.
    let offer = station.offer().unwrap();
    assert!(why(sender.grant(&offer, &Document::default())).contains("no data"));
    sender.freeze().unwrap();
    assert!(why(sender.grant(&offer, &Document::default())).contains("does not hold the data"));
}

#[test]
fn both_sides_need_a_signed_document_that_lists_an_upgrade() {
    let (_, sender) = serving();
    let (_, station) = receiver(upgraded());
    copy(&sender, &station);
    let offer = station.offer().unwrap();
    let granted = sender.grant(&offer, &both()).unwrap();
    let old = (RELEASE, [0x11; 48]);
    let other = SigningKey::from_slice(&[7; 48]).unwrap();
    for (document, reason) in [
        (Document::default(), "needs the signed trust document"),
        (
            document_by(&other, &[old, (NEXT, NEXT_MEASUREMENT)]),
            "does not verify",
        ),
        (document(&[old]), "not an approved release"),
        (
            document(&[(NEXT, NEXT_MEASUREMENT)]),
            "not an approved release",
        ),
        (
            document(&[old, ("kbs-v1.2.2", NEXT_MEASUREMENT)]),
            "not newer",
        ),
    ] {
        for text in [
            why(sender.grant(&offer, &document)),
            why(station.accept(&granted, &document)),
        ] {
            assert!(text.contains(reason), "{text}");
        }
    }
    assert!(!station.accepted());
    station.accept(&granted, &both()).unwrap();
}

/// The other side is a genuine, confidential VM at the minimum TCB, and its report binds what
/// it sent.
#[test]
fn both_sides_check_the_report_of_the_other() {
    let (old, sender) = serving();
    let (_, station) = blank();
    copy(&sender, &station);
    let offer = station.offer().unwrap();
    let none = Document::default();
    let granted = sender.grant(&offer, &none).unwrap();

    let low = Tcb {
        snp: testing::TCB.snp - 1,
        ..testing::TCB
    };
    let good = ReportFields::default;
    let offered = offer_report_data(&offer.data, &offer.key);
    let bound = grant_report_data(&granted.sealed);
    for (fields, reason) in [
        (
            ReportFields {
                committed_tcb: low,
                ..good()
            },
            "the committed TCB",
        ),
        (
            ReportFields {
                launch_tcb: Some(low),
                ..good()
            },
            "the launch TCB",
        ),
        (
            ReportFields {
                policy: 0xb0000,
                ..good()
            },
            "",
        ),
        (ReportFields { vmpl: 1, ..good() }, "VMPL"),
        (
            ReportFields {
                host_data: [1; 32],
                ..good()
            },
            "HOST_DATA",
        ),
    ] {
        let report = |report_data| {
            testing::signed_report(&ReportFields {
                report_data,
                ..fields.clone()
            })
        };
        let offer = Offer {
            report: report(offered),
            ..offer.clone()
        };
        let granted = Granted {
            report: report(bound),
            ..granted.clone()
        };
        for text in [
            why(sender.grant(&offer, &none)),
            why(station.accept(&granted, &none)),
        ] {
            assert!(text.contains(reason), "{text}");
        }
    }

    // A changed message, a changed signature and a report of the wrong kind.
    let mut forged = offer.clone();
    forged.data[0] ^= 1;
    assert!(why(sender.grant(&forged, &none)).contains("does not bind"));
    let mut forged = offer.clone();
    forged.key = Vm::station(&Vm::new(good(), false), "a")
        .offer()
        .unwrap()
        .key;
    assert!(why(sender.grant(&forged, &none)).contains("does not bind"));
    let mut forged = offer.clone();
    forged.report[0x90] ^= 1;
    sender.grant(&forged, &none).unwrap_err();
    let mut forged = granted.clone();
    forged.sealed[100] ^= 1;
    assert!(why(station.accept(&forged, &none)).contains("does not bind"));
    let mut forged = granted.clone();
    forged.report = old.report(&offered).unwrap().report;
    assert!(why(station.accept(&forged, &none)).contains("does not bind"));
    station.accept(&granted, &none).unwrap();
}

#[test]
fn a_grant_opens_for_its_receiver_its_data_and_its_series_alone() {
    let none = Document::default();
    let (_, sender) = serving();
    let (disk, station) = blank();
    copy(&sender, &station);
    let granted = sender.grant(&station.offer().unwrap(), &none).unwrap();

    // Another receiver with the same data.
    let (_, other) = blank();
    copy(&sender, &other);
    other.accept(&granted, &none).unwrap_err();
    // The same receiver with other data.
    station.take(&[1; 16], 0, &[0; 32]).unwrap();
    station.accept(&granted, &none).unwrap_err();
    copy(&sender, &station);
    // A host that expects another series.
    station.offer().unwrap();
    let wrong = disk.station("b");
    assert!(why(wrong.accept(&granted, &none)).contains("series"));
    // The right one still accepts, after a reboot.
    disk.station("a").accept(&granted, &none).unwrap();
}

#[test]
fn the_own_report_must_pass_the_check_of_the_other_side() {
    let (_, station) = receiver(ReportFields {
        reported_tcb: Tcb {
            snp: testing::TCB.snp - 1,
            ..testing::TCB
        },
        ..ReportFields::default()
    });
    assert!(matches!(station.offer(), Err(Refused::Failed(_))));
}

/// Runs `step` on this thread, which loses power after `writes` writes.
fn stopped<T>(writes: u32, step: impl FnOnce() -> T) -> T {
    boot::WRITES_LEFT.set(Some(writes));
    let out = step();
    boot::WRITES_LEFT.set(None);
    out
}

/// The sender stops at each write of a grant. It gave no grant then, and the handoff runs again.
#[test]
fn a_sender_that_stops_at_any_write_keeps_the_identity() {
    let none = Document::default();
    for writes in 0.. {
        let (old, sender) = serving();
        let tmk = old.tmk();
        let (new, station) = blank();
        copy(&sender, &station);
        let offer = station.offer().unwrap();
        let answer = stopped(writes, || sender.grant(&offer, &none));
        if answer.is_ok() {
            assert_eq!(writes, 2, "one write for each slot");
            return;
        }
        // This boot does nothing more.
        assert!(matches!(sender.abort(), Err(Refused::Failed(_))));
        assert_eq!(old.tmk(), tmk);
        hand_over(&old.sender(), &station, &none).unwrap();
        check_moved(&old, &new);
    }
}

/// The receiver stops at each write of an acceptance. It then holds the identity with its data,
/// or it is the same receiver and accepts the same grant.
#[test]
fn a_receiver_that_stops_at_any_write_accepts_again() {
    let none = Document::default();
    for writes in 0.. {
        let (old, sender) = serving();
        let (new, station) = blank();
        copy(&sender, &station);
        let granted = sender.grant(&station.offer().unwrap(), &none).unwrap();
        let answer = stopped(writes, || station.accept(&granted, &none));
        if matches!(new.boot(Blank::Receive), Role::Receiving(_)) {
            assert!(answer.is_err());
            new.station("a").accept(&granted, &none).unwrap();
        }
        check_moved(&old, &new);
        if answer.is_ok() {
            assert!(writes > 5, "{writes}");
            return;
        }
    }
}
