//! Sealing, boot and RA-TLS tests with the doubles, verified end to end by `triton-attest`.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_rustls::TlsConnector;
use triton_attest::testing::{self, ReportFields};
use triton_attest::{Allowlist, Expectations, Tcb, verify_evidence, verify_leaf};
use x509_cert::der::{Decode as _, Encode as _};

use crate::boot::{self, Blank, GENESIS_FILE, Header, Origin};
use crate::disk::Storage as _;
use crate::doubles::{FakeDisk, FakePsp, FakeReports};
use crate::header::Slot;
use crate::keys::DerivedKeys;
use crate::ratls::{Issuer, ServerNames};
use crate::seal::{self, Contents, Identity, Role, Tmk};
use crate::snp::{Evidence, ReportSource};
use crate::{Error, front, header};
use triton_kbs_front::evidence::{self, EvidenceResponse};
use triton_kbs_front::{config, genesis, keyd, proxy, tls};

const CHIP: [u8; 32] = [0x5a; 32];
const RELEASE: &str = "kbs-v0.1.0";
const ZERO_TCB: Tcb = Tcb {
    bootloader: 0,
    tee: 0,
    snp: 0,
    microcode: 0,
    fmc: None,
};

fn tcb_snp(snp: u8) -> Tcb {
    Tcb {
        snp,
        ..testing::TCB
    }
}

fn identity(fields: &ReportFields) -> Identity {
    Identity::from_report(
        &FakeReports::new(fields.clone())
            .report(&[0; 64])
            .unwrap()
            .report,
    )
    .unwrap()
}

fn tmk() -> Tmk {
    zeroize::Zeroizing::new([0x42; 32])
}

fn contents() -> Contents {
    Contents {
        disk: zeroize::Zeroizing::new([0x24; 32]),
        role: Role::Holding(tmk()),
    }
}

/// The TMK that the contents hold.
fn held(contents: &Contents) -> &Tmk {
    contents.role.tmk().unwrap()
}

/// A fresh boot of `disk`. A blank one runs genesis of series a.
fn boot_disk(disk: &FakeDisk, psp: &FakePsp, me: &Identity) -> crate::Result<boot::Booted> {
    let header = boot::read_header(disk)?;
    let blank = Blank::Genesis(Some("a"));
    boot::start(disk, &header, psp, me, RELEASE, &ZERO_TCB, blank)
}

#[test]
fn identity_from_the_public_milan_report() {
    let hex = include_str!("../../../crates/triton-attest/tests/data/report_milan.hex");
    let me = Identity::from_report(&hex::decode(hex.trim()).unwrap()).unwrap();
    assert_eq!(me.policy, 0x30000);
    assert_eq!(me.committed_tcb, [3, 0, 0, 0, 0, 0, 8, 0x73]);
    assert!(!me.turin);
    assert_eq!(
        hex::encode(me.measurement),
        "7a1e5c266c0108dbc9bb94fa926951320940915d0aafb42464bd88b579ea158d3e1a0dc39b2c60bd95b9c480cd81841f"
    );
}

#[test]
fn seal_round_trips() {
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let blob = seal::seal(&psp, &me, &contents(), 1).unwrap();
    let out = seal::unseal(&psp, &me, &ZERO_TCB, &blob).unwrap();
    assert_eq!(out.contents, contents());
    assert_eq!((out.generation, out.tcb_moved), (1, false));
    // A second seal of the same state uses a new nonce.
    assert_ne!(seal::seal(&psp, &me, &contents(), 1).unwrap(), blob);
}

#[test]
fn any_tampered_byte_fails() {
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let blob = seal::seal(&psp, &me, &contents(), 1).unwrap();
    for i in 0..blob.len() {
        let mut bad = blob.clone();
        bad[i] ^= 0x01;
        assert!(
            seal::unseal(&psp, &me, &ZERO_TCB, &bad).is_err(),
            "byte {i}"
        );
    }
    assert!(seal::unseal(&psp, &me, &ZERO_TCB, &blob[..blob.len() - 1]).is_err());
}

#[test]
fn other_build_or_policy_cannot_unseal() {
    let fields = ReportFields::default();
    let me = identity(&fields);
    let blob = seal::seal(&FakePsp::new(CHIP, &me), &me, &contents(), 1).unwrap();
    for other in [
        ReportFields {
            measurement: [0x22; 48],
            ..fields.clone()
        },
        ReportFields {
            policy: 0x130000,
            ..fields.clone()
        },
    ] {
        let them = identity(&other);
        let err = seal::unseal(&FakePsp::new(CHIP, &them), &them, &ZERO_TCB, &blob).unwrap_err();
        assert!(matches!(err, Error::OtherBuild(_)), "{err}");
    }
}

#[test]
fn other_chip_cannot_unseal() {
    let me = identity(&ReportFields::default());
    let blob = seal::seal(&FakePsp::new(CHIP, &me), &me, &contents(), 1).unwrap();
    let err = seal::unseal(&FakePsp::new([0x5b; 32], &me), &me, &ZERO_TCB, &blob).unwrap_err();
    assert!(matches!(err, Error::Unseal), "{err}");
}

#[test]
fn debug_policy_is_refused() {
    let raw = testing::signed_report(&ReportFields {
        policy: 0x30000 | triton_attest::GuestPolicy::DEBUG,
        ..ReportFields::default()
    });
    assert!(Identity::from_report(&raw).is_err());
}

#[test]
fn firmware_update_reseals_under_the_new_tcb() {
    let old = identity(&ReportFields {
        committed_tcb: tcb_snp(8),
        ..ReportFields::default()
    });
    let blob = seal::seal(&FakePsp::new(CHIP, &old), &old, &contents(), 1).unwrap();

    let new = identity(&ReportFields {
        committed_tcb: tcb_snp(9),
        ..ReportFields::default()
    });
    let psp = FakePsp::new(CHIP, &new);
    let out = seal::unseal(&psp, &new, &ZERO_TCB, &blob).unwrap();
    assert_eq!(out.contents, contents());
    assert!(out.tcb_moved);
    let resealed = seal::seal(&psp, &new, &out.contents, 2).unwrap();
    let again = seal::unseal(&psp, &new, &ZERO_TCB, &resealed).unwrap();
    assert_eq!((again.generation, again.tcb_moved), (2, false));
    // Firmware at the old TCB cannot open the new seal, and the PSP is never asked.
    let err = seal::unseal(&FailingPsp, &old, &ZERO_TCB, &resealed).unwrap_err();
    assert!(
        matches!(&err, Error::Seal(m) if m.contains("above the committed TCB")),
        "{err}"
    );
}

/// A PSP whose every request fails, as a broken or busy firmware would.
struct FailingPsp;

impl crate::snp::DerivedKeySource for FailingPsp {
    fn derived_key(
        &self,
        _: &crate::snp::KeyRequest,
    ) -> crate::Result<zeroize::Zeroizing<[u8; 32]>> {
        Err(Error::Firmware("SNP_GET_DERIVED_KEY status 0x16".into()))
    }
}

#[test]
fn firmware_errors_during_unseal_are_fatal_and_never_skip_a_slot() {
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let blob = seal::seal(&psp, &me, &contents(), 1).unwrap();
    let err = seal::unseal(&FailingPsp, &me, &ZERO_TCB, &blob).unwrap_err();
    assert!(matches!(err, Error::Firmware(_)), "{err}");

    // Two good slots: a firmware error on the newest stops the boot instead of trying the older.
    let d = disk();
    let (a, b) = (sealed_slot(&psp, &me, 1, 1), sealed_slot(&psp, &me, 2, 2));
    set_slot(&d, Slot::A, a);
    set_slot(&d, Slot::B, b);
    let err = boot::boot(&d, &sealed(&d).unwrap(), &FailingPsp, &me, &ZERO_TCB).unwrap_err();
    assert!(matches!(err, Error::Firmware(_)), "{err}");
    assert_eq!((slot(&d, Slot::A), slot(&d, Slot::B)), (a, b));
}

#[test]
fn seal_below_the_minimum_tcb_is_refused() {
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let blob = seal::seal(&psp, &me, &contents(), 1).unwrap();
    let err = seal::unseal(&psp, &me, &tcb_snp(9), &blob).unwrap_err();
    assert!(matches!(err, Error::Seal(_)), "{err}");
}

fn disk() -> FakeDisk {
    FakeDisk::new(tempdir())
}

fn sealed(disk: &FakeDisk) -> crate::Result<boot::Slots> {
    match boot::read_header(disk)? {
        Header::Sealed(slots) => Ok(slots),
        Header::Blank => panic!("the header is blank"),
    }
}

fn reboot(disk: &FakeDisk, psp: &FakePsp, me: &Identity) -> crate::Result<boot::Booted> {
    boot::boot(disk, &sealed(disk)?, psp, me, &ZERO_TCB)
}

fn slot(disk: &FakeDisk, s: Slot) -> [u8; header::SECTOR] {
    disk.slots.borrow()[s as usize]
}

fn set_slot(disk: &FakeDisk, s: Slot, sector: [u8; header::SECTOR]) {
    disk.slots.borrow_mut()[s as usize] = sector;
}

fn sealed_slot(psp: &FakePsp, me: &Identity, slot_gen: u64, seal_gen: u64) -> [u8; header::SECTOR] {
    header::encode(
        slot_gen,
        &seal::seal(psp, me, &contents(), seal_gen).unwrap(),
    )
    .unwrap()
}

/// A slot whose blob no longer opens: one flipped byte in the GCM nonce.
fn broken(mut sector: [u8; header::SECTOR]) -> [u8; header::SECTOR] {
    sector[24 + 100] ^= 1;
    sector
}

#[test]
fn a_blank_disk_runs_genesis_once_then_unseals() {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let header = boot::read_header(&disk).unwrap();
    assert!(matches!(header, Header::Blank));
    assert!(disk.opens.borrow().is_empty() && disk.writes.borrow().is_empty());

    let first = boot_disk(&disk, &psp, &me).unwrap();
    assert_eq!(first.origin, Origin::Genesis);
    assert_eq!((first.slot, first.generation), (Slot::A, 1));
    assert_eq!(*disk.opens.borrow(), [true]);
    // The header is written last, slot A after slot B.
    assert_eq!(*disk.writes.borrow(), [Slot::B, Slot::A]);

    let header = boot::read_header(&disk).unwrap();
    assert!(matches!(header, Header::Sealed(_)));
    let again = boot_disk(&disk, &psp, &me).unwrap();
    assert_eq!(again.origin, Origin::Unsealed { resealed: false });
    assert_eq!(*held(&again.contents), *held(&first.contents));
    assert_eq!(*disk.opens.borrow(), [true, false]);
    assert_eq!(disk.writes.borrow().len(), 2);
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn a_header_that_is_not_blank_never_runs_genesis() {
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let blank = [0u8; header::SECTOR];
    let mut junk = [0u8; header::SECTOR];
    junk[..8].copy_from_slice(b"NOTADISK");
    let mut one_bit = [0u8; header::SECTOR];
    one_bit[300] = 1;
    let other = FakePsp::new([0x01; 32], &me);
    let foreign = sealed_slot(&other, &me, 1, 1);
    // (slot A, slot B, unreadable slot)
    let cases = [
        (blank, blank, Some(Slot::A)),
        (blank, blank, Some(Slot::B)),
        (junk, blank, None),
        (blank, one_bit, None),
        (foreign, blank, None),
        (blank, broken(sealed_slot(&psp, &me, 1, 1)), None),
    ];
    for (i, (a, b, unreadable)) in cases.into_iter().enumerate() {
        let disk = disk();
        set_slot(&disk, Slot::A, a);
        set_slot(&disk, Slot::B, b);
        disk.unreadable.set(unreadable);
        let err = boot_disk(&disk, &psp, &me).unwrap_err();
        assert!(matches!(err, Error::NoUsableSlot), "case {i}: {err}");
        assert!(disk.opens.borrow().is_empty(), "case {i}");
        assert!(disk.writes.borrow().is_empty(), "case {i}");
        assert_eq!(
            (slot(&disk, Slot::A), slot(&disk, Slot::B)),
            (a, b),
            "case {i}"
        );
        std::fs::remove_dir_all(&disk.dir).unwrap();
    }
}

#[test]
fn a_valid_slot_unseals_without_genesis() {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    set_slot(&disk, Slot::B, sealed_slot(&psp, &me, 1, 1));
    disk.open(&crate::keys::disk_key(&contents().disk), true)
        .unwrap();
    let booted = boot_disk(&disk, &psp, &me).unwrap();
    assert_eq!(booted.origin, Origin::Unsealed { resealed: false });
    assert_eq!(*held(&booted.contents), tmk());
    assert_eq!(*disk.opens.borrow(), [true, false]);
    assert!(disk.writes.borrow().is_empty());
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn genesis_once_then_unseal() {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    set_slot(&disk, Slot::B, [0; header::SECTOR]);

    let first = boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB, "a").unwrap();
    let doc = boot::load_genesis(&disk.dir, held(&first)).unwrap();
    assert_eq!((doc.release.as_str(), doc.series.as_str()), (RELEASE, "a"));
    assert_eq!(*disk.writes.borrow(), [Slot::B, Slot::A]);
    assert_eq!(
        header::decode(&slot(&disk, Slot::A))
            .unwrap()
            .unwrap()
            .generation,
        1
    );
    assert_eq!(slot(&disk, Slot::B), [0; header::SECTOR]);

    let booted = reboot(&disk, &psp, &me).unwrap();
    assert_eq!(booted.origin, Origin::Unsealed { resealed: false });
    assert_eq!((booted.slot, booted.generation), (Slot::A, 1));
    assert!(booted.ignored.is_empty());
    assert_eq!(*held(&booted.contents), *held(&first));
    assert_eq!(*disk.opens.borrow(), [true, false]);

    // A second genesis and a seal that does not open both leave the disk alone.
    let before = *disk.slots.borrow();
    let err = boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB, "a").unwrap_err();
    assert!(matches!(err, Error::Genesis(_)), "{err}");
    let other = FakePsp::new([0x01; 32], &me);
    assert!(matches!(
        reboot(&disk, &other, &me),
        Err(Error::NoUsableSlot)
    ));
    assert_eq!(*disk.slots.borrow(), before);
    assert_eq!(disk.opens.borrow().len(), 2);
    assert_eq!(disk.writes.borrow().len(), 2);
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn genesis_refuses_any_non_blank_slot() {
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    for s in Slot::ALL {
        let disk = disk();
        let mut junk = [0u8; header::SECTOR];
        junk[7] = 1;
        set_slot(&disk, s, junk);
        let err = boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB, "a").unwrap_err();
        assert!(matches!(err, Error::Genesis(_)), "{err}");
        assert!(disk.opens.borrow().is_empty() && disk.writes.borrow().is_empty());
        std::fs::remove_dir_all(&disk.dir).unwrap();
    }
}

#[test]
fn slot_selection_matrix() {
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let blank = [0u8; header::SECTOR];
    let mut junk = [0u8; header::SECTOR];
    junk[..8].copy_from_slice(b"NOTADISK");
    let g = |n| sealed_slot(&psp, &me, n, n);
    // (slot A, slot B, expected slot and generation or None for fail closed, ignored count)
    type Case = ([u8; 512], [u8; 512], Option<(Slot, u64)>, usize);
    let cases: Vec<Case> = vec![
        (g(1), blank, Some((Slot::A, 1)), 0),
        (blank, g(1), Some((Slot::B, 1)), 0),
        (g(1), g(2), Some((Slot::B, 2)), 0),
        (g(3), g(2), Some((Slot::A, 3)), 0),
        (g(1), broken(g(2)), Some((Slot::A, 1)), 1),
        (broken(g(3)), g(2), Some((Slot::B, 2)), 1),
        (junk, g(2), Some((Slot::B, 2)), 1),
        (g(2), junk, Some((Slot::A, 2)), 1),
        // A slot generation edited by the host no longer matches the sealed generation.
        (g(1), sealed_slot(&psp, &me, 9, 2), Some((Slot::A, 1)), 1),
        (broken(g(1)), blank, None, 1),
        (junk, blank, None, 1),
        (junk, junk, None, 2),
        (broken(g(1)), broken(g(2)), None, 2),
    ];
    for (i, (a, b, want, ignored)) in cases.into_iter().enumerate() {
        let disk = disk();
        set_slot(&disk, Slot::A, a);
        set_slot(&disk, Slot::B, b);
        disk.open(&crate::keys::disk_key(&contents().disk), true)
            .unwrap();
        let got = reboot(&disk, &psp, &me);
        match want {
            Some((s, generation)) => {
                let booted = got.unwrap_or_else(|e| panic!("case {i}: {e}"));
                assert_eq!(
                    (booted.slot, booted.generation),
                    (s, generation),
                    "case {i}"
                );
                assert_eq!(booted.ignored.len(), ignored, "case {i}");
                assert_eq!(*held(&booted.contents), tmk(), "case {i}");
            }
            None => {
                let err = got.unwrap_err();
                assert!(matches!(err, Error::NoUsableSlot), "case {i}: {err}");
                assert_eq!(disk.opens.borrow().len(), 1, "case {i}");
            }
        }
        assert!(
            disk.writes.borrow().is_empty(),
            "case {i}: boot wrote a slot"
        );
        std::fs::remove_dir_all(&disk.dir).unwrap();
    }
}

#[test]
fn an_unreadable_slot_is_skipped_but_blocks_genesis() {
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    for (good, bad) in [(Slot::A, Slot::B), (Slot::B, Slot::A)] {
        let disk = disk();
        set_slot(&disk, good, sealed_slot(&psp, &me, 1, 1));
        disk.open(&crate::keys::disk_key(&contents().disk), true)
            .unwrap();
        disk.unreadable.set(Some(bad));
        let booted = reboot(&disk, &psp, &me).unwrap();
        assert_eq!((booted.slot, booted.generation), (good, 1));
        assert_eq!(booted.ignored.len(), 1);
        assert_eq!(booted.ignored[0].0, bad);
        assert!(disk.writes.borrow().is_empty());
        std::fs::remove_dir_all(&disk.dir).unwrap();
    }
    // An unreadable slot next to a blank one is not a blank disk.
    let disk = disk();
    disk.unreadable.set(Some(Slot::B));
    assert!(matches!(boot::read_header(&disk), Err(Error::NoUsableSlot)));
    let err = boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB, "a").unwrap_err();
    assert!(matches!(err, Error::Genesis(_)), "{err}");
    assert!(disk.opens.borrow().is_empty() && disk.writes.borrow().is_empty());
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn a_slot_below_the_minimum_tcb_falls_back_or_fails() {
    let disk = disk();
    let low = identity(&ReportFields {
        committed_tcb: tcb_snp(8),
        ..ReportFields::default()
    });
    let high = identity(&ReportFields {
        committed_tcb: tcb_snp(9),
        ..ReportFields::default()
    });
    let psp = FakePsp::new(CHIP, &high);
    set_slot(
        &disk,
        Slot::A,
        sealed_slot(&FakePsp::new(CHIP, &low), &low, 2, 2),
    );
    disk.open(&crate::keys::disk_key(&contents().disk), true)
        .unwrap();
    let slots = sealed(&disk).unwrap();
    let err = boot::boot(&disk, &slots, &psp, &high, &tcb_snp(9)).unwrap_err();
    assert!(matches!(err, Error::NoUsableSlot), "{err}");
    set_slot(&disk, Slot::B, sealed_slot(&psp, &high, 1, 1));
    let slots = sealed(&disk).unwrap();
    let booted = boot::boot(&disk, &slots, &psp, &high, &tcb_snp(9)).unwrap();
    assert_eq!((booted.slot, booted.generation), (Slot::B, 1));
    assert_eq!(booted.ignored.len(), 1);
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn every_role_fits_a_slot_and_debug_shows_no_secret() {
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    for role in [
        Role::Receiving(crate::ratls::random_key().unwrap()),
        Role::Holding(tmk()),
        Role::Granted(tmk()),
    ] {
        let contents = Contents { role, ..contents() };
        let blob = seal::seal(&psp, &me, &contents, u64::MAX).unwrap();
        let sector = header::encode(u64::MAX, &blob).unwrap();
        let parsed = header::decode(&sector).unwrap().unwrap();
        let out = seal::unseal(&psp, &me, &ZERO_TCB, parsed.blob).unwrap();
        assert_eq!((&out.contents, out.generation), (&contents, u64::MAX));
        assert!(!format!("{contents:?}").contains("66"));
    }
}

#[test]
fn reseals_alternate_slots_and_never_touch_the_active_one() {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let first = boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB, "a").unwrap();
    disk.writes.borrow_mut().clear();
    let mut active = (Slot::A, 1);
    for want in [(Slot::B, 2), (Slot::A, 3), (Slot::B, 4)] {
        let before = slot(&disk, active.0);
        let next = boot::commit(&disk, &psp, &me, &first, active.0, active.1).unwrap();
        assert_eq!(next, want);
        assert_eq!(slot(&disk, active.0), before, "the active slot changed");
        let booted = reboot(&disk, &psp, &me).unwrap();
        assert_eq!((booted.slot, booted.generation), want);
        active = want;
    }
    assert_eq!(*disk.writes.borrow(), [Slot::B, Slot::A, Slot::B]);
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn a_torn_reseal_keeps_the_old_slot() {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let first = boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB, "a").unwrap();
    let booted = boot::commit(&disk, &psp, &me, &first, Slot::A, 1).unwrap();
    assert_eq!(booted, (Slot::B, 2));
    // The next reseal writes slot A and stops part way through the blob.
    disk.torn.set(true);
    assert!(boot::commit(&disk, &psp, &me, &first, Slot::B, 2).is_err());
    let booted = reboot(&disk, &psp, &me).unwrap();
    assert_eq!((booted.slot, booted.generation), (Slot::B, 2));
    assert_eq!(booted.ignored.len(), 1, "{:?}", booted.ignored);
    assert_eq!(booted.ignored[0].0, Slot::A);
    assert_eq!(*held(&booted.contents), *held(&first));
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn boot_reseals_into_the_other_slot_after_a_firmware_update() {
    let disk = disk();
    let old = identity(&ReportFields::default());
    let first = boot::genesis(
        &disk,
        &FakePsp::new(CHIP, &old),
        &old,
        RELEASE,
        &ZERO_TCB,
        "a",
    )
    .unwrap();
    let slot_a = slot(&disk, Slot::A);
    let new = identity(&ReportFields {
        committed_tcb: tcb_snp(9),
        ..ReportFields::default()
    });
    let psp = FakePsp::new(CHIP, &new);
    let booted = reboot(&disk, &psp, &new).unwrap();
    assert_eq!(booted.origin, Origin::Unsealed { resealed: true });
    assert_eq!((booted.slot, booted.generation), (Slot::B, 2));
    assert_eq!(*held(&booted.contents), *held(&first));
    assert_eq!(slot(&disk, Slot::A), slot_a);
    let booted = reboot(&disk, &psp, &new).unwrap();
    assert_eq!(booted.origin, Origin::Unsealed { resealed: false });
    assert_eq!((booted.slot, booted.generation), (Slot::B, 2));
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn genesis_refuses_a_tcb_below_the_minimum() {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let min = tcb_snp(testing::TCB.snp + 1);
    let err = boot::genesis(&disk, &psp, &me, RELEASE, &min, "a").unwrap_err();
    assert!(matches!(err, Error::Seal(_)), "{err}");
    assert!(disk.writes.borrow().is_empty());
    assert!(disk.opens.borrow().is_empty());
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn the_genesis_doc_names_the_tmk_keys_and_loads_for_that_tmk_alone() {
    let dir = tempdir();
    let tmk = [9u8; 32];
    let doc = boot::genesis_doc(&tmk, RELEASE, "a").unwrap();
    let keys = DerivedKeys::derive(&tmk);
    for (public, key) in [
        (&doc.ca_pub, &keys.ca),
        (&doc.token_pub, &keys.token),
        (&doc.reg_pub, &keys.registry),
    ] {
        assert_eq!(*public, crate::ratls::spki_b64(key).unwrap());
    }
    // Another label gives another genesis hash.
    let other = boot::genesis_doc(&tmk, RELEASE, "b").unwrap();
    assert_ne!(doc.hash().unwrap(), other.hash().unwrap());
    let path = dir.join(GENESIS_FILE);
    let json = doc.canonical_json().unwrap();
    std::fs::write(&path, &json).unwrap();
    assert_eq!(boot::load_genesis(&dir, &tmk).unwrap(), doc);
    assert!(boot::load_genesis(&dir, &[8u8; 32]).is_err());
    std::fs::write(&path, [&json[..], b"\n"].concat()).unwrap();
    assert!(boot::load_genesis(&dir, &tmk).is_err());
    std::fs::write(&path, " ".repeat(triton_attest::genesis::MAX_DOC_LEN + 1)).unwrap();
    assert!(boot::load_genesis(&dir, &tmk).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_live_leaf_must_come_from_the_genesis_ca() {
    let fields = ReportFields::default();
    let reports = FakeReports::new(fields.clone());
    let allow = allowlist(&fields);
    let tmk = [9u8; 32];
    let doc = boot::genesis_doc(&tmk, RELEASE, "a").unwrap();
    let same = instance(&reports, &tmk);
    let (verified, binding) = triton_attest::verify_leaf_for_genesis(
        &same.leaf_der,
        &doc,
        &expect(&allow),
        &testing::roots(),
    )
    .unwrap();
    assert_eq!(binding.ca_pub, doc.ca_pub);
    assert_eq!(verified.release, RELEASE);
    // Another TMK is another CA: it fails even with a valid attested leaf.
    let other = instance(&reports, &[8u8; 32]);
    let err = triton_attest::verify_leaf_for_genesis(
        &other.leaf_der,
        &doc,
        &expect(&allow),
        &testing::roots(),
    )
    .unwrap_err();
    assert!(matches!(err, triton_attest::Error::Genesis(_)), "{err}");
    triton_attest::genesis::check_issued_by(&same.ca_der, &doc.ca_pub).unwrap();
    assert!(triton_attest::genesis::check_issued_by(&other.ca_der, &doc.ca_pub).is_err());
}

#[tokio::test]
async fn the_genesis_endpoint_serves_the_genesis_doc() {
    let fields = ReportFields::default();
    let reports = Arc::new(FakeReports::new(fields.clone()));
    let tmk = [4u8; 32];
    let doc = boot::genesis_doc(&tmk, RELEASE, "a").unwrap();
    let inst = instance(&reports, &tmk);
    let router = inst
        .evidence_router(4)
        .merge(genesis::router(doc.canonical_json().unwrap()));
    let config = inst.server_config();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(tls::serve(listener, config, router, tls::Limits::default()));

    let (leaf, response) = fetch(port, &inst.ca_der, kbs_name(), genesis::PATH).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response
            .to_ascii_lowercase()
            .contains("content-type: application/json")
    );
    let body = response.split("\r\n\r\n").nth(1).unwrap();
    let served = triton_attest::GenesisDoc::from_canonical_json(body.as_bytes()).unwrap();
    assert_eq!(served, doc);
    let allow = allowlist(&fields);
    triton_attest::verify_leaf_for_genesis(&leaf, &served, &expect(&allow), &testing::roots())
        .unwrap();
    server.abort();
}

/// The whole path: the front makes its key, gets its leaf and the genesis doc over the channel
/// and serves them over TLS. A second front, as after a crash, gets a new leaf from the same CA.
#[tokio::test]
async fn a_front_serves_what_the_key_holder_issues_and_a_new_front_gets_a_new_leaf() {
    let fields = ReportFields::default();
    let reports = Arc::new(FakeReports::new(fields.clone()));
    let tmk = [4u8; 32];
    let doc = boot::genesis_doc(&tmk, RELEASE, "a").unwrap();
    let context = Arc::new(front::Context::new(
        issuer(&tmk, RELEASE),
        reports,
        testing::roots(),
        doc.canonical_json().unwrap(),
        front::Limits::default(),
    ));
    let allow = allowlist(&fields);
    let nowhere: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
    let upstreams = proxy::Upstreams {
        trustee: nowhere,
        writer: nowhere,
    };
    let ca = context.issuer.ca_der().to_vec();
    let mut leaves = Vec::new();
    for _ in 0..2 {
        let keyd = connect(context.clone());
        let served =
            tokio::task::spawn_blocking(move || triton_kbs_front::prepare(keyd, upstreams))
                .await
                .unwrap()
                .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let limits = tls::Limits::default();
        let server = tokio::spawn(tls::serve(
            listener,
            served.config,
            served.public.unwrap(),
            limits,
        ));

        let (leaf, response) = fetch(port, &ca, kbs_name(), genesis::PATH).await;
        assert_eq!(leaf, served.leaf_der);
        let body = response.split("\r\n\r\n").nth(1).unwrap();
        assert_eq!(body.as_bytes(), doc.canonical_json().unwrap());
        let roots = testing::roots();
        triton_attest::verify_leaf_for_genesis(&leaf, &doc, &expect(&allow), &roots).unwrap();

        let nonce = [0x21; 32];
        let path = format!("{}?nonce={}", evidence::PATH, hex::encode(nonce));
        let (same_leaf, response) = fetch(port, &ca, kbs_name(), &path).await;
        assert_eq!(same_leaf, leaf);
        let body = response.split("\r\n\r\n").nth(1).unwrap();
        let answer: EvidenceResponse = serde_json::from_str(body).unwrap();
        let report = STANDARD.decode(&answer.report).unwrap();
        let vcek = x509_cert::Certificate::load_pem_chain(answer.vcek_pem.as_bytes()).unwrap();
        verify_evidence(
            &report,
            &vcek[0].to_der().unwrap(),
            answer.binding.as_bytes(),
            &nonce,
            &leaf,
            &expect(&allow),
            &roots,
        )
        .unwrap();
        // An unknown path and a reserved path get 404 from the front.
        for path in ["/kbs/v0/resource", "/.well-known/triton-kbs/handoff/nonce"] {
            let (_, response) = fetch(port, &ca, kbs_name(), path).await;
            assert!(response.starts_with("HTTP/1.1 404"), "{response}");
        }
        server.abort();
        leaves.push(leaf);
    }
    assert_ne!(leaves[0], leaves[1]);
}

fn tempdir() -> std::path::PathBuf {
    let mut name = [0u8; 8];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut name);
    let dir = std::env::temp_dir().join(format!("triton-kbs-keyd-{}", hex::encode(name)));
    std::fs::create_dir(&dir).unwrap();
    dir
}

fn names() -> ServerNames {
    ServerNames {
        dns: vec!["kbs-a.ontriton.io".into()],
        ips: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 51))],
    }
}

/// One front as the tests see it: its leaf key, the leaf that the key holder issued for it over
/// a real channel, and the client of that channel.
struct Instance {
    leaf_key: tls::LeafKey,
    binding: triton_attest::BindingDoc,
    binding_json: Vec<u8>,
    ca_der: Vec<u8>,
    leaf_der: Vec<u8>,
    /// The report in the leaf.
    report: Vec<u8>,
    keyd: Arc<keyd::Client>,
}

/// A connected `SOCK_SEQPACKET` pair.
fn channel_pair() -> (triton_kbs_ipc::Channel, triton_kbs_ipc::Channel) {
    use std::os::fd::{FromRawFd as _, OwnedFd};
    let mut fds = [0; 2];
    let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
    // SAFETY: socketpair writes two descriptors into the live array.
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) },
        0
    );
    // SAFETY: both descriptors are new and owned here.
    let [a, b] = fds.map(|fd| triton_kbs_ipc::Channel::new(unsafe { OwnedFd::from_raw_fd(fd) }));
    (a, b)
}

fn issuer(tmk: &[u8; 32], release: &str) -> Issuer {
    let keys = DerivedKeys::derive(tmk);
    Issuer::new(&keys, release, &names()).unwrap()
}

fn context(reports: Arc<dyn ReportSource>, tmk: &[u8; 32], release: &str) -> Arc<front::Context> {
    Arc::new(front::Context::new(
        issuer(tmk, release),
        reports,
        testing::roots(),
        b"{}".to_vec(),
        front::Limits::default(),
    ))
}

/// Starts the key holder's side of a new channel on its own thread and returns the front's client.
fn connect(context: Arc<front::Context>) -> Arc<keyd::Client> {
    let (ours, theirs) = channel_pair();
    std::thread::spawn(move || front::serve(&ours, context));
    Arc::new(keyd::Client::new(theirs, |e| panic!("the channel broke: {e}")).unwrap())
}

fn instance(reports: &FakeReports, tmk: &[u8; 32]) -> Instance {
    instance_for(reports, tmk, RELEASE)
}

fn instance_for(reports: &FakeReports, tmk: &[u8; 32], release: &str) -> Instance {
    let reports = Arc::new(FakeReports::new(reports.fields.lock().unwrap().clone()));
    instance_with(reports, tmk, release)
}

/// Makes a leaf key as the front does and asks the key holder for its leaf over the channel.
fn instance_with(reports: Arc<dyn ReportSource>, tmk: &[u8; 32], release: &str) -> Instance {
    instance_from(context(reports, tmk, release))
}

/// The same, from a key holder with `context`.
fn instance_from(context: Arc<front::Context>) -> Instance {
    let keyd = connect(context);
    let leaf_key = tls::LeafKey::generate().unwrap();
    let leaf = keyd.issue_leaf(&leaf_key.public_sec1().unwrap()).unwrap();
    let cmw = triton_attest::RaTlsEvidence::from_certificate(&leaf.leaf).unwrap();
    assert_eq!(cmw.binding, leaf.binding);
    Instance {
        leaf_key,
        binding: triton_attest::BindingDoc::from_canonical_json(&leaf.binding).unwrap(),
        binding_json: leaf.binding,
        ca_der: leaf.ca,
        leaf_der: leaf.leaf,
        report: cmw.report,
        keyd,
    }
}

impl Instance {
    fn server_config(&self) -> rustls::ServerConfig {
        tls::server_config(&self.leaf_key, &self.leaf_der, &self.ca_der).unwrap()
    }

    fn evidence_router(&self, max_jobs: usize) -> axum::Router {
        evidence::router(self.keyd.clone(), &self.binding_json, max_jobs).unwrap()
    }
}

fn allowlist(fields: &ReportFields) -> Allowlist {
    let json = format!(
        r#"{{"version":1,"releases":[{{"release":"{RELEASE}","measurement":"{}","policy":"0x30000"}}]}}"#,
        hex::encode(fields.measurement)
    );
    Allowlist::from_json(json.as_bytes()).unwrap()
}

fn expect<'a>(allow: &'a Allowlist) -> Expectations<'a> {
    Expectations {
        min_tcb: testing::TCB,
        allowlist: allow,
        report_data: [0; 64],
        host_data: [0; 32],
        vmpl: 0,
    }
}

#[test]
fn ca_is_deterministic_and_leaf_is_per_boot() {
    let reports = FakeReports::new(ReportFields::default());
    let a = instance(&reports, &[1; 32]);
    let b = instance(&reports, &[1; 32]);
    assert_eq!(a.ca_der, b.ca_der);
    assert_eq!(a.binding.ca_pub, b.binding.ca_pub);
    assert_ne!(a.leaf_der, b.leaf_der);
    assert_ne!(a.binding.tls_spki_sha256, b.binding.tls_spki_sha256);
    let c = instance(&reports, &[2; 32]);
    assert_ne!(a.ca_der, c.ca_der);
    // The CA signs the leaf.
    let ca = x509_cert::Certificate::from_der(&a.ca_der).unwrap();
    let leaf = x509_cert::Certificate::from_der(&a.leaf_der).unwrap();
    assert_eq!(
        leaf.tbs_certificate().issuer(),
        ca.tbs_certificate().subject()
    );
}

#[test]
fn leaf_verifies_with_triton_attest() {
    let fields = ReportFields::default();
    let reports = FakeReports::new(fields.clone());
    let inst = instance(&reports, &[1; 32]);
    let allow = allowlist(&fields);
    let (verified, binding) =
        verify_leaf(&inst.leaf_der, &expect(&allow), &testing::roots()).unwrap();
    assert_eq!(verified.release, RELEASE);
    assert_eq!(binding, inst.binding);
    // The CMW carries the exact raw report.
    let cmw = triton_attest::RaTlsEvidence::from_certificate(&inst.leaf_der).unwrap();
    assert_eq!(cmw.report, inst.report);
    assert!(cmw.ask.is_some() && cmw.ark.is_some());

    // The pinned AMD roots reject the test chain.
    let pinned = triton_attest::Roots::pinned().unwrap();
    assert!(verify_leaf(&inst.leaf_der, &expect(&allow), &pinned).is_err());
    // A measurement outside the allowlist fails.
    let other = allowlist(&ReportFields {
        measurement: [0x99; 48],
        ..fields
    });
    assert!(verify_leaf(&inst.leaf_der, &expect(&other), &testing::roots()).is_err());
}

#[test]
fn leaf_with_a_report_for_another_key_fails() {
    // A report bound to instance A's binding doc, inside a leaf with another key.
    let fields = ReportFields::default();
    let reports = FakeReports::new(fields.clone());
    let a = instance(&reports, &[1; 32]);
    let b = instance(&reports, &[1; 32]);
    let allow = allowlist(&fields);
    let evidence = triton_attest::RaTlsEvidence::from_certificate(&a.leaf_der).unwrap();
    let err = verify_evidence(
        &evidence.report,
        &evidence.vcek,
        &evidence.binding,
        &[0; 32],
        &b.leaf_der,
        &expect(&allow),
        &testing::roots(),
    )
    .unwrap_err();
    assert!(matches!(err, triton_attest::Error::Binding(_)), "{err}");
}

#[test]
fn binding_for_another_release_fails() {
    // The allowlist assigns this MEASUREMENT to RELEASE; the binding doc claims a later one.
    let fields = ReportFields::default();
    let reports = FakeReports::new(fields.clone());
    let inst = instance_for(&reports, &[1; 32], "kbs-v0.2.0");
    let allow = allowlist(&fields);
    let err = verify_leaf(&inst.leaf_der, &expect(&allow), &testing::roots()).unwrap_err();
    assert!(matches!(err, triton_attest::Error::Binding(_)), "{err}");

    let nonce = [0x6e; 32];
    let report_data =
        triton_attest::evidence_report_data(&nonce, &inst.binding.report_data().unwrap());
    let fresh = reports.report(&report_data).unwrap();
    let err = verify_evidence(
        &fresh.report,
        &fresh.vcek,
        &inst.binding_json,
        &nonce,
        &inst.leaf_der,
        &expect(&allow),
        &testing::roots(),
    )
    .unwrap_err();
    assert!(matches!(err, triton_attest::Error::Binding(_)), "{err}");
}

async fn start(
    inst: &Instance,
    max_jobs: usize,
    limits: tls::Limits,
) -> (u16, tokio::task::JoinHandle<triton_kbs_front::Result<()>>) {
    let router = inst.evidence_router(max_jobs);
    let config = inst.server_config();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (
        port,
        tokio::spawn(tls::serve(listener, config, router, limits)),
    )
}

fn evidence_path() -> String {
    format!("{}?nonce={}", evidence::PATH, hex::encode([0x6e; 32]))
}

fn kbs_name() -> ServerName<'static> {
    ServerName::try_from("kbs-a.ontriton.io").unwrap()
}

/// Holds every report request until the gate opens.
struct GatedReports {
    inner: FakeReports,
    open: std::sync::Mutex<bool>,
    opened: std::sync::Condvar,
    entered: tokio::sync::Notify,
}

impl ReportSource for GatedReports {
    fn report(&self, report_data: &[u8; 64]) -> crate::Result<Evidence> {
        self.entered.notify_one();
        let open = self.open.lock().unwrap();
        drop(self.opened.wait_while(open, |open| !*open).unwrap());
        self.inner.report(report_data)
    }
}

#[tokio::test]
async fn evidence_requests_beyond_the_limit_get_503() {
    let fields = ReportFields::default();
    let reports = Arc::new(GatedReports {
        inner: FakeReports::new(fields),
        open: std::sync::Mutex::new(true),
        opened: std::sync::Condvar::new(),
        entered: tokio::sync::Notify::new(),
    });
    // The leaf's own report passes the open gate. Then the gate closes for the evidence.
    let inst = instance_with(reports.clone(), &[3; 32], RELEASE);
    reports.entered.notified().await;
    *reports.open.lock().unwrap() = false;
    let (port, server) = start(&inst, 1, tls::Limits::default()).await;

    let ca = inst.ca_der.clone();
    let first = tokio::spawn(async move { fetch(port, &ca, kbs_name(), &evidence_path()).await });
    reports.entered.notified().await;
    let (_, busy) = fetch(port, &inst.ca_der, kbs_name(), &evidence_path()).await;
    assert!(busy.starts_with("HTTP/1.1 503"), "{busy}");

    *reports.open.lock().unwrap() = true;
    reports.opened.notify_all();
    let (_, done) = first.await.unwrap();
    assert!(done.starts_with("HTTP/1.1 200"), "{done}");
    // The finished job returned its permit.
    let (_, again) = fetch(port, &inst.ca_der, kbs_name(), &evidence_path()).await;
    assert!(again.starts_with("HTTP/1.1 200"), "{again}");
    server.abort();
}

#[tokio::test]
async fn stalled_handshakes_time_out_and_connections_are_bounded() {
    let reports = Arc::new(FakeReports::new(ReportFields::default()));
    let inst = instance(&reports, &[3; 32]);
    let limits = tls::Limits {
        max_connections: 1,
        handshake_timeout: std::time::Duration::from_millis(300),
        ..tls::Limits::default()
    };
    let (port, server) = start(&inst, 4, limits).await;

    // A client that never sends a ClientHello holds the only slot, then loses it.
    let mut idle = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let short = std::time::Duration::from_millis(100);
    assert!(
        tokio::time::timeout(
            short,
            fetch(port, &inst.ca_der, kbs_name(), &evidence_path())
        )
        .await
        .is_err()
    );
    let mut buf = [0u8; 1];
    let closed = tokio::time::timeout(std::time::Duration::from_secs(5), idle.read(&mut buf))
        .await
        .expect("the server closes a stalled handshake");
    assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");

    let (_, response) = fetch(port, &inst.ca_der, kbs_name(), &evidence_path()).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    server.abort();
}

async fn fetch(
    port: u16,
    ca_der: &[u8],
    name: ServerName<'static>,
    path: &str,
) -> (Vec<u8>, String) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut stream = TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .unwrap();
    let leaf = stream.get_ref().1.peer_certificates().unwrap()[0].to_vec();
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: kbs-a.ontriton.io\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    (leaf, String::from_utf8(response).unwrap())
}

#[tokio::test]
async fn evidence_over_tls_round_trips() {
    let fields = ReportFields::default();
    let reports = Arc::new(FakeReports::new(fields.clone()));
    let inst = instance(&reports, &[3; 32]);
    let (port, server) = start(&inst, 4, tls::Limits::default()).await;

    let allow = allowlist(&fields);
    let nonce = [0x6e; 32];
    for name in [
        ServerName::try_from("kbs-a.ontriton.io").unwrap(),
        ServerName::IpAddress(Ipv4Addr::new(192, 0, 2, 51).into()),
    ] {
        let path = format!("{}?nonce={}", evidence::PATH, hex::encode(nonce));
        let (leaf, response) = fetch(port, &inst.ca_der, name, &path).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let body = response.split("\r\n\r\n").nth(1).unwrap();
        let answer: EvidenceResponse = serde_json::from_str(body).unwrap();
        let report = STANDARD.decode(&answer.report).unwrap();
        let vcek = x509_cert::Certificate::load_pem_chain(answer.vcek_pem.as_bytes()).unwrap();
        let vcek_der = vcek[0].to_der().unwrap();

        // The TLS leaf and the fresh evidence both verify against the same binding doc.
        let (_, binding) = verify_leaf(&leaf, &expect(&allow), &testing::roots()).unwrap();
        let (verified, fresh_binding) = verify_evidence(
            &report,
            &vcek_der,
            answer.binding.as_bytes(),
            &nonce,
            &leaf,
            &expect(&allow),
            &testing::roots(),
        )
        .unwrap();
        assert_eq!(binding, fresh_binding);
        assert_eq!(verified.measurement, fields.measurement);

        // The same evidence does not verify for another nonce.
        assert!(
            verify_evidence(
                &report,
                &vcek_der,
                answer.binding.as_bytes(),
                &[0; 32],
                &leaf,
                &expect(&allow),
                &testing::roots(),
            )
            .is_err()
        );
    }

    let name = ServerName::try_from("kbs-a.ontriton.io").unwrap();
    let (_, response) = fetch(
        port,
        &inst.ca_der,
        name,
        &format!("{}?nonce=00", evidence::PATH),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    server.abort();
}

/// Fails `accept` with each errno in turn, then hands out real connections.
struct FlakyListener {
    errnos: Vec<i32>,
    inner: tokio::net::TcpListener,
}

impl tls::Incoming for FlakyListener {
    type Io = tokio::net::TcpStream;

    async fn accept(&mut self) -> std::io::Result<tokio::net::TcpStream> {
        if let Some(errno) = self.errnos.pop() {
            return Err(std::io::Error::from_raw_os_error(errno));
        }
        self.inner.accept().await.map(|(tcp, _)| tcp)
    }
}

#[tokio::test]
async fn accept_errors_do_not_stop_the_server() {
    let reports = Arc::new(FakeReports::new(ReportFields::default()));
    let inst = instance(&reports, &[3; 32]);
    let router = inst.evidence_router(4);
    let config = inst.server_config();
    let inner = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = inner.local_addr().unwrap().port();
    // ECONNABORTED, ENFILE and EMFILE on Linux.
    let flaky = FlakyListener {
        errnos: vec![103, 23, 24],
        inner,
    };
    let server = tokio::spawn(tls::serve(flaky, config, router, tls::Limits::default()));
    let (_, response) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        fetch(port, &inst.ca_der, kbs_name(), &evidence_path()),
    )
    .await
    .expect("the server keeps accepting after accept errors");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(!server.is_finished());
    server.abort();
}

#[test]
fn accept_backoff_is_bounded_and_resets() {
    let mut backoff = tls::AcceptBackoff::new();
    let delays: Vec<_> = (0..10).map(|_| backoff.fail()).collect();
    assert_eq!(delays[0], tls::AcceptBackoff::MIN);
    assert!(delays.windows(2).all(|w| w[0] <= w[1]));
    assert_eq!(*delays.last().unwrap(), tls::AcceptBackoff::MAX);
    backoff.reset();
    assert_eq!(backoff.fail(), tls::AcceptBackoff::MIN);
}

#[test]
fn the_storage_key_and_the_ca_match_known_answers() {
    use sha2::Digest as _;
    let keys = DerivedKeys::derive(&[7; 32]);
    let ca = crate::ratls::ca_certificate(&keys).unwrap();
    assert_eq!(
        hex::encode(keys.storage.as_ref()),
        "96e3c84cfa20f918b53da33acbc3bce1c5a27a3e7be8bf25fef4db839f17bb6c"
    );
    // The CA certificate is deterministic, so its bytes are pinned too.
    assert_eq!(
        hex::encode(sha2::Sha256::digest(&ca)),
        "80e081f0e8db51f3f696f0763c5b95760978d08a17180d4b4aa900cd7f9c0916"
    );
}

/// Serves the evidence router and the proxy to `upstream` over TLS.
async fn start_proxy(
    inst: &Instance,
    upstream: std::net::SocketAddr,
    limits: proxy::Limits,
) -> (u16, tokio::task::JoinHandle<triton_kbs_front::Result<()>>) {
    let router = inst
        .evidence_router(config::MAX_REPORT_JOBS)
        .merge(proxy::router(
            proxy::Upstreams {
                trustee: upstream,
                writer: upstream,
            },
            limits,
        ));
    let config = inst.server_config();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(tls::serve(listener, config, router, tls::Limits::default()));
    (port, server)
}

/// A fake Trustee: it echoes the method, path and forwarded headers, sets a cookie and an
/// internal header, and counts requests. `delay` holds each answer.
async fn fake_trustee(
    delay: std::time::Duration,
) -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    use axum::http::{HeaderMap, Method, Uri};
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = hits.clone();
    let echo = move |method: Method, uri: Uri, headers: HeaderMap, body: String| {
        let counter = counter.clone();
        async move {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(delay).await;
            let get = |n: &str| {
                headers
                    .get(n)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("-")
                    .to_owned()
            };
            let text = format!(
                "{method} {uri} cookie={} x-other={} body={body}",
                get("cookie"),
                get("x-other")
            );
            (
                [("set-cookie", "kbs-session-id=s1"), ("x-internal", "leak")],
                text,
            )
        }
    };
    let app = axum::Router::new().fallback(echo);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    (addr, hits)
}

/// Sends one raw HTTP/1.1 request over TLS and returns the raw response.
async fn send_raw(port: u16, ca_der: &[u8], request: &str) -> String {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut stream = TlsConnector::from(Arc::new(config))
        .connect(kbs_name(), tcp)
        .await
        .unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8(response).unwrap()
}

fn post(path: &str, extra: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: kbs-a.ontriton.io\r\nConnection: close\r\n{extra}\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn the_proxy_forwards_only_the_protocol_paths() {
    let reports = FakeReports::new(ReportFields::default());
    let inst = instance(&reports, &[3; 32]);
    let (upstream, hits) = fake_trustee(std::time::Duration::ZERO).await;
    let (port, server) = start_proxy(&inst, upstream, proxy::Limits::default()).await;

    let extra = "Cookie: kbs-session-id=c1\r\nX-Other: secret\r\n";
    let auth = send_raw(port, &inst.ca_der, &post("/kbs/v0/auth", extra, "{}")).await;
    assert!(auth.starts_with("HTTP/1.1 200"), "{auth}");
    assert!(
        auth.contains("POST /kbs/v0/auth cookie=kbs-session-id=c1 x-other=- body={}"),
        "{auth}"
    );
    assert!(auth.contains("set-cookie: kbs-session-id=s1"), "{auth}");
    assert!(!auth.contains("x-internal"), "{auth}");
    let read =
        "GET /kbs/v0/resource/repo/type/tag HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let read = send_raw(port, &inst.ca_der, read).await;
    assert!(
        read.contains("GET /kbs/v0/resource/repo/type/tag cookie=-"),
        "{read}"
    );
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);

    for path in [
        "/kbs/v0/resource-policy",
        "/kbs/v0/attestation-policy",
        "/kbs/v0/reference-value",
        "/kbs/v0/resource/repo/type/tag",
        "/kbs/v0/auth?admin=1",
        "/metrics",
    ] {
        let response = send_raw(port, &inst.ca_der, &post(path, "", "{}")).await;
        assert!(response.starts_with("HTTP/1.1 404"), "{path}: {response}");
    }
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    // The evidence path stays with the init.
    let (_, evidence) = fetch(port, &inst.ca_der, kbs_name(), &evidence_path()).await;
    assert!(evidence.starts_with("HTTP/1.1 200"), "{evidence}");
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    server.abort();
}

#[tokio::test]
async fn the_proxy_bounds_bodies_and_time_and_fails_closed() {
    let reports = FakeReports::new(ReportFields::default());
    let inst = instance(&reports, &[3; 32]);
    let limits = proxy::Limits {
        max_request_body: 16,
        response_timeout: std::time::Duration::from_millis(300),
        ..proxy::Limits::default()
    };
    let (slow, _) = fake_trustee(std::time::Duration::from_secs(5)).await;
    let (port, server) = start_proxy(&inst, slow, limits).await;
    let big = send_raw(
        port,
        &inst.ca_der,
        &post("/kbs/v0/auth", "", &"x".repeat(17)),
    )
    .await;
    assert!(big.starts_with("HTTP/1.1 413"), "{big}");
    let late = send_raw(port, &inst.ca_der, &post("/kbs/v0/auth", "", "{}")).await;
    assert!(late.starts_with("HTTP/1.1 504"), "{late}");
    server.abort();

    // Nothing listens on the upstream address.
    let gone = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = gone.local_addr().unwrap();
    drop(gone);
    let (port, server) = start_proxy(&inst, addr, proxy::Limits::default()).await;
    let down = send_raw(port, &inst.ca_der, &post("/kbs/v0/attest", "", "{}")).await;
    assert!(down.starts_with("HTTP/1.1 503"), "{down}");
    server.abort();
}

/// The connections of a boot storm. Each Machine pulls up to three layers at once.
const STORM: usize = 330;

/// Every client of a storm waits for its answer, and none is refused. The upstream answers a
/// round when all of its requests are in, so they are all in flight at the same time.
#[tokio::test(flavor = "multi_thread")]
async fn a_boot_storm_waits_and_is_not_refused() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    let mut files = getrlimit(Resource::Nofile);
    files.current = files.maximum;
    let enough = files.current.is_none_or(|n| n >= 4096);
    assert!(enough, "this test needs 4096 open files: {files:?}");
    setrlimit(Resource::Nofile, files).unwrap();

    let reports = FakeReports::new(ReportFields::default());
    let inst = Arc::new(instance(&reports, &[3; 32]));
    let all = Arc::new(tokio::sync::Barrier::new(STORM));
    let gather = move |body: String| {
        let all = all.clone();
        async move {
            all.wait().await;
            body.len().to_string()
        }
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let app = axum::Router::new().fallback(gather);
    tokio::spawn(async move { axum::serve(listener, app).await });
    let (port, server) = start_proxy(&inst, upstream, proxy::Limits::default()).await;

    // The sizes of a real Machine: the attestation carries its init-data, and the token too.
    let attest = Arc::new(post("/kbs/v0/attest", "", &"x".repeat(100_000)));
    let read = Arc::new(format!(
        "GET /kbs/v0/resource/repo/type/tag HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
         Authorization: Bearer {}\r\n\r\n",
        "x".repeat(20_000)
    ));
    let mut clients = tokio::task::JoinSet::new();
    for _ in 0..STORM {
        let (inst, attest, read) = (inst.clone(), attest.clone(), read.clone());
        clients.spawn(async move {
            let attested = send_raw(port, &inst.ca_der, &attest).await;
            assert!(attested.starts_with("HTTP/1.1 200"), "{attested}");
            assert!(attested.ends_with("100000"), "{attested}");
            let resource = send_raw(port, &inst.ca_der, &read).await;
            assert!(resource.starts_with("HTTP/1.1 200"), "{resource}");
        });
    }
    while let Some(client) = clients.join_next().await {
        client.unwrap();
    }
    for _ in 0..config::MAX_REPORT_JOBS {
        let inst = inst.clone();
        clients.spawn(async move {
            let (_, answer) = fetch(port, &inst.ca_der, kbs_name(), &evidence_path()).await;
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        });
    }
    while let Some(client) = clients.join_next().await {
        client.unwrap();
    }
    server.abort();
}

/// A TLS session to the test listener, trusting the instance CA.
async fn tls_connect(
    port: u16,
    ca_der: &[u8],
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    TlsConnector::from(Arc::new(config))
        .connect(kbs_name(), tcp)
        .await
        .unwrap()
}

/// Reads until the server closes the connection, which must happen within five seconds.
async fn read_until_closed(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> String {
    let mut out = Vec::new();
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut out),
    )
    .await;
    assert!(read.is_ok(), "the server kept the connection open");
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn slow_heads_and_idle_keep_alive_connections_time_out() {
    let reports = Arc::new(FakeReports::new(ReportFields::default()));
    let inst = instance(&reports, &[3; 32]);
    let limits = tls::Limits {
        header_timeout: std::time::Duration::from_millis(300),
        ..tls::Limits::default()
    };
    let (port, server) = start(&inst, 4, limits).await;

    // A head that never ends.
    let mut partial = tls_connect(port, &inst.ca_der).await;
    partial
        .write_all(b"GET / HTTP/1.1\r\nHost: kbs-a.ontriton.io\r\n")
        .await
        .unwrap();
    let answer = read_until_closed(&mut partial).await;
    assert!(!answer.contains(" 200 "), "{answer}");

    // A keep-alive client that goes quiet after one answer.
    let mut idle = tls_connect(port, &inst.ca_der).await;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: kbs-a.ontriton.io\r\n\r\n",
        evidence_path()
    );
    idle.write_all(request.as_bytes()).await.unwrap();
    let answer = read_until_closed(&mut idle).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    server.abort();
}

#[tokio::test]
async fn a_slow_body_gets_408_and_holds_no_trustee_slot() {
    let reports = FakeReports::new(ReportFields::default());
    let inst = instance(&reports, &[3; 32]);
    let limits = proxy::Limits {
        max_in_flight: 1,
        body_timeout: std::time::Duration::from_millis(500),
        ..proxy::Limits::default()
    };
    let (upstream, hits) = fake_trustee(std::time::Duration::ZERO).await;
    let (port, server) = start_proxy(&inst, upstream, limits).await;

    let mut slow = tls_connect(port, &inst.ca_der).await;
    slow.write_all(
        b"POST /kbs/v0/auth HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 10\r\n\r\n{}",
    )
    .await
    .unwrap();
    // The only slot is free while the slow body is still arriving.
    let fast = send_raw(port, &inst.ca_der, &post("/kbs/v0/auth", "", "{}")).await;
    assert!(fast.starts_with("HTTP/1.1 200"), "{fast}");
    let late = read_until_closed(&mut slow).await;
    assert!(late.starts_with("HTTP/1.1 408"), "{late}");
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    server.abort();
}

#[test]
fn the_genesis_ca_check_needs_ecdsa_sha384_in_both_algorithm_fields() {
    use triton_attest::genesis::check_issued_by;
    let reports = FakeReports::new(ReportFields::default());
    let inst = instance(&reports, &[3; 32]);
    let ca_pub = crate::ratls::spki_b64(&DerivedKeys::derive(&[3; 32]).ca).unwrap();
    check_issued_by(&inst.leaf_der, &ca_pub).unwrap();
    let other = crate::ratls::spki_b64(&DerivedKeys::derive(&[4; 32]).ca).unwrap();
    assert!(check_issued_by(&inst.leaf_der, &other).is_err());

    // The same TBS values in another encoding: the signature covers the received bytes only.
    let reencoded = testing::with_explicit_default(&inst.leaf_der, &[0x55, 0x1d, 0x11]);
    let cert = x509_cert::Certificate::from_der(&reencoded).unwrap();
    assert_eq!(cert.to_der().unwrap(), inst.leaf_der);
    let err = check_issued_by(&reencoded, &ca_pub)
        .unwrap_err()
        .to_string();
    assert!(err.contains("did not sign"), "{err}");

    // ecdsa-with-SHA384 is 1.2.840.10045.4.3.3; the TBS field comes first, the outer field last.
    let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
    let first = inst.leaf_der.windows(8).position(|w| w == oid).unwrap();
    let last = inst.leaf_der.windows(8).rposition(|w| w == oid).unwrap();
    assert_ne!(first, last);
    for (at, name) in [(first, "TBS"), (last, "outer")] {
        let mut der = inst.leaf_der.clone();
        // ecdsa-with-SHA256.
        der[at + 7] = 0x02;
        let err = check_issued_by(&der, &ca_pub).unwrap_err().to_string();
        assert!(
            err.contains(&format!("the {name} signature algorithm")),
            "{err}"
        );
    }
}

/// A token certificate for a P-256 key with an ECDSA SHA-256 signature, its key as base64url
/// SubjectPublicKeyInfo, and the key.
pub(crate) fn p256_certificate() -> (Vec<u8>, String, p256::SecretKey) {
    use base64::Engine as _;
    use p256::pkcs8::EncodePublicKey as _;
    use x509_cert::builder::{Builder as _, CertificateBuilder};
    use x509_cert::spki::SubjectPublicKeyInfoOwned;

    let key = p256::SecretKey::from_slice(&[7; 32]).unwrap();
    let spki = key.public_key().to_public_key_der().unwrap();
    let der = CertificateBuilder::new(
        crate::token::subject().unwrap(),
        x509_cert::serial_number::SerialNumber::from(1u64),
        crate::token::validity().unwrap(),
        SubjectPublicKeyInfoOwned::from_key(&key.public_key()).unwrap(),
    )
    .unwrap()
    .build::<_, p256::ecdsa::DerSignature>(&p256::ecdsa::SigningKey::from(&key))
    .unwrap()
    .to_der()
    .unwrap();
    let public = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(spki.as_bytes());
    (der, public, key)
}

/// A P-256 CA is no genesis CA: its key is no `ca_pub`, and its ECDSA SHA-256 signature is
/// refused before any key checks it.
#[test]
fn a_p256_ca_and_its_signature_are_refused() {
    use triton_attest::genesis::check_issued_by;
    let (cert, p256_pub, _) = p256_certificate();
    let err = check_issued_by(&cert, &p256_pub).unwrap_err().to_string();
    assert!(err.contains("ca_pub is not a P-384 key"), "{err}");
    let ca_pub = crate::ratls::spki_b64(&DerivedKeys::derive(&[3; 32]).ca).unwrap();
    let err = check_issued_by(&cert, &ca_pub).unwrap_err().to_string();
    assert!(
        err.contains("signature algorithm is not ECDSA SHA-384"),
        "{err}"
    );

    // A genesis doc that names the P-256 key fails for a leaf of the real CA too.
    let fields = ReportFields::default();
    let reports = FakeReports::new(fields.clone());
    let tmk = [3; 32];
    let inst = instance(&reports, &tmk);
    let mut doc = boot::genesis_doc(&tmk, RELEASE, "a").unwrap();
    doc.ca_pub = p256_pub;
    let allow = allowlist(&fields);
    let err = triton_attest::verify_leaf_for_genesis(
        &inst.leaf_der,
        &doc,
        &expect(&allow),
        &testing::roots(),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("ca_pub is not a P-384 key"), "{err}");
}

/// A TLS client of the KBS offers `ecdsa_secp384r1_sha384` alone, so a server with a P-256
/// key finds no signature scheme and ends the handshake.
#[tokio::test]
async fn a_tls_client_refuses_a_p256_server() {
    use p256::pkcs8::EncodePrivateKey as _;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    assert_eq!(
        tls::provider()
            .signature_verification_algorithms
            .supported_schemes(),
        [rustls::SignatureScheme::ECDSA_NISTP384_SHA384]
    );
    let (cert, _, key) = p256_certificate();
    let key = PrivatePkcs8KeyDer::from(key.to_pkcs8_der().unwrap().as_bytes().to_vec());
    let any = Arc::new(rustls::crypto::ring::default_provider());
    let signer = any
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(key))
        .unwrap();
    let certified = rustls::sign::CertifiedKey::new(vec![CertificateDer::from(cert)], signer);
    let server = rustls::ServerConfig::builder_with_provider(any)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    let ca = crate::ratls::ca_certificate(&DerivedKeys::derive(&[3; 32])).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca)).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let (near, far) = tokio::io::duplex(64 * 1024);
    let accept = tokio::spawn(tokio_rustls::TlsAcceptor::from(Arc::new(server)).accept(far));
    let name = ServerName::try_from("kbs-a.ontriton.io").unwrap();
    let connect = TlsConnector::from(Arc::new(client)).connect(name, near);
    assert!(connect.await.is_err());
    let err = accept.await.unwrap().unwrap_err().to_string();
    assert!(err.contains("NoSignatureSchemesInCommon"), "{err}");
}

/// The front agrees keys on secp384r1 only. A client that sends an X25519 or secp256r1 key share
/// and also supports secp384r1 is asked to retry on secp384r1. A client without it gets no
/// handshake.
#[tokio::test]
async fn the_front_agrees_keys_on_secp384r1_only() {
    use rustls::NamedGroup;
    use rustls::crypto::ring::kx_group::{SECP256R1, SECP384R1, X25519};

    let server: Vec<_> = tls::provider().kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(server, [NamedGroup::secp384r1]);

    let reports = Arc::new(FakeReports::new(ReportFields::default()));
    let inst = instance(&reports, &[3; 32]);
    let (port, server) = start(&inst, 4, tls::Limits::default()).await;
    let connect = |groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>| {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(inst.ca_der.to_vec()))
            .unwrap();
        let provider = rustls::crypto::CryptoProvider {
            kx_groups: groups,
            ..rustls::crypto::ring::default_provider()
        };
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        async move {
            let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            TlsConnector::from(Arc::new(config))
                .connect(kbs_name(), tcp)
                .await
        }
    };

    // rustls sends a key share for the first group alone, so these two start on another curve.
    for first in [X25519, SECP256R1] {
        let other = if first.name() == NamedGroup::X25519 {
            SECP256R1
        } else {
            X25519
        };
        let stream = connect(vec![first, other, SECP384R1]).await.unwrap();
        let conn = stream.get_ref().1;
        assert_eq!(
            conn.handshake_kind(),
            Some(rustls::HandshakeKind::FullWithHelloRetryRequest)
        );
        let group = conn.negotiated_key_exchange_group().unwrap().name();
        assert_eq!(group, NamedGroup::secp384r1);
    }

    let stream = connect(vec![SECP384R1]).await.unwrap();
    let conn = stream.get_ref().1;
    assert_eq!(conn.handshake_kind(), Some(rustls::HandshakeKind::Full));
    let group = conn.negotiated_key_exchange_group().unwrap().name();
    assert_eq!(group, NamedGroup::secp384r1);

    assert!(connect(vec![X25519, SECP256R1]).await.is_err());
    server.abort();
}

/// A leaf for a P-256 key fails the genesis check, with a true report, binding doc and CA
/// signature.
#[test]
fn a_p256_leaf_key_is_refused() {
    use p256::pkcs8::EncodePublicKey as _;
    use x509_cert::spki::SubjectPublicKeyInfoOwned;

    let fields = ReportFields::default();
    let reports = FakeReports::new(fields.clone());
    let tmk = [3; 32];
    let keys = DerivedKeys::derive(&tmk);
    let names = ServerNames::parse("kbs-a.ontriton.io").unwrap();
    let issuer = Issuer::new(&keys, RELEASE, &names).unwrap();
    let key = p256::SecretKey::from_slice(&[7; 32]).unwrap().public_key();
    let spki =
        SubjectPublicKeyInfoOwned::try_from(key.to_public_key_der().unwrap().as_bytes()).unwrap();
    let leaf = issuer
        .issue_for(spki, &reports, &testing::roots())
        .unwrap()
        .leaf_der;
    let allow = allowlist(&fields);
    // The evidence and the binding hold for this leaf. Only its key type is wrong.
    verify_leaf(&leaf, &expect(&allow), &testing::roots()).unwrap();
    let doc = boot::genesis_doc(&tmk, RELEASE, "a").unwrap();
    let err =
        triton_attest::verify_leaf_for_genesis(&leaf, &doc, &expect(&allow), &testing::roots())
            .unwrap_err()
            .to_string();
    assert!(err.contains("the leaf key is not a P-384 key"), "{err}");
}

/// Writes the CLI's genesis fixtures. Run it by hand after a format change:
/// `TRITON_KBS_FIXTURES=crates/triton/src/kbs/testdata cargo test -p triton-kbs-keyd write_cli_fixtures -- --ignored`
#[test]
#[ignore]
fn write_cli_fixtures() {
    let dir = std::path::PathBuf::from(std::env::var("TRITON_KBS_FIXTURES").unwrap());
    let reports = FakeReports::new(ReportFields::default());
    let tmk = [0x61; 32];
    let doc = boot::genesis_doc(&tmk, RELEASE, "a").unwrap();
    std::fs::write(dir.join("genesis.json"), doc.canonical_json().unwrap()).unwrap();
    let own = instance(&reports, &tmk);
    std::fs::write(dir.join("leaf.der"), &own.leaf_der).unwrap();
    std::fs::write(dir.join("ca.der"), &own.ca_der).unwrap();
    std::fs::write(
        dir.join("other-leaf.der"),
        instance(&reports, &[0x62; 32]).leaf_der,
    )
    .unwrap();
}

#[test]
fn server_names_parse_strictly() {
    let names = ServerNames::parse("kbs-a.ontriton.io, kbs.example.org\n192.0.2.52 ::1").unwrap();
    assert_eq!(names.dns, ["kbs-a.ontriton.io", "kbs.example.org"]);
    assert_eq!(
        names.ips,
        [
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 52)),
            IpAddr::from(std::net::Ipv6Addr::LOCALHOST)
        ]
    );
    for bad in [
        "",
        " , ",
        "*.ontriton.io",
        "KBS.ontriton.io",
        "kbs..ontriton.io",
        "kbs-a.ontriton.io.",
        "-kbs-a.ontriton.io",
        "kbs_1.ontriton.io",
        "kbs-a.ontriton.io kbs-a.ontriton.io",
        "10.0.0.1 10.0.0.1",
        "10.0.0.256",
        &format!("{}.io", "a".repeat(64)),
    ] {
        assert!(ServerNames::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn the_leaf_names_every_configured_server_name_and_nothing_else() {
    let reports = FakeReports::new(ReportFields::default());
    let names = ServerNames::parse("kbs-a.ontriton.io kbs.example.org 192.0.2.52").unwrap();
    let keys = DerivedKeys::derive(&[3; 32]);
    let key = crate::ratls::random_key().unwrap().public_key();
    let leaf = Issuer::new(&keys, RELEASE, &names)
        .unwrap()
        .issue(&key, &reports, &testing::roots())
        .unwrap()
        .leaf_der;
    for host in [
        "kbs-a.ontriton.io",
        "KBS-A.ontriton.io.",
        "kbs.example.org",
        "192.0.2.52",
    ] {
        triton_attest::check_server_name(&leaf, host).unwrap();
    }
    for host in [
        "ontriton.io",
        "x.kbs-a.ontriton.io",
        "192.0.2.51",
        "[::1]",
        "",
    ] {
        assert!(
            matches!(
                triton_attest::check_server_name(&leaf, host),
                Err(triton_attest::Error::ServerName(_))
            ),
            "{host}"
        );
    }
}

/// A change seals the new role into both slots, so no copy of the old role boots again.
#[test]
fn a_change_leaves_no_slot_with_the_old_role() {
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    for lost in Slot::ALL {
        let disk = disk();
        let first = boot_disk(&disk, &psp, &me).unwrap();
        boot::change(&disk, &psp, &me, &ZERO_TCB, &mut |role| {
            Ok(Role::Granted(role.tmk().unwrap().clone()))
        })
        .unwrap();
        set_slot(&disk, lost, broken(slot(&disk, lost)));
        let booted = boot_disk(&disk, &psp, &me).unwrap();
        assert!(matches!(booted.contents.role, Role::Granted(_)));
        assert_eq!(held(&booted.contents), held(&first.contents));
        std::fs::remove_dir_all(&disk.dir).unwrap();
    }
}

#[test]
fn a_failed_change_leaves_the_old_or_the_new_role() {
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let grant = |disk: &FakeDisk| {
        boot::change(disk, &psp, &me, &ZERO_TCB, &mut |role| {
            Ok(Role::Granted(role.tmk().unwrap().clone()))
        })
    };
    for (torn, granted) in [(true, false), (false, true)] {
        let disk = disk();
        boot_disk(&disk, &psp, &me).unwrap();
        disk.torn.set(torn);
        disk.unsynced.set(!torn);
        assert!(matches!(grant(&disk), Err(boot::NoChange::Unknown(_))));
        let role = boot_disk(&disk, &psp, &me).unwrap().contents.role;
        assert_eq!(matches!(role, Role::Granted(_)), granted);
        std::fs::remove_dir_all(&disk.dir).unwrap();
    }
    // A refused change writes nothing.
    let disk = disk();
    boot_disk(&disk, &psp, &me).unwrap();
    let writes = disk.writes.borrow().len();
    let refused = boot::change(&disk, &psp, &me, &ZERO_TCB, &mut |_| {
        Err(Error::Handoff("no".into()))
    });
    assert!(matches!(refused, Err(boot::NoChange::Refused(_))));
    assert_eq!(disk.writes.borrow().len(), writes);
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

/// A blank disk in receive mode gets its own key and no identity, and a disk in use keeps what
/// it holds in every boot mode.
#[test]
fn a_blank_disk_in_receive_mode_waits_for_an_identity() {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let receive = || {
        let header = boot::read_header(&disk).unwrap();
        boot::start(
            &disk,
            &header,
            &psp,
            &me,
            RELEASE,
            &ZERO_TCB,
            Blank::Receive,
        )
        .unwrap()
    };
    let first = receive();
    assert_eq!(first.origin, Origin::Receiver);
    assert!(matches!(first.contents.role, Role::Receiving(_)));
    // A later boot is the same receiver, and genesis never runs on its disk.
    assert_eq!(receive().contents, first.contents);
    assert_eq!(
        boot_disk(&disk, &psp, &me).unwrap().contents,
        first.contents
    );
    std::fs::remove_dir_all(&disk.dir).unwrap();

    let disk = self::disk();
    boot_disk(&disk, &psp, &me).unwrap();
    let header = boot::read_header(&disk).unwrap();
    let blank = Blank::Receive;
    let booted = boot::start(&disk, &header, &psp, &me, RELEASE, &ZERO_TCB, blank).unwrap();
    assert!(matches!(booted.contents.role, Role::Holding(_)));
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn genesis_under_a_pre_release_needs_the_named_boot_mode() {
    boot::check_genesis_tag("kbs-v1.2.3", false).unwrap();
    boot::check_genesis_tag("kbs-v1.2.3-rc.1", true).unwrap();
    let err = boot::check_genesis_tag("kbs-v1.2.3-rc.1", false).unwrap_err();
    assert!(matches!(err, Error::Genesis(_)), "{err}");
    assert!(boot::check_genesis_tag("v1.2.3", true).is_err());
}

/// `kbs/RELEASE` holds one valid tag, and a build with `TRITON_KBS_RELEASE` holds that tag.
#[test]
fn the_release_tag_of_this_tree_passes_the_genesis_check_of_its_kind() {
    use crate::config;
    let tree = include_str!("../../RELEASE").strip_suffix('\n').unwrap();
    let built = option_env!("TRITON_KBS_RELEASE").map_or(config::DEV_RELEASE, |_| tree);
    assert_eq!(config::RELEASE, built);
    for tag in [tree, config::RELEASE] {
        let stable = triton_attest::handoff::ReleaseTag::parse(tag)
            .unwrap()
            .is_stable();
        // A stable tag runs genesis on a blank disk. A pre-release needs the boot mode.
        assert_eq!(boot::check_genesis_tag(tag, false).is_ok(), stable, "{tag}");
        boot::check_genesis_tag(tag, true).unwrap();
    }
}

#[test]
fn the_boot_mode_is_one_known_word() {
    use crate::boot::BootMode;
    assert_eq!(BootMode::parse(None).unwrap(), BootMode::Serve);
    assert_eq!(BootMode::parse(Some(b"serve")).unwrap(), BootMode::Serve);
    assert_eq!(
        BootMode::parse(Some(b"receive\n")).unwrap(),
        BootMode::Receive
    );
    assert_eq!(
        BootMode::parse(Some(b"genesis-prerelease")).unwrap(),
        BootMode::GenesisPrerelease
    );
    for bad in [&b"Receive"[..], b"receive\n\n", b"", b"receive serve"] {
        assert!(BootMode::parse(Some(bad)).is_err());
    }
}

#[test]
fn the_series_label_from_the_host_is_one_strict_token() {
    assert_eq!(boot::parse_series(None).unwrap(), None);
    assert_eq!(
        boot::parse_series(Some(b"a")).unwrap().as_deref(),
        Some("a")
    );
    let line = boot::parse_series(Some(b"b2345678\n")).unwrap();
    assert_eq!(line.as_deref(), Some("b2345678"));
    for bad in [
        &b""[..],
        b"\n",
        b"A",
        b"1a",
        b"a\n\n",
        b"a b",
        b"a-b",
        b"a.b",
        b"a23456789",
        b"a\0",
        b"\xff",
        b"receive-mode",
    ] {
        let err = boot::parse_series(Some(bad)).unwrap_err();
        assert!(matches!(err, Error::Series(_)), "{bad:?}: {err}");
    }
}

/// A blank disk without a label, or with a malformed one, stays blank: no default series.
#[test]
fn genesis_without_a_series_label_is_refused() {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let header = boot::read_header(&disk).unwrap();
    assert!(matches!(header, Header::Blank));
    let err = boot::start(
        &disk,
        &header,
        &psp,
        &me,
        RELEASE,
        &ZERO_TCB,
        Blank::Genesis(None),
    )
    .unwrap_err();
    assert!(matches!(err, Error::Genesis(_)), "{err}");
    assert_eq!(
        err.to_string(),
        "genesis refused: a new series needs a label, and the host passed none in \
         opt/one.triton/series"
    );
    for bad in ["", "A", "kbs-a", "a23456789"] {
        let err = boot::start(
            &disk,
            &header,
            &psp,
            &me,
            RELEASE,
            &ZERO_TCB,
            Blank::Genesis(Some(bad)),
        );
        assert!(matches!(err, Err(Error::Genesis(_))), "{bad}");
    }
    assert!(disk.opens.borrow().is_empty() && disk.writes.borrow().is_empty());
    assert!(matches!(boot::read_header(&disk).unwrap(), Header::Blank));
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

/// The leaf of a series names the host of that series and nothing else.
#[test]
fn the_leaf_names_the_host_of_its_series_alone() {
    use triton_attest::check_server_name;
    use x509_cert::ext::pkix::SubjectAltName;

    let reports = FakeReports::new(ReportFields::default());
    let tmk = [3; 32];
    let keys = DerivedKeys::derive(&tmk);
    let names = ServerNames::for_series(triton_attest::series::HOST_TEMPLATE, "a").unwrap();
    let issuer = Issuer::new(&keys, RELEASE, &names).unwrap();
    let key = crate::ratls::random_key().unwrap().public_key();
    let leaf = issuer
        .issue(&key, &reports, &testing::roots())
        .unwrap()
        .leaf_der;
    check_server_name(&leaf, "kbs-a.ontriton.io").unwrap();
    for other in [
        "kbs.ontriton.io",
        "kbs-b.ontriton.io",
        "kbs-receive-mode.ontriton.io",
        "a.kbs.ontriton.io",
        "192.0.2.51",
    ] {
        assert!(check_server_name(&leaf, other).is_err(), "{other}");
    }
    let cert = x509_cert::Certificate::from_der(&leaf).unwrap();
    let (_, san) = cert
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .unwrap()
        .unwrap();
    assert_eq!(san.0.len(), 1);
}
