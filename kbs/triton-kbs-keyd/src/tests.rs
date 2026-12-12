//! Sealing, boot and RA-TLS tests with the doubles, verified end to end by `triton-attest`.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_rustls::TlsConnector;
use triton_attest::testing::{self, ReportFields};
use triton_attest::{Allowlist, Expectations, Revocations, Tcb, verify_evidence, verify_leaf};
use x509_cert::der::{Decode as _, Encode as _};

use crate::boot::{self, FORMAT_FILE, GENESIS_PENDING_FILE, GENESIS_RECORD_FILE, Header, Origin};
use crate::disk::Storage as _;
use crate::doubles::{FakeDisk, FakePsp, FakeReports};
use crate::header::Slot;
use crate::keys::DerivedKeys;
use crate::ratls::{Issuer, ServerNames};
use crate::seal::{self, Identity, State};
use crate::snp::{Evidence, ReportSource};
use crate::{Error, front, header};
use triton_kbs_front::evidence::{self, EvidenceResponse};
use triton_kbs_front::{genesis, keyd, proxy, tls};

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

fn state() -> State {
    State {
        tmk: zeroize::Zeroizing::new([0x42; 32]),
        state_version: 7,
        min_release: RELEASE.into(),
        ca_epoch: 0,
        generation: 0,
        grants: 0,
        chain_head: [0; 64],
    }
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
    let blob = seal::seal(&psp, &me, &state(), 1).unwrap();
    let out = seal::unseal(&psp, &me, &ZERO_TCB, &blob).unwrap();
    assert_eq!(out.state, state());
    assert_eq!((out.generation, out.tcb_moved), (1, false));
    // A second seal of the same state uses a new nonce.
    assert_ne!(seal::seal(&psp, &me, &state(), 1).unwrap(), blob);
}

#[test]
fn any_tampered_byte_fails() {
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let blob = seal::seal(&psp, &me, &state(), 1).unwrap();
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
    let blob = seal::seal(&FakePsp::new(CHIP, &me), &me, &state(), 1).unwrap();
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
    let blob = seal::seal(&FakePsp::new(CHIP, &me), &me, &state(), 1).unwrap();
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
    let blob = seal::seal(&FakePsp::new(CHIP, &old), &old, &state(), 1).unwrap();

    let new = identity(&ReportFields {
        committed_tcb: tcb_snp(9),
        ..ReportFields::default()
    });
    let psp = FakePsp::new(CHIP, &new);
    let out = seal::unseal(&psp, &new, &ZERO_TCB, &blob).unwrap();
    assert_eq!(out.state, state());
    assert!(out.tcb_moved);
    let resealed = seal::seal(&psp, &new, &out.state, 2).unwrap();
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
    let blob = seal::seal(&psp, &me, &state(), 1).unwrap();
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
    let blob = seal::seal(&psp, &me, &state(), 1).unwrap();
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
    header::encode(slot_gen, &seal::seal(psp, me, &state(), seal_gen).unwrap()).unwrap()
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

    let first = boot::start(&disk, &header, &psp, &me, RELEASE, &ZERO_TCB, Some("a")).unwrap();
    assert_eq!(first.origin, Origin::Genesis);
    assert_eq!((first.slot, first.generation), (Slot::A, 1));
    assert_eq!(*disk.opens.borrow(), [true]);
    // The header is written last, slot A after slot B.
    assert_eq!(*disk.writes.borrow(), [Slot::B, Slot::A]);
    finish_genesis(&disk.dir, &first.state);

    let header = boot::read_header(&disk).unwrap();
    assert!(matches!(header, Header::Sealed(_)));
    let again = boot::start(&disk, &header, &psp, &me, RELEASE, &ZERO_TCB, Some("a")).unwrap();
    assert_eq!(again.origin, Origin::Unsealed { resealed: false });
    assert_eq!(*again.state.tmk, *first.state.tmk);
    assert_eq!(*disk.opens.borrow(), [true, false]);
    assert_eq!(disk.writes.borrow().len(), 2);
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn genesis_writes_the_layout_marker_and_later_boots_check_it() {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let start = |release: &str| {
        boot::read_header(&disk)
            .and_then(|h| boot::start(&disk, &h, &psp, &me, release, &ZERO_TCB, Some("a")))
    };
    let first = start(RELEASE).unwrap();
    finish_genesis(&disk.dir, &first.state);
    let path = disk.dir.join(FORMAT_FILE);
    let marker = format!(r#"{{"release":"{RELEASE}","v":1}}"#);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), marker);
    assert_eq!(boot::LAYOUT_VERSION, 1);

    // A later release reads the marker and keeps it.
    start("kbs-v9.9.9").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), marker);
    // A later minor revision may add fields.
    std::fs::write(&path, r#"{"release":"kbs-v9.9.9","trustee":"x","v":1}"#).unwrap();
    assert_eq!(boot::check_format(&disk.dir, RELEASE).unwrap(), 1);

    // A newer layout, version 0 and a marker that does not parse all stop the boot.
    for (bad, want) in [
        (r#"{"release":"kbs-v9.9.9","v":2}"#, "newer than version 1"),
        (r#"{"release":"kbs-v9.9.9","v":0}"#, "layout version 0"),
        (r#"{"release":"kbs-v9.9.9"}"#, "not a layout marker"),
        ("", "not a layout marker"),
    ] {
        std::fs::write(&path, bad).unwrap();
        let err = start(RELEASE).unwrap_err();
        assert!(matches!(err, Error::Disk(_)), "{err}");
        assert!(err.to_string().contains(want), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), bad);
    }
    assert!(
        boot::check_format(&disk.dir, RELEASE)
            .unwrap_err()
            .to_string()
            .starts_with("data disk: ")
    );
    // A valid marker padded past the size limit, with or without trailing garbage, stops too.
    for tail in ["", "garbage"] {
        let padded = format!("{marker}{}{tail}", " ".repeat(4096));
        std::fs::write(&path, &padded).unwrap();
        let err = start(RELEASE).unwrap_err();
        assert!(err.to_string().contains("larger than 4096 bytes"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), padded);
    }
    // A marker of exactly the limit still reads.
    let full = format!("{marker}{}", " ".repeat(4096 - marker.len()));
    std::fs::write(&path, &full).unwrap();
    assert_eq!(boot::check_format(&disk.dir, RELEASE).unwrap(), 1);
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn a_data_area_without_a_layout_marker_is_layout_1() {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let first = boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB, "a").unwrap();
    finish_genesis(&disk.dir, &first);
    // A disk from a build without the marker.
    let path = disk.dir.join(FORMAT_FILE);
    std::fs::remove_file(&path).unwrap();
    let header = boot::read_header(&disk).unwrap();
    let booted = boot::start(
        &disk,
        &header,
        &psp,
        &me,
        "kbs-v9.9.9",
        &ZERO_TCB,
        Some("a"),
    )
    .unwrap();
    assert_eq!(*booted.state.tmk, *first.tmk);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        r#"{"release":"kbs-v9.9.9","v":1}"#
    );
    assert!(disk.dir.join(GENESIS_RECORD_FILE).exists());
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
        let err = boot::read_header(&disk)
            .and_then(|h| boot::start(&disk, &h, &psp, &me, RELEASE, &ZERO_TCB, Some("a")))
            .unwrap_err();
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
    disk.open(&crate::keys::disk_key(&state().tmk), true)
        .unwrap();
    let header = boot::read_header(&disk).unwrap();
    let booted = boot::start(&disk, &header, &psp, &me, RELEASE, &ZERO_TCB, Some("a")).unwrap();
    assert_eq!(booted.origin, Origin::Unsealed { resealed: false });
    assert_eq!(*booted.state.tmk, *state().tmk);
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
    assert_eq!(first.min_release, RELEASE);
    assert!(disk.dir.join(GENESIS_PENDING_FILE).exists());
    assert_eq!(*disk.writes.borrow(), [Slot::B, Slot::A]);
    assert_eq!(
        header::decode(&slot(&disk, Slot::A))
            .unwrap()
            .unwrap()
            .generation,
        1
    );
    assert_eq!(slot(&disk, Slot::B), [0; header::SECTOR]);
    finish_genesis(&disk.dir, &first);

    let booted = reboot(&disk, &psp, &me).unwrap();
    assert_eq!(booted.origin, Origin::Unsealed { resealed: false });
    assert_eq!((booted.slot, booted.generation), (Slot::A, 1));
    assert!(booted.ignored.is_empty());
    assert_eq!(*booted.state.tmk, *first.tmk);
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
        disk.open(&crate::keys::disk_key(&state().tmk), true)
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
                assert_eq!(*booted.state.tmk, *state().tmk, "case {i}");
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
        disk.open(&crate::keys::disk_key(&state().tmk), true)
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
    disk.open(&crate::keys::disk_key(&state().tmk), true)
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
fn the_largest_state_fits_a_slot() {
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let state = State {
        min_release: format!("kbs-v{}", "9".repeat(59)),
        generation: u64::MAX,
        grants: u64::MAX,
        chain_head: [0xff; 64],
        ..state()
    };
    let long = State {
        min_release: format!("kbs-v{}", "9".repeat(60)),
        ..state.clone()
    };
    assert!(seal::seal(&psp, &me, &long, 1).is_err());
    // Only generation 0 has no handoff record.
    for (generation, chain_head) in [(0, [1; 64]), (1, [0; 64])] {
        let odd = State {
            generation,
            chain_head,
            ..state.clone()
        };
        assert!(seal::seal(&psp, &me, &odd, 1).is_err());
    }
    let blob = seal::seal(&psp, &me, &state, u64::MAX).unwrap();
    assert!(blob.len() <= header::MAX_BLOB, "{}", blob.len());
    let sector = header::encode(u64::MAX, &blob).unwrap();
    let parsed = header::decode(&sector).unwrap().unwrap();
    let out = seal::unseal(&psp, &me, &ZERO_TCB, parsed.blob).unwrap();
    assert_eq!((out.state, out.generation), (state, u64::MAX));
}

#[test]
fn reseals_alternate_slots_and_never_touch_the_active_one() {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let first = boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB, "a").unwrap();
    finish_genesis(&disk.dir, &first);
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
fn a_newer_layout_stops_the_boot_before_a_reseal() {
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
    finish_genesis(&disk.dir, &first);
    disk.writes.borrow_mut().clear();
    let slots = (slot(&disk, Slot::A), slot(&disk, Slot::B));
    // The committed TCB moved, so this boot would reseal into slot B.
    let new = identity(&ReportFields {
        committed_tcb: tcb_snp(9),
        ..ReportFields::default()
    });
    let psp = FakePsp::new(CHIP, &new);
    let start = || {
        boot::read_header(&disk)
            .and_then(|h| boot::start(&disk, &h, &psp, &new, RELEASE, &ZERO_TCB, Some("a")))
    };
    let path = disk.dir.join(FORMAT_FILE);
    let marker = std::fs::read(&path).unwrap();
    std::fs::write(&path, r#"{"release":"kbs-v9.9.9","v":2}"#).unwrap();
    let err = start().unwrap_err();
    assert!(err.to_string().contains("newer than version 1"), "{err}");
    assert!(disk.writes.borrow().is_empty());
    assert_eq!((slot(&disk, Slot::A), slot(&disk, Slot::B)), slots);
    // With a layout this build reads, the same boot reseals.
    std::fs::write(&path, marker).unwrap();
    let booted = start().unwrap();
    assert_eq!(booted.origin, Origin::Unsealed { resealed: true });
    assert_eq!(*disk.writes.borrow(), [Slot::B]);
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn a_torn_reseal_keeps_the_old_slot() {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let first = boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB, "a").unwrap();
    finish_genesis(&disk.dir, &first);
    let booted = boot::commit(&disk, &psp, &me, &first, Slot::A, 1).unwrap();
    assert_eq!(booted, (Slot::B, 2));
    // The next reseal writes slot A and stops part way through the blob.
    disk.torn.set(true);
    assert!(boot::commit(&disk, &psp, &me, &first, Slot::B, 2).is_err());
    let booted = reboot(&disk, &psp, &me).unwrap();
    assert_eq!((booted.slot, booted.generation), (Slot::B, 2));
    assert_eq!(booted.ignored.len(), 1, "{:?}", booted.ignored);
    assert_eq!(booted.ignored[0].0, Slot::A);
    assert_eq!(*booted.state.tmk, *first.tmk);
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
    finish_genesis(&disk.dir, &first);
    let slot_a = slot(&disk, Slot::A);
    let new = identity(&ReportFields {
        committed_tcb: tcb_snp(9),
        ..ReportFields::default()
    });
    let psp = FakePsp::new(CHIP, &new);
    let booted = reboot(&disk, &psp, &new).unwrap();
    assert_eq!(booted.origin, Origin::Unsealed { resealed: true });
    assert_eq!((booted.slot, booted.generation), (Slot::B, 2));
    assert_eq!(*booted.state.tmk, *first.tmk);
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
fn interrupted_genesis_record_is_finished_on_reboot() {
    let disk = disk();
    let fields = ReportFields::default();
    let me = identity(&fields);
    let psp = FakePsp::new(CHIP, &me);
    let reports = FakeReports::new(fields);

    // Genesis stops before the record; the next boot still reports genesis.
    let first = boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB, "a").unwrap();
    let second = reboot(&disk, &psp, &me).unwrap();
    assert_eq!(second.origin, Origin::Genesis);
    assert_eq!(*second.state.tmk, *first.tmk);

    let path = boot::write_genesis_record(
        &disk.dir,
        &second.state.tmk,
        RELEASE,
        "a",
        &reports,
        &testing::roots(),
    )
    .unwrap();
    let record = std::fs::read(&path).unwrap();
    assert!(!disk.dir.join(GENESIS_PENDING_FILE).exists());
    let booted = reboot(&disk, &psp, &me).unwrap();
    assert_eq!(booted.origin, Origin::Unsealed { resealed: false });

    // A boot that stopped after the record keeps it and clears the marker.
    std::fs::write(disk.dir.join(GENESIS_PENDING_FILE), b"").unwrap();
    let third = reboot(&disk, &psp, &me).unwrap();
    assert_eq!(third.origin, Origin::Genesis);
    boot::write_genesis_record(
        &disk.dir,
        &third.state.tmk,
        "kbs-v0.2.0",
        "a",
        &reports,
        &testing::roots(),
    )
    .unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), record);
    assert!(!disk.dir.join(GENESIS_PENDING_FILE).exists());
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

fn finish_genesis(dir: &std::path::Path, state: &State) {
    let reports = FakeReports::new(ReportFields::default());
    boot::write_genesis_record(dir, &state.tmk, RELEASE, "a", &reports, &testing::roots()).unwrap();
}

#[test]
fn the_genesis_record_verifies_and_names_the_tmk_keys() {
    let dir = tempdir();
    let fields = ReportFields::default();
    let reports = FakeReports::new(fields.clone());
    let tmk = [9u8; 32];
    boot::write_genesis_record(&dir, &tmk, RELEASE, "a", &reports, &testing::roots()).unwrap();
    let record = boot::load_genesis_record(&dir, &tmk).unwrap();
    let keys = DerivedKeys::derive(&tmk, 0);
    assert_eq!(record.doc.ca_pub, crate::ratls::spki_b64(&keys.ca).unwrap());
    assert_eq!(
        record.doc.token_pub,
        crate::ratls::spki_b64(&keys.token).unwrap()
    );
    assert_eq!(
        record.doc.reg_pub,
        crate::ratls::spki_b64(&keys.registry).unwrap()
    );
    assert_eq!(record.doc.genesis_id, crate::keys::genesis_id(&tmk));
    assert_eq!(record.doc.release, RELEASE);
    let allow = allowlist(&fields);
    let none = Revocations::default();
    let verified = record
        .verify(&expect(&allow, &none), &testing::roots())
        .unwrap();
    assert_eq!(verified.measurement, fields.measurement);
    // The doc is a function of TMK, so a rewrite gives the same hash.
    assert_eq!(
        boot::genesis_doc(&tmk, RELEASE, "a")
            .unwrap()
            .hash()
            .unwrap(),
        record.hash().unwrap()
    );

    // The record does not load for another TMK, and a changed file does not parse.
    let err = boot::load_genesis_record(&dir, &[8u8; 32]).unwrap_err();
    assert!(matches!(err, Error::Record(_)), "{err}");
    let path = dir.join(GENESIS_RECORD_FILE);
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replacen(",\"v\":2", ",\"v\":2,\"x\":1", 1)).unwrap();
    assert!(boot::load_genesis_record(&dir, &tmk).is_err());
    std::fs::write(
        &path,
        " ".repeat(triton_attest::genesis::MAX_RECORD_LEN + 1),
    )
    .unwrap();
    assert!(boot::load_genesis_record(&dir, &tmk).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_stored_record_keeps_the_authority_of_the_build_that_ran_genesis() {
    let dir = tempdir();
    let tmk = [9u8; 32];
    let reports = FakeReports::new(ReportFields::default());
    // A record from a build with another authority descriptor, with a report that binds it.
    let doc = triton_attest::GenesisDoc {
        handoff_authority: "b8".repeat(64),
        ..boot::genesis_doc(&tmk, RELEASE, "a").unwrap()
    };
    let evidence = reports.report(&doc.hash().unwrap()).unwrap();
    let stored = triton_attest::GenesisRecord {
        doc: doc.clone(),
        report: evidence.report,
        vcek: Some(evidence.vcek),
    };
    std::fs::write(dir.join(GENESIS_RECORD_FILE), stored.to_json().unwrap()).unwrap();
    // The record is immutable: it loads with its own authority and its own hash.
    let record = boot::load_genesis_record(&dir, &tmk).unwrap();
    assert_eq!(record, stored);
    assert_ne!(
        record.hash().unwrap(),
        boot::genesis_doc(&tmk, RELEASE, "a")
            .unwrap()
            .hash()
            .unwrap()
    );
    // Another TMK still fails, whatever the authority.
    assert!(boot::load_genesis_record(&dir, &[8u8; 32]).is_err());
    // At generation 0 the genesis doc names this build's authority, or the boot stops.
    let err = boot::check_authority(&record.doc, 0).unwrap_err();
    assert!(matches!(err, Error::Record(_)), "{err}");
    boot::check_authority(&boot::genesis_doc(&tmk, RELEASE, "a").unwrap(), 0).unwrap();
    // A later generation may run a build with another authority.
    boot::check_authority(&record.doc, 1).unwrap();
    // A verifier refuses a generation 0 leaf whose authority is not the genesis authority.
    let fields = ReportFields::default();
    let allow = allowlist(&fields);
    let none = Revocations::default();
    let keys = DerivedKeys::derive(&tmk, 0);
    let issuer = Issuer::new(&keys, 0, &doc.hash().unwrap(), RELEASE, &names()).unwrap();
    let inst = instance_from(Arc::new(front::Context::new(
        issuer,
        Arc::new(FakeReports::new(fields.clone())),
        testing::roots(),
        b"{}".to_vec(),
        front::Limits::default(),
    )));
    let err = triton_attest::verify_leaf_for_genesis(
        &inst.leaf_der,
        &doc,
        &expect(&allow, &none),
        &testing::roots(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("handoff_authority"), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_report_that_does_not_bind_the_doc_is_never_stored() {
    struct Unbound(FakeReports);
    impl ReportSource for Unbound {
        fn report(&self, _: &[u8; 64]) -> crate::Result<Evidence> {
            self.0.report(&[0; 64])
        }
    }
    let dir = tempdir();
    let reports = Unbound(FakeReports::new(ReportFields::default()));
    let err = boot::write_genesis_record(&dir, &[9; 32], RELEASE, "a", &reports, &testing::roots())
        .unwrap_err();
    assert!(matches!(err, Error::Record(_)), "{err}");
    assert!(!dir.join(GENESIS_RECORD_FILE).exists());
    // The pinned AMD roots reject the test chain.
    let reports = FakeReports::new(ReportFields::default());
    let pinned = triton_attest::Roots::pinned().unwrap();
    assert!(boot::write_genesis_record(&dir, &[9; 32], RELEASE, "a", &reports, &pinned).is_err());
    assert!(!dir.join(GENESIS_RECORD_FILE).exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_live_leaf_must_come_from_the_genesis_ca() {
    let fields = ReportFields::default();
    let reports = FakeReports::new(fields.clone());
    let allow = allowlist(&fields);
    let none = Revocations::default();
    let tmk = [9u8; 32];
    let doc = boot::genesis_doc(&tmk, RELEASE, "a").unwrap();
    let same = instance(&reports, &tmk);
    let (verified, binding) = triton_attest::verify_leaf_for_genesis(
        &same.leaf_der,
        &doc,
        &expect(&allow, &none),
        &testing::roots(),
    )
    .unwrap();
    assert_eq!(binding.ca_pub, doc.ca_pub);
    assert_eq!(verified.release, RELEASE);
    // Genesis is generation 0, and its chain head is the genesis hash.
    assert_eq!(binding.generation, 0);
    assert_eq!(binding.chain_head, hex::encode(doc.hash().unwrap()));
    assert_eq!(binding.handoff_authority, doc.handoff_authority);
    // The same leaf fails against a genesis doc with another hash.
    let moved = triton_attest::GenesisDoc {
        release: "kbs-v9.9.9".into(),
        ..doc.clone()
    };
    let err = triton_attest::verify_leaf_for_genesis(
        &same.leaf_der,
        &moved,
        &expect(&allow, &none),
        &testing::roots(),
    )
    .unwrap_err();
    assert!(matches!(err, triton_attest::Error::Binding(_)), "{err}");
    // Another TMK is another CA: it fails even with a valid attested leaf.
    let other = instance(&reports, &[8u8; 32]);
    let err = triton_attest::verify_leaf_for_genesis(
        &other.leaf_der,
        &doc,
        &expect(&allow, &none),
        &testing::roots(),
    )
    .unwrap_err();
    assert!(matches!(err, triton_attest::Error::Genesis(_)), "{err}");
    triton_attest::genesis::check_issued_by(&same.ca_der, &doc.ca_pub).unwrap();
    assert!(triton_attest::genesis::check_issued_by(&other.ca_der, &doc.ca_pub).is_err());
}

#[tokio::test]
async fn the_genesis_endpoint_serves_the_stored_record() {
    let dir = tempdir();
    let fields = ReportFields::default();
    let reports = Arc::new(FakeReports::new(fields.clone()));
    let tmk = [4u8; 32];
    boot::write_genesis_record(
        &dir,
        &tmk,
        RELEASE,
        "a",
        reports.as_ref(),
        &testing::roots(),
    )
    .unwrap();
    let record = boot::load_genesis_record(&dir, &tmk).unwrap();
    let inst = instance(&reports, &tmk);
    let router = inst
        .evidence_router(4)
        .merge(genesis::router(record.to_json().unwrap()));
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
    assert_eq!(
        body.as_bytes(),
        std::fs::read(dir.join(GENESIS_RECORD_FILE)).unwrap()
    );
    let served = triton_attest::GenesisRecord::from_json(body.as_bytes()).unwrap();
    let allow = allowlist(&fields);
    let none = Revocations::default();
    served
        .verify(&expect(&allow, &none), &testing::roots())
        .unwrap();
    triton_attest::verify_leaf_for_genesis(
        &leaf,
        &served.doc,
        &expect(&allow, &none),
        &testing::roots(),
    )
    .unwrap();
    server.abort();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The whole path: the front makes its key, gets its leaf and the genesis record over the channel
/// and serves them over TLS. A second front, as after a crash, gets a new leaf from the same CA.
#[tokio::test]
async fn a_front_serves_what_the_key_holder_issues_and_a_new_front_gets_a_new_leaf() {
    let dir = tempdir();
    let fields = ReportFields::default();
    let reports = Arc::new(FakeReports::new(fields.clone()));
    let tmk = [4u8; 32];
    boot::write_genesis_record(
        &dir,
        &tmk,
        RELEASE,
        "a",
        reports.as_ref(),
        &testing::roots(),
    )
    .unwrap();
    let record = boot::load_genesis_record(&dir, &tmk).unwrap();
    let context = Arc::new(front::Context::new(
        issuer(&tmk, RELEASE),
        reports,
        testing::roots(),
        record.to_json().unwrap(),
        front::Limits::default(),
    ));
    let allow = allowlist(&fields);
    let none = Revocations::default();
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
            tokio::task::spawn_blocking(move || triton_kbs_front::prepare(keyd, upstreams, || {}))
                .await
                .unwrap()
                .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let limits = tls::Limits::default();
        let server = tokio::spawn(tls::serve(listener, served.config, served.router, limits));

        let (leaf, response) = fetch(port, &ca, kbs_name(), genesis::PATH).await;
        assert_eq!(leaf, served.leaf_der);
        let body = response.split("\r\n\r\n").nth(1).unwrap();
        assert_eq!(body.as_bytes(), record.to_json().unwrap());
        let genesis = triton_attest::GenesisRecord::from_json(body.as_bytes()).unwrap();
        genesis
            .verify(&expect(&allow, &none), &testing::roots())
            .unwrap();
        let roots = testing::roots();
        triton_attest::verify_leaf_for_genesis(&leaf, &genesis.doc, &expect(&allow, &none), &roots)
            .unwrap();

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
            &expect(&allow, &none),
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
    std::fs::remove_dir_all(&dir).unwrap();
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

fn genesis_hash(tmk: &[u8; 32]) -> [u8; 64] {
    boot::genesis_doc(tmk, RELEASE, "a")
        .unwrap()
        .hash()
        .unwrap()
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
    let keys = DerivedKeys::derive(tmk, 0);
    Issuer::new(&keys, 0, &genesis_hash(tmk), release, &names()).unwrap()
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

fn expect<'a>(allow: &'a Allowlist, none: &'a Revocations) -> Expectations<'a> {
    Expectations {
        min_tcb: testing::TCB,
        allowlist: allow,
        revocations: none,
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
    assert_ne!(a.binding.hpke_pub, b.binding.hpke_pub);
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
    let none = Revocations::default();
    let (verified, binding) =
        verify_leaf(&inst.leaf_der, &expect(&allow, &none), &testing::roots()).unwrap();
    assert_eq!(verified.release, RELEASE);
    assert_eq!(binding, inst.binding);
    // The CMW carries the exact raw report.
    let cmw = triton_attest::RaTlsEvidence::from_certificate(&inst.leaf_der).unwrap();
    assert_eq!(cmw.report, inst.report);
    assert!(cmw.ask.is_some() && cmw.ark.is_some());

    // The pinned AMD roots reject the test chain.
    let pinned = triton_attest::Roots::pinned().unwrap();
    assert!(verify_leaf(&inst.leaf_der, &expect(&allow, &none), &pinned).is_err());
    // A measurement outside the allowlist fails.
    let other = allowlist(&ReportFields {
        measurement: [0x99; 48],
        ..fields
    });
    assert!(verify_leaf(&inst.leaf_der, &expect(&other, &none), &testing::roots()).is_err());
}

#[test]
fn leaf_with_a_report_for_another_key_fails() {
    // A report bound to instance A's binding doc, inside a leaf with another key.
    let fields = ReportFields::default();
    let reports = FakeReports::new(fields.clone());
    let a = instance(&reports, &[1; 32]);
    let b = instance(&reports, &[1; 32]);
    let allow = allowlist(&fields);
    let none = Revocations::default();
    let evidence = triton_attest::RaTlsEvidence::from_certificate(&a.leaf_der).unwrap();
    let err = verify_evidence(
        &evidence.report,
        &evidence.vcek,
        &evidence.binding,
        &[0; 32],
        &b.leaf_der,
        &expect(&allow, &none),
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
    let none = Revocations::default();
    let err = verify_leaf(&inst.leaf_der, &expect(&allow, &none), &testing::roots()).unwrap_err();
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
        &expect(&allow, &none),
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
    let none = Revocations::default();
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
        let (_, binding) = verify_leaf(&leaf, &expect(&allow, &none), &testing::roots()).unwrap();
        let (verified, fresh_binding) = verify_evidence(
            &report,
            &vcek_der,
            answer.binding.as_bytes(),
            &nonce,
            &leaf,
            &expect(&allow, &none),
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
                &expect(&allow, &none),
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
fn derived_keys_and_ca_match_known_answers() {
    use sha2::Digest as _;
    let keys = DerivedKeys::derive(&[7; 32], 3);
    let ca = crate::ratls::ca_certificate(&keys).unwrap();
    let hex32 = |b: &[u8]| hex::encode(b);
    // Each P-384 scalar is 48 bytes.
    assert_eq!(
        hex32(&keys.ca.to_bytes()),
        "638a53370781e976d37d9ebd0f58c41dc161db9558ea43e9906a001eff644d558cdfc80c9082651ae5cd3964b3d91205"
    );
    assert_eq!(
        hex32(&keys.token.to_bytes()),
        "73f1facd9e22ac3c35e0525cc74a5082ee14fbf55fbd99248cee6ab659102d69d6534ac354ffdc7b9d74f84beca93430"
    );
    assert_eq!(
        hex32(&keys.registry.to_bytes()),
        "7244f2779bb1051e60db58ff795a78c5c01563250a38f940a50267584bd7ffcf703d46f2c5df78c8df549dd83be8bf98"
    );
    assert_eq!(
        hex32(keys.storage.as_ref()),
        "252395001cdfdc94b3f3a4a16c66ef02110756ea5c932df9a3f05f81e85f14b4"
    );
    // The CA certificate is deterministic, so its bytes are pinned too.
    assert_eq!(
        hex32(&sha2::Sha256::digest(&ca)),
        "58722bbdee601cb2a99d25e4866b11e713dc53622fa991183003c304eeb749e2"
    );
}

/// Serves the evidence router and the proxy to `upstream` over TLS.
async fn start_proxy(
    inst: &Instance,
    upstream: std::net::SocketAddr,
    limits: proxy::Limits,
) -> (u16, tokio::task::JoinHandle<triton_kbs_front::Result<()>>) {
    let router = inst.evidence_router(4).merge(proxy::router(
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
    assert!(down.starts_with("HTTP/1.1 502"), "{down}");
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
    let ca_pub = crate::ratls::spki_b64(&DerivedKeys::derive(&[3; 32], 0).ca).unwrap();
    check_issued_by(&inst.leaf_der, &ca_pub).unwrap();
    let other = crate::ratls::spki_b64(&DerivedKeys::derive(&[4; 32], 0).ca).unwrap();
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
        crate::token::subject(0).unwrap(),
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
    let ca_pub = crate::ratls::spki_b64(&DerivedKeys::derive(&[3; 32], 0).ca).unwrap();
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
    let none = Revocations::default();
    let err = triton_attest::verify_leaf_for_genesis(
        &inst.leaf_der,
        &doc,
        &expect(&allow, &none),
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
    let ca = crate::ratls::ca_certificate(&DerivedKeys::derive(&[3; 32], 0)).unwrap();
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
    let keys = DerivedKeys::derive(&tmk, 0);
    let names = ServerNames::parse("kbs-a.ontriton.io").unwrap();
    let issuer = Issuer::new(&keys, 0, &genesis_hash(&tmk), RELEASE, &names).unwrap();
    let key = p256::SecretKey::from_slice(&[7; 32]).unwrap().public_key();
    let spki =
        SubjectPublicKeyInfoOwned::try_from(key.to_public_key_der().unwrap().as_bytes()).unwrap();
    let leaf = issuer
        .issue_for(spki, &reports, &testing::roots())
        .unwrap()
        .leaf_der;
    let allow = allowlist(&fields);
    let none = Revocations::default();
    // The evidence and the binding hold for this leaf. Only its key type is wrong.
    verify_leaf(&leaf, &expect(&allow, &none), &testing::roots()).unwrap();
    let doc = boot::genesis_doc(&tmk, RELEASE, "a").unwrap();
    let err = triton_attest::verify_leaf_for_genesis(
        &leaf,
        &doc,
        &expect(&allow, &none),
        &testing::roots(),
    )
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
    let state = tempdir();
    let reports = FakeReports::new(ReportFields::default());
    let tmk = [0x61; 32];
    boot::write_genesis_record(&state, &tmk, RELEASE, "a", &reports, &testing::roots()).unwrap();
    std::fs::copy(state.join(GENESIS_RECORD_FILE), dir.join("genesis.json")).unwrap();
    let own = instance(&reports, &tmk);
    std::fs::write(dir.join("leaf.der"), &own.leaf_der).unwrap();
    std::fs::write(dir.join("ca.der"), &own.ca_der).unwrap();
    std::fs::write(
        dir.join("other-leaf.der"),
        instance(&reports, &[0x62; 32]).leaf_der,
    )
    .unwrap();
    std::fs::remove_dir_all(&state).unwrap();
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
    let keys = DerivedKeys::derive(&[3; 32], 0);
    let genesis = genesis_hash(&[3; 32]);
    let key = crate::ratls::random_key().unwrap().public_key();
    let leaf = Issuer::new(&keys, 0, &genesis, RELEASE, &names)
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

/// A disk after genesis with one counted grant: slot A at generation 1 with no grant, slot B
/// at generation 2 with one.
fn granted_once() -> (FakeDisk, Identity, FakePsp) {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let header = boot::read_header(&disk).unwrap();
    let first = boot::start(&disk, &header, &psp, &me, RELEASE, &ZERO_TCB, Some("a")).unwrap();
    finish_genesis(&disk.dir, &first.state);
    let state = count(&disk, &psp, &me, 0).unwrap();
    assert_eq!(state.grants, 1);
    (disk, me, psp)
}

/// Counts one grant as a running instance of the sealed identity that holds `grants`.
fn count(disk: &FakeDisk, psp: &FakePsp, me: &Identity, grants: u64) -> crate::Result<State> {
    let sealed = boot::sealed_state(disk, psp, me, &ZERO_TCB)?;
    let held = crate::handoff::Held {
        genesis_id: crate::keys::genesis_id(&sealed.tmk),
        genesis_hash: [0; 64],
        generation: 0,
        grants,
        head: [0; 64],
    };
    boot::count_grant(disk, psp, me, &ZERO_TCB, &held)
}

fn boot_again(disk: &FakeDisk, psp: &FakePsp, me: &Identity) -> crate::Result<boot::Booted> {
    boot::read_header(disk)
        .and_then(|h| boot::start(disk, &h, psp, me, RELEASE, &ZERO_TCB, Some("a")))
}

#[test]
fn a_counted_grant_raises_the_floor_and_boots_again() {
    let (disk, me, psp) = granted_once();
    let floor = boot::read_floor(&disk.dir, &me).unwrap().unwrap();
    assert_eq!((floor.generation, floor.grants), (0, 1));
    let booted = boot_again(&disk, &psp, &me).unwrap();
    assert_eq!((booted.slot, booted.state.grants), (Slot::B, 1));
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn a_crash_between_the_slot_and_the_floor_boots_with_the_new_count() {
    let (disk, me, psp) = granted_once();
    // The second grant reaches its slot, and the crash comes before the floor write.
    let before = std::fs::read(disk.dir.join(floor_name(&me))).unwrap();
    assert_eq!(count(&disk, &psp, &me, 1).unwrap().grants, 2);
    std::fs::write(disk.dir.join(floor_name(&me)), before).unwrap();
    let booted = boot_again(&disk, &psp, &me).unwrap();
    assert_eq!(booted.state.grants, 2);
    let floor = boot::read_floor(&disk.dir, &me).unwrap().unwrap();
    assert_eq!(floor.grants, 2);
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn a_torn_grant_write_boots_from_the_old_slot_with_the_old_count() {
    let (disk, me, psp) = granted_once();
    disk.torn.set(true);
    // The write of the second count stops inside the blob. No count rose and no grant left.
    assert!(count(&disk, &psp, &me, 1).is_err());
    let floor = boot::read_floor(&disk.dir, &me).unwrap().unwrap();
    assert_eq!(floor.grants, 1);
    let booted = boot_again(&disk, &psp, &me).unwrap();
    assert_eq!((booted.slot, booted.state.grants), (Slot::B, 1));
    assert_eq!(booted.ignored.len(), 1);
    // The next grant counts from the slot that survived.
    assert_eq!(count(&disk, &psp, &me, 1).unwrap().grants, 2);
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn a_lost_newest_slot_after_a_counted_grant_stops_the_boot() {
    let (disk, me, psp) = granted_once();
    let writes = disk.writes.borrow().len();
    // Slot B held the count. Without it, slot A opens with no grant: below the floor.
    for lost in [broken(slot(&disk, Slot::B)), [0xff; header::SECTOR]] {
        set_slot(&disk, Slot::B, lost);
        let err = boot_again(&disk, &psp, &me).unwrap_err();
        assert!(matches!(err, Error::Rollback(_)), "{err}");
        assert!(err.to_string().contains("generation 0 with 0 grants"));
        // The floor refuses the count by itself, for an instance that holds the old slot.
        let err = count(&disk, &psp, &me, 0).unwrap_err();
        assert!(matches!(err, Error::Rollback(_)), "{err}");
    }
    disk.unreadable.set(Some(Slot::B));
    assert!(matches!(
        boot_again(&disk, &psp, &me).unwrap_err(),
        Error::Rollback(_)
    ));
    assert_eq!(disk.writes.borrow().len(), writes);
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn a_floor_that_does_not_parse_stops_the_boot() {
    let (disk, me, psp) = granted_once();
    std::fs::write(disk.dir.join(floor_name(&me)), b"{}").unwrap();
    assert!(matches!(
        boot_again(&disk, &psp, &me).unwrap_err(),
        Error::Rollback(_)
    ));
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn another_build_keeps_its_own_floor() {
    let (disk, me, _) = granted_once();
    let other = Identity {
        measurement: [9; 48],
        ..me.clone()
    };
    assert_eq!(boot::read_floor(&disk.dir, &other).unwrap(), None);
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
        crate::handoff::Build::compiled(tag).unwrap();
    }
}

fn floor_name(me: &Identity) -> String {
    format!("seal-floor-{}.json", hex::encode(&me.measurement[..16]))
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
    let err = boot::start(&disk, &header, &psp, &me, RELEASE, &ZERO_TCB, None).unwrap_err();
    assert!(matches!(err, Error::Genesis(_)), "{err}");
    assert_eq!(
        err.to_string(),
        "genesis refused: a new series needs a label, and the host passed none in \
         opt/one.triton/series"
    );
    for bad in ["", "A", "kbs-a", "a23456789"] {
        let err = boot::start(&disk, &header, &psp, &me, RELEASE, &ZERO_TCB, Some(bad));
        assert!(matches!(err, Err(Error::Genesis(_))), "{bad}");
    }
    assert!(disk.opens.borrow().is_empty() && disk.writes.borrow().is_empty());
    assert!(matches!(boot::read_header(&disk).unwrap(), Header::Blank));
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

/// The label is in the genesis doc, so another label gives another genesis hash, and a
/// stored record with a changed label no longer matches its report.
#[test]
fn the_genesis_hash_covers_the_series_label() {
    let tmk = [9u8; 32];
    let a = boot::genesis_doc(&tmk, RELEASE, "a").unwrap();
    let b = boot::genesis_doc(&tmk, RELEASE, "b").unwrap();
    assert_eq!((a.series.as_str(), b.series.as_str()), ("a", "b"));
    assert_ne!(a.hash().unwrap(), b.hash().unwrap());
    assert!(boot::genesis_doc(&tmk, RELEASE, "B").is_err());

    let dir = tempdir();
    let fields = ReportFields::default();
    let reports = FakeReports::new(fields.clone());
    boot::write_genesis_record(&dir, &tmk, RELEASE, "b", &reports, &testing::roots()).unwrap();
    let record = boot::load_genesis_record(&dir, &tmk).unwrap();
    assert_eq!(record.doc, b);
    let allow = allowlist(&fields);
    let none = Revocations::default();
    record
        .verify(&expect(&allow, &none), &testing::roots())
        .unwrap();
    let mut relabelled = record.clone();
    relabelled.doc.series = "a".into();
    let err = relabelled
        .verify(&expect(&allow, &none), &testing::roots())
        .unwrap_err();
    assert!(matches!(err, triton_attest::Error::ReportData), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// After genesis the label comes from the record. A host label is compared and never taken.
#[test]
fn a_host_label_that_differs_from_the_record_stops_the_boot() {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let header = boot::read_header(&disk).unwrap();
    let first = boot::start(&disk, &header, &psp, &me, RELEASE, &ZERO_TCB, Some("a")).unwrap();
    let label = boot::pending_series(&disk.dir).unwrap();
    assert_eq!(label, "a");
    let reports = FakeReports::new(ReportFields::default());
    let roots = testing::roots();
    boot::write_genesis_record(
        &disk.dir,
        &first.state.tmk,
        RELEASE,
        &label,
        &reports,
        &roots,
    )
    .unwrap();

    // The host passes another label on the next boot. The disk keeps series a.
    let header = boot::read_header(&disk).unwrap();
    let again = boot::start(&disk, &header, &psp, &me, RELEASE, &ZERO_TCB, Some("b")).unwrap();
    let record = boot::load_genesis_record(&disk.dir, &again.state.tmk).unwrap();
    assert_eq!(record.doc.series, "a");
    boot::check_series(&record.doc, None).unwrap();
    boot::check_series(&record.doc, Some("a")).unwrap();
    let err = boot::check_series(&record.doc, Some("b")).unwrap_err();
    assert_eq!(
        err.to_string(),
        "series: the host passed series b, and the genesis record of this disk names series a"
    );
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

/// A genesis that stopped before its record keeps the label on the data area.
#[test]
fn an_interrupted_genesis_keeps_its_label() {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB, "b2").unwrap();
    assert_eq!(reboot(&disk, &psp, &me).unwrap().origin, Origin::Genesis);
    assert_eq!(boot::pending_series(&disk.dir).unwrap(), "b2");
    for bad in [&b""[..], b"B", b"b2\n", b"a23456789012345678"] {
        std::fs::write(disk.dir.join(GENESIS_PENDING_FILE), bad).unwrap();
        assert!(boot::pending_series(&disk.dir).is_err(), "{bad:?}");
    }
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

/// The leaf of a series names the host of that series and nothing else.
#[test]
fn the_leaf_names_the_host_of_its_series_alone() {
    use triton_attest::check_server_name;
    use x509_cert::ext::pkix::SubjectAltName;

    let reports = FakeReports::new(ReportFields::default());
    let tmk = [3; 32];
    let keys = DerivedKeys::derive(&tmk, 0);
    let names = ServerNames::for_series(triton_attest::series::HOST_TEMPLATE, "a").unwrap();
    let issuer = Issuer::new(&keys, 0, &genesis_hash(&tmk), RELEASE, &names).unwrap();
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
