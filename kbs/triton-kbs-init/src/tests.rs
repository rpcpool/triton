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

use crate::boot::{self, GENESIS_PENDING_FILE, Origin};
use crate::disk::Storage as _;
use crate::doubles::{FakeDisk, FakePsp, FakeReports};
use crate::evidence::{self, EvidenceResponse};
use crate::header::Slot;
use crate::keys::DerivedKeys;
use crate::ratls::{Instance, ServerNames};
use crate::seal::{self, Identity, State};
use crate::snp::{Evidence, ReportSource};
use crate::{Error, header, proxy, tls};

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
    // Firmware at the old TCB cannot open the new seal.
    let err = seal::unseal(&FakePsp::new(CHIP, &old), &old, &ZERO_TCB, &resealed).unwrap_err();
    assert!(matches!(err, Error::Unseal), "{err}");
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

fn reboot(disk: &FakeDisk, psp: &FakePsp, me: &Identity) -> crate::Result<boot::Booted> {
    let slots = boot::read_slots(disk)?;
    boot::boot(disk, &slots, psp, me, &ZERO_TCB)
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
fn blank_slots_fail_closed_and_never_format() {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let err = reboot(&disk, &psp, &me).unwrap_err();
    assert!(matches!(err, Error::NoSealedTmk), "{err}");
    assert_eq!(
        err.to_string(),
        "no sealed TMK on the data disk; a handoff or recovery is required"
    );
    assert!(disk.opens.borrow().is_empty());
    assert!(disk.writes.borrow().is_empty());
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

#[test]
fn genesis_once_then_unseal() {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    set_slot(&disk, Slot::B, [0; header::SECTOR]);

    let first = boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB).unwrap();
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
    let err = boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB).unwrap_err();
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
        let err = boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB).unwrap_err();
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
    assert!(matches!(reboot(&disk, &psp, &me), Err(Error::NoUsableSlot)));
    let err = boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB).unwrap_err();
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
    let slots = boot::read_slots(&disk).unwrap();
    let err = boot::boot(&disk, &slots, &psp, &high, &tcb_snp(9)).unwrap_err();
    assert!(matches!(err, Error::NoUsableSlot), "{err}");
    set_slot(&disk, Slot::B, sealed_slot(&psp, &high, 1, 1));
    let slots = boot::read_slots(&disk).unwrap();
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
        min_release: format!("kbs-v{}", "9".repeat(250)),
        ..state()
    };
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
    let first = boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB).unwrap();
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
fn a_torn_reseal_keeps_the_old_slot() {
    let disk = disk();
    let me = identity(&ReportFields::default());
    let psp = FakePsp::new(CHIP, &me);
    let first = boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB).unwrap();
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
    let first = boot::genesis(&disk, &FakePsp::new(CHIP, &old), &old, RELEASE, &ZERO_TCB).unwrap();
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
    let err = boot::genesis(&disk, &psp, &me, RELEASE, &min).unwrap_err();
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
    let first = boot::genesis(&disk, &psp, &me, RELEASE, &ZERO_TCB).unwrap();
    let second = reboot(&disk, &psp, &me).unwrap();
    assert_eq!(second.origin, Origin::Genesis);
    assert_eq!(*second.state.tmk, *first.tmk);

    let path =
        boot::write_genesis_record(&disk.dir, RELEASE, &instance(&reports, &second.state.tmk))
            .unwrap();
    let record = std::fs::read(&path).unwrap();
    assert!(!disk.dir.join(GENESIS_PENDING_FILE).exists());
    let booted = reboot(&disk, &psp, &me).unwrap();
    assert_eq!(booted.origin, Origin::Unsealed { resealed: false });

    // A boot that stopped after the record keeps it and clears the marker.
    std::fs::write(disk.dir.join(GENESIS_PENDING_FILE), b"").unwrap();
    let third = reboot(&disk, &psp, &me).unwrap();
    assert_eq!(third.origin, Origin::Genesis);
    boot::write_genesis_record(&disk.dir, RELEASE, &instance(&reports, &third.state.tmk)).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), record);
    assert!(!disk.dir.join(GENESIS_PENDING_FILE).exists());
    std::fs::remove_dir_all(&disk.dir).unwrap();
}

fn finish_genesis(dir: &std::path::Path, state: &State) {
    let reports = FakeReports::new(ReportFields::default());
    boot::write_genesis_record(dir, RELEASE, &instance(&reports, &state.tmk)).unwrap();
}

fn tempdir() -> std::path::PathBuf {
    let mut name = [0u8; 8];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut name);
    let dir = std::env::temp_dir().join(format!("triton-kbs-init-{}", hex::encode(name)));
    std::fs::create_dir(&dir).unwrap();
    dir
}

fn names() -> ServerNames {
    ServerNames {
        dns: vec!["kbs.ontriton.io".into()],
        ips: vec![IpAddr::V4(Ipv4Addr::new(10, 43, 0, 51))],
    }
}

fn instance(reports: &FakeReports, tmk: &[u8; 32]) -> Instance {
    instance_for(reports, tmk, RELEASE)
}

fn instance_for(reports: &FakeReports, tmk: &[u8; 32], release: &str) -> Instance {
    let keys = DerivedKeys::derive(tmk, 0);
    Instance::new(&keys, release, &names(), reports, &testing::roots()).unwrap()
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
    reports: Arc<dyn ReportSource>,
    inst: &Instance,
    max_jobs: usize,
    limits: tls::Limits,
) -> (u16, tokio::task::JoinHandle<crate::Result<()>>) {
    let router = evidence::router(reports, &inst.binding_json, max_jobs).unwrap();
    let config = tls::server_config(inst).unwrap();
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
    ServerName::try_from("kbs.ontriton.io").unwrap()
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
        open: std::sync::Mutex::new(false),
        opened: std::sync::Condvar::new(),
        entered: tokio::sync::Notify::new(),
    });
    let inst = instance(&reports.inner, &[3; 32]);
    let (port, server) = start(reports.clone(), &inst, 1, tls::Limits::default()).await;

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
    let (port, server) = start(reports, &inst, 4, limits).await;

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
        format!("GET {path} HTTP/1.1\r\nHost: kbs.ontriton.io\r\nConnection: close\r\n\r\n");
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
    let (port, server) = start(reports.clone(), &inst, 4, tls::Limits::default()).await;

    let allow = allowlist(&fields);
    let none = Revocations::default();
    let nonce = [0x6e; 32];
    for name in [
        ServerName::try_from("kbs.ontriton.io").unwrap(),
        ServerName::IpAddress(Ipv4Addr::new(10, 43, 0, 51).into()),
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

    let name = ServerName::try_from("kbs.ontriton.io").unwrap();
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
    let router = evidence::router(reports, &inst.binding_json, 4).unwrap();
    let config = tls::server_config(&inst).unwrap();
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
    assert_eq!(
        hex32(&keys.ca.to_bytes()),
        "141b7bb40f7df00975e44bfbfa2fa13194b135870afb3dbf39d1649695752ecb"
    );
    assert_eq!(
        hex32(&keys.token.to_bytes()),
        "e7d6b8a7cb71e92b14f2bf1bc2751032795c5f68214b2f1cd295009ccf3e18ec"
    );
    assert_eq!(
        hex32(&keys.registry.to_bytes()),
        "a9f4c48a62c841d78afea38110571461b4cacaebf53b1e4fc664cbc8eea2da80"
    );
    assert_eq!(
        hex32(keys.storage.as_ref()),
        "252395001cdfdc94b3f3a4a16c66ef02110756ea5c932df9a3f05f81e85f14b4"
    );
    // The CA certificate is deterministic, so its bytes are pinned too.
    assert_eq!(
        hex32(&sha2::Sha256::digest(&ca)),
        "c570836ea8c88e23f44a981b2b94feaf3c09deed434e0c87fbc9020ed2f15e6c"
    );
}

/// Serves the evidence router and the proxy to `upstream` over TLS.
async fn start_proxy(
    inst: &Instance,
    upstream: std::net::SocketAddr,
    limits: proxy::Limits,
) -> (u16, tokio::task::JoinHandle<crate::Result<()>>) {
    let reports = Arc::new(FakeReports::new(ReportFields::default()));
    let router = evidence::router(reports, &inst.binding_json, 4)
        .unwrap()
        .merge(proxy::router(upstream, limits));
    let config = tls::server_config(inst).unwrap();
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
        "POST {path} HTTP/1.1\r\nHost: kbs.ontriton.io\r\nConnection: close\r\n{extra}\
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
