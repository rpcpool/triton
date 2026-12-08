//! The GHCB certificate table with the test AMD chain. `test-cert-table.bin` comes from the KBS
//! launcher (`kbs/triton-kbs-launch`), so this test also checks that both sides agree on the layout.

use triton_attest::testing::{self, ReportFields};
use triton_attest::{CertTable, Error, Product, Report, Roots, Tcb};

const GOLDEN: &[u8] = include_bytes!("data/test-cert-table.bin");

fn test_table() -> CertTable {
    let (ark, ask) = testing::roots().chain_der(Product::Milan).unwrap();
    CertTable {
        vcek: testing::VCEK_DER.to_vec(),
        ask,
        ark,
    }
}

fn report(fields: &ReportFields) -> Report {
    Report::from_bytes(&testing::signed_report(fields)).unwrap()
}

#[test]
fn the_launcher_table_parses_to_the_test_chain() {
    assert_eq!(CertTable::parse(GOLDEN).unwrap(), test_table());
    assert_eq!(test_table().to_bytes(), GOLDEN);
}

#[test]
fn the_test_chain_verifies_a_test_report() {
    let (vcek, product) = CertTable::parse(GOLDEN)
        .unwrap()
        .verify(&report(&ReportFields::default()), &testing::roots())
        .unwrap();
    assert_eq!(product, Product::Milan);
    assert_eq!(vcek.tcb(), testing::TCB);
}

#[test]
fn the_pinned_roots_reject_the_test_chain() {
    let err = test_table()
        .verify(&report(&ReportFields::default()), &Roots::pinned().unwrap())
        .unwrap_err();
    assert!(matches!(err, Error::UntrustedVcek), "{err}");
}

#[test]
fn a_report_for_another_tcb_or_chip_fails() {
    let fields = ReportFields {
        reported_tcb: Tcb {
            microcode: testing::TCB.microcode + 1,
            ..testing::TCB
        },
        ..ReportFields::default()
    };
    let err = test_table()
        .verify(&report(&fields), &testing::roots())
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::VcekMismatch {
                field: "REPORTED_TCB",
                ..
            }
        ),
        "{err}"
    );

    let mut raw = testing::signed_report(&ReportFields::default());
    raw[0x1a0] ^= 1;
    testing::resign(&mut raw);
    let err = test_table()
        .verify(&Report::from_bytes(&raw).unwrap(), &testing::roots())
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::VcekMismatch {
                field: "CHIP_ID",
                ..
            }
        ),
        "{err}"
    );
}

#[test]
fn a_report_the_vcek_did_not_sign_fails() {
    let mut raw = testing::signed_report(&ReportFields::default());
    raw[0x50] ^= 1;
    let err = test_table()
        .verify(&Report::from_bytes(&raw).unwrap(), &testing::roots())
        .unwrap_err();
    assert!(matches!(err, Error::BadSignature), "{err}");
}

#[test]
fn a_swapped_ask_and_ark_fail() {
    let t = test_table();
    let swapped = CertTable {
        ask: t.ark.clone(),
        ark: t.ask.clone(),
        ..t
    };
    let err = swapped
        .verify(&report(&ReportFields::default()), &testing::roots())
        .unwrap_err();
    assert!(
        err.to_string().contains("the ASK is not the pinned"),
        "{err}"
    );
}
