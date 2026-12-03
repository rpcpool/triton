//! End-to-end checks of `verify` with the public Milan sample report and VCEK.

use triton_attest::{
    Allowlist, Error, Expectations, Product, Report, Revocations, Tcb, testing, verify,
    verify_with_roots,
};

const VCEK_MILAN: &[u8] = include_bytes!("data/vcek_milan.der");
const VCEK_TURIN: &[u8] = include_bytes!("data/vcek_turin.der");
const MEASUREMENT: &str = "7a1e5c266c0108dbc9bb94fa926951320940915d0aafb42464bd88b579ea158d3e1a0dc39b2c60bd95b9c480cd81841f";
const REPORT_DATA: &str = "d447b55d197491bfe15cf298f9de9986b7a7c4be2468b4f6e2d53b71d7c645810b0f2cdfca0040433be063fc1a8293f0f3f8dae7b79fecb3d1cd82bd6a93ebfd";
const MIN_TCB: Tcb = Tcb {
    bootloader: 3,
    tee: 0,
    snp: 8,
    microcode: 115,
    fmc: None,
};

fn report() -> Vec<u8> {
    hex::decode(include_str!("data/report_milan.hex").trim()).unwrap()
}

fn allowlist(measurement: &str, policy: &str) -> Allowlist {
    let json = format!(
        r#"{{"version":1,"releases":[{{"release":"kbs-v0.1.0","measurement":"{measurement}","policy":"{policy}"}}]}}"#
    );
    Allowlist::from_json(json.as_bytes()).unwrap()
}

fn expect<'a>(allow: &'a Allowlist, revoked: &'a Revocations) -> Expectations<'a> {
    let mut report_data = [0u8; 64];
    hex::decode_to_slice(REPORT_DATA, &mut report_data).unwrap();
    Expectations {
        min_tcb: MIN_TCB,
        allowlist: allow,
        revocations: revoked,
        report_data,
        host_data: [0; 32],
        vmpl: 0,
    }
}

#[test]
fn sample_report_verifies() {
    let allow = allowlist(MEASUREMENT, "0x30000");
    let none = Revocations::default();
    let v = verify(&report(), VCEK_MILAN, &expect(&allow, &none)).unwrap();
    assert_eq!(v.product, Product::Milan);
    assert_eq!(v.release, "kbs-v0.1.0");
    assert_eq!(v.policy.to_string(), "0x30000");
    assert_eq!(v.tcb, MIN_TCB);
}

#[test]
fn tampered_report_fails_signature() {
    let allow = allowlist(MEASUREMENT, "0x30000");
    let none = Revocations::default();
    let mut raw = report();
    raw[0x50] ^= 1; // first byte of REPORT_DATA
    let err = verify(&raw, VCEK_MILAN, &expect(&allow, &none)).unwrap_err();
    assert!(matches!(err, Error::BadSignature), "{err}");
}

#[test]
fn nonzero_reserved_bytes_are_rejected() {
    let allow = allowlist(MEASUREMENT, "0x30000");
    let none = Revocations::default();
    // Reserved TCB bytes that `sev` drops on parse (CURRENT, REPORTED, COMMITTED and LAUNCH TCB),
    // a reserved gap, unused CPUID bytes of a v2 report, R and S padding, and the reserved tail.
    for offset in [
        0x3a,
        0x182,
        0x1e2,
        0x1f3,
        0x4c,
        0x188,
        0x2a0 + 0x30,
        0x2a0 + 0x48 + 0x47,
        0x49f,
    ] {
        let mut raw = report();
        raw[offset] ^= 1;
        let Err(err) = verify(&raw, VCEK_MILAN, &expect(&allow, &none)) else {
            panic!("offset {offset:#x} verified");
        };
        assert!(matches!(err, Error::Report(_)), "offset {offset:#x}: {err}");
    }
}

#[test]
fn reserved_bytes_are_rejected_even_when_signed() {
    // A report whose signature covers a nonzero reserved byte still fails to parse.
    for offset in [0x3a, 0x182, 0x1e2, 0x1f3] {
        let mut raw = testing::signed_report(&testing::ReportFields::default());
        raw[offset] = 1;
        testing::resign(&mut raw);
        let err = Report::from_bytes(&raw).unwrap_err();
        assert!(matches!(err, Error::Report(_)), "offset {offset:#x}: {err}");
    }
}

#[test]
fn test_chain_report_verifies_only_with_test_roots() {
    let fields = testing::ReportFields::default();
    let raw = testing::signed_report(&fields);
    let allow = allowlist(&hex::encode(fields.measurement), "0x30000");
    let none = Revocations::default();
    let e = Expectations {
        report_data: fields.report_data,
        ..expect(&allow, &none)
    };
    let v = verify_with_roots(&raw, testing::VCEK_DER, &e, &testing::roots()).unwrap();
    assert_eq!(v.tcb, testing::TCB);
    assert!(matches!(
        verify(&raw, testing::VCEK_DER, &e),
        Err(Error::UntrustedVcek)
    ));
    assert_eq!(
        Report::from_bytes(&raw).unwrap().committed_tcb().unwrap(),
        testing::TCB
    );
}

#[test]
fn wrong_vcek_fails() {
    let allow = allowlist(MEASUREMENT, "0x30000");
    let none = Revocations::default();
    let err = verify(&report(), VCEK_TURIN, &expect(&allow, &none)).unwrap_err();
    assert!(matches!(err, Error::BadSignature), "{err}");
}

#[test]
fn each_expectation_is_enforced() {
    let allow = allowlist(MEASUREMENT, "0x30000");
    let none = Revocations::default();
    let base = expect(&allow, &none);

    let higher_tcb = Expectations {
        min_tcb: Tcb { snp: 9, ..MIN_TCB },
        ..base.clone()
    };
    assert!(matches!(
        verify(&report(), VCEK_MILAN, &higher_tcb),
        Err(Error::TcbTooLow { .. })
    ));

    let other_data = Expectations {
        report_data: [0; 64],
        ..base.clone()
    };
    assert!(matches!(
        verify(&report(), VCEK_MILAN, &other_data),
        Err(Error::ReportData)
    ));

    let other_host = Expectations {
        host_data: [1; 32],
        ..base.clone()
    };
    assert!(matches!(
        verify(&report(), VCEK_MILAN, &other_host),
        Err(Error::HostData { .. })
    ));

    let other_vmpl = Expectations { vmpl: 1, ..base };
    assert!(matches!(
        verify(&report(), VCEK_MILAN, &other_vmpl),
        Err(Error::Vmpl { .. })
    ));
}

#[test]
fn allowlist_is_enforced() {
    let none = Revocations::default();

    let unknown = allowlist(&"00".repeat(48), "0x30000");
    assert!(matches!(
        verify(&report(), VCEK_MILAN, &expect(&unknown, &none)),
        Err(Error::UnknownMeasurement(_))
    ));

    let single_socket = allowlist(MEASUREMENT, "0x130000");
    assert!(matches!(
        verify(&report(), VCEK_MILAN, &expect(&single_socket, &none)),
        Err(Error::Policy(_))
    ));

    let allow = allowlist(MEASUREMENT, "0x30000");
    let revoked = Revocations::from_json(br#"{"version":1,"revoked":["kbs-v0.1.0"]}"#).unwrap();
    assert!(matches!(
        verify(&report(), VCEK_MILAN, &expect(&allow, &revoked)),
        Err(Error::Revoked(_))
    ));
}

#[test]
fn malformed_input_is_rejected() {
    let allow = allowlist(MEASUREMENT, "0x30000");
    let none = Revocations::default();
    let e = expect(&allow, &none);
    assert!(matches!(
        verify(&report()[..100], VCEK_MILAN, &e),
        Err(Error::Report(_))
    ));
    assert!(matches!(
        verify(&report(), &VCEK_MILAN[..100], &e),
        Err(Error::Vcek(_))
    ));
}
