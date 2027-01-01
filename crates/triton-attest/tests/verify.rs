//! End-to-end checks of `verify` with the public Milan sample report and VCEK.

use triton_attest::{
    Allowlist, Error, Expectations, Product, Report, Tcb, testing, verify, verify_with_roots,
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

fn expect<'a>(allow: &'a Allowlist) -> Expectations<'a> {
    let mut report_data = [0u8; 64];
    hex::decode_to_slice(REPORT_DATA, &mut report_data).unwrap();
    Expectations {
        min_tcb: MIN_TCB,
        allowlist: allow,
        report_data,
        host_data: [0; 32],
        vmpl: 0,
    }
}

#[test]
fn sample_report_verifies() {
    let allow = allowlist(MEASUREMENT, "0x30000");
    let v = verify(&report(), VCEK_MILAN, &expect(&allow)).unwrap();
    assert_eq!(v.product, Product::Milan);
    assert_eq!(v.release, "kbs-v0.1.0");
    assert_eq!(v.policy.to_string(), "0x30000");
    assert_eq!(v.tcb, MIN_TCB);
}

#[test]
fn tampered_report_fails_signature() {
    let allow = allowlist(MEASUREMENT, "0x30000");
    let mut raw = report();
    raw[0x50] ^= 1; // first byte of REPORT_DATA
    let err = verify(&raw, VCEK_MILAN, &expect(&allow)).unwrap_err();
    assert!(matches!(err, Error::BadSignature), "{err}");
}

#[test]
fn nonzero_reserved_bytes_are_rejected() {
    let allow = allowlist(MEASUREMENT, "0x30000");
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
        let Err(err) = verify(&raw, VCEK_MILAN, &expect(&allow)) else {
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
    let e = Expectations {
        report_data: fields.report_data,
        ..expect(&allow)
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
    let err = verify(&report(), VCEK_TURIN, &expect(&allow)).unwrap_err();
    assert!(matches!(err, Error::BadSignature), "{err}");
}

#[test]
fn each_expectation_is_enforced() {
    let allow = allowlist(MEASUREMENT, "0x30000");
    let base = expect(&allow);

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
    let unknown = allowlist(&"00".repeat(48), "0x30000");
    assert!(matches!(
        verify(&report(), VCEK_MILAN, &expect(&unknown)),
        Err(Error::UnknownMeasurement(_))
    ));

    let single_socket = allowlist(MEASUREMENT, "0x130000");
    assert!(matches!(
        verify(&report(), VCEK_MILAN, &expect(&single_socket)),
        Err(Error::Policy(_))
    ));
}

#[test]
fn malformed_input_is_rejected() {
    let allow = allowlist(MEASUREMENT, "0x30000");
    let e = expect(&allow);
    assert!(matches!(
        verify(&report()[..100], VCEK_MILAN, &e),
        Err(Error::Report(_))
    ));
    assert!(matches!(
        verify(&report(), &VCEK_MILAN[..100], &e),
        Err(Error::Vcek(_))
    ));
}

fn test_expect<'a>(
    fields: &testing::ReportFields,
    min_tcb: Tcb,
    allow: &'a Allowlist,
) -> Expectations<'a> {
    Expectations {
        min_tcb,
        report_data: fields.report_data,
        ..expect(allow)
    }
}

#[test]
fn a_turin_report_verifies_with_its_whole_chip_id() {
    let fields = testing::turin::fields();
    let allow = allowlist(&hex::encode(fields.measurement), "0x30000");
    let e = test_expect(&fields, testing::turin::TCB, &allow);
    let roots = testing::turin::roots();
    let raw = testing::turin::signed_report(&fields);
    let v = verify_with_roots(&raw, testing::turin::VCEK_DER, &e, &roots).unwrap();
    assert_eq!(v.product, Product::Turin);
    assert_eq!(v.tcb, testing::turin::TCB);
    // The chip ID is the 64-byte report field, the value that records and entries hold.
    assert_eq!(v.chip_id, testing::turin::chip_id());
    assert_eq!(v.chip_id.len(), 64);
    assert_eq!(v.chip_id[8..], [0; 56]);

    // A byte after the 8-byte hwID names another chip, at each end of the rest of the field.
    for at in [8, 63] {
        let mut chip = testing::turin::chip_id();
        chip[at] = 1;
        let raw = testing::turin::signed_report_on(&fields, &chip);
        let err = verify_with_roots(&raw, testing::turin::VCEK_DER, &e, &roots).unwrap_err();
        assert!(
            matches!(
                err,
                Error::VcekMismatch {
                    field: "CHIP_ID",
                    ..
                }
            ),
            "byte {at}: {err}"
        );
    }
    // Another hwID in the first 8 bytes fails too.
    let mut chip = testing::turin::chip_id();
    chip[7] ^= 1;
    let raw = testing::turin::signed_report_on(&fields, &chip);
    assert!(verify_with_roots(&raw, testing::turin::VCEK_DER, &e, &roots).is_err());
}

#[test]
fn a_hw_id_of_another_length_than_the_product_is_refused() {
    let turin = triton_attest::Vcek::from_der(testing::turin::VCEK_DER).unwrap();
    let milan = triton_attest::Vcek::from_der(testing::VCEK_DER).unwrap();
    assert_eq!(
        turin.chip_id(Product::Turin).unwrap(),
        testing::turin::chip_id()
    );
    assert_eq!(milan.chip_id(Product::Milan).unwrap(), testing::chip_id());
    assert_eq!(milan.chip_id(Product::Genoa).unwrap(), testing::chip_id());
    assert!(turin.chip_id(Product::Milan).is_err());
    assert!(turin.chip_id(Product::Genoa).is_err());
    assert!(milan.chip_id(Product::Turin).is_err());
    // The public AMD samples: 64 bytes on Milan, 8 on Turin.
    let sample = triton_attest::Vcek::from_der(VCEK_TURIN).unwrap();
    assert_eq!(sample.chip_id(Product::Turin).unwrap()[8..], [0; 56]);
    let sample = triton_attest::Vcek::from_der(VCEK_MILAN).unwrap();
    assert_eq!(sample.chip_id(Product::Milan).unwrap()[..], *sample.hw_id());
}

#[test]
fn the_launch_tcb_must_meet_the_minimum() {
    let low = Tcb {
        snp: testing::TCB.snp - 1,
        ..testing::TCB
    };
    let allow = allowlist(&hex::encode([0x11; 48]), "0x30000");
    let verify_fields = |fields: &testing::ReportFields| {
        let e = test_expect(fields, testing::TCB, &allow);
        let raw = testing::signed_report(fields);
        verify_with_roots(&raw, testing::VCEK_DER, &e, &testing::roots())
    };
    // The guest launched under a firmware below the minimum, and the host updated it later.
    let launched_low = testing::ReportFields {
        launch_tcb: Some(low),
        ..Default::default()
    };
    let err = verify_fields(&launched_low).unwrap_err();
    assert!(
        matches!(err, Error::TcbTooLow { actual, .. } if actual == low),
        "{err}"
    );
    // Each component counts.
    for low in [
        Tcb {
            bootloader: 2,
            ..testing::TCB
        },
        Tcb {
            microcode: 0x72,
            ..testing::TCB
        },
    ] {
        let fields = testing::ReportFields {
            launch_tcb: Some(low),
            ..Default::default()
        };
        assert!(matches!(
            verify_fields(&fields),
            Err(Error::TcbTooLow { .. })
        ));
    }
    // A launch TCB at or above the minimum passes, also above the reported TCB.
    let above = Tcb {
        snp: testing::TCB.snp + 1,
        ..testing::TCB
    };
    for launch in [None, Some(testing::TCB), Some(above)] {
        let fields = testing::ReportFields {
            launch_tcb: launch,
            ..Default::default()
        };
        assert_eq!(verify_fields(&fields).unwrap().tcb, testing::TCB);
    }
    let report = Report::from_bytes(&testing::signed_report(&launched_low)).unwrap();
    assert_eq!(report.launch_tcb().unwrap(), low);
    assert_eq!(report.lowest_tcb().unwrap(), low);
}

/// A caller that passes no minimum and checks the verified TCB itself sees the launch TCB too.
#[test]
fn the_verified_tcb_is_the_lower_of_the_reported_and_the_launch_tcb() {
    let zero = Tcb {
        bootloader: 0,
        tee: 0,
        snp: 0,
        microcode: 0,
        fmc: None,
    };
    let allow = allowlist(&hex::encode([0x11; 48]), "0x30000");
    let verified = |launch: Option<Tcb>| {
        let fields = testing::ReportFields {
            launch_tcb: launch,
            ..Default::default()
        };
        let e = test_expect(&fields, zero, &allow);
        let raw = testing::signed_report(&fields);
        verify_with_roots(&raw, testing::VCEK_DER, &e, &testing::roots()).unwrap()
    };
    let lower = |change: fn(&mut Tcb)| {
        let mut tcb = testing::TCB;
        change(&mut tcb);
        tcb
    };
    // Each component that launched lower shows in the verified TCB, and fails the caller's minimum.
    for low in [
        lower(|t| t.bootloader -= 1),
        lower(|t| t.snp -= 1),
        lower(|t| t.microcode -= 1),
    ] {
        let v = verified(Some(low));
        assert_eq!(v.tcb, low);
        assert!(!v.tcb.meets(&testing::TCB));
    }
    // A launch at or above the reported TCB leaves the reported one.
    let above = lower(|t| t.snp += 1);
    for launch in [None, Some(testing::TCB), Some(above)] {
        let v = verified(launch);
        assert_eq!(v.tcb, testing::TCB);
        assert!(v.tcb.meets(&testing::TCB));
    }
    // Lower in one component and higher in another: the verified TCB takes the lower of each.
    let mixed = lower(|t| {
        t.snp -= 1;
        t.microcode += 1;
    });
    assert_eq!(verified(Some(mixed)).tcb, lower(|t| t.snp -= 1));
}

#[test]
fn committed_and_current_tcb_must_meet_the_minimum() {
    let low = Tcb {
        snp: testing::TCB.snp - 1,
        ..testing::TCB
    };
    let allow = allowlist(&hex::encode([0x11; 48]), "0x30000");

    // Low COMMITTED_TCB fails verify_with_roots and shows up in lowest_tcb().
    let mut fields = testing::ReportFields {
        committed_tcb: low,
        ..Default::default()
    };
    let raw = testing::signed_report(&fields);
    let e = test_expect(&fields, testing::TCB, &allow);
    let err = verify_with_roots(&raw, testing::VCEK_DER, &e, &testing::roots()).unwrap_err();
    assert!(
        matches!(err, Error::TcbTooLow { actual, .. } if actual == low),
        "{err}"
    );
    assert_eq!(Report::from_bytes(&raw).unwrap().lowest_tcb().unwrap(), low);

    // Low CURRENT_TCB alone (with reported, launch, committed all at TCB) also fails.
    fields = testing::ReportFields::default();
    let mut raw = testing::signed_report(&fields);
    raw[0x38..0x40].copy_from_slice(&low.to_raw());
    testing::resign(&mut raw);
    let err = verify_with_roots(&raw, testing::VCEK_DER, &e, &testing::roots()).unwrap_err();
    assert!(
        matches!(err, Error::TcbTooLow { actual, .. } if actual == low),
        "{err}"
    );
    let parsed = Report::from_bytes(&raw).unwrap();
    assert_eq!(parsed.current_tcb().unwrap(), low);
    assert_eq!(parsed.lowest_tcb().unwrap(), low);
}

#[test]
fn cpu_product_must_match_vcek_product() {
    let fields = testing::ReportFields::default();
    let allow = allowlist(&hex::encode(fields.measurement), "0x30000");
    let e = test_expect(&fields, testing::TCB, &allow);
    let roots = testing::roots();

    // A v3 Milan report with a Milan CPUID (family 0x19, model 0x01) passes.
    let mut ok = testing::signed_report(&fields);
    ok[0] = 3;
    ok[0x188..0x18b].copy_from_slice(&[0x19, 0x01, 0x01]);
    testing::resign(&mut ok);
    verify_with_roots(&ok, testing::VCEK_DER, &e, &roots).unwrap();

    // A v3 Milan report with a Genoa CPUID or unknown CPU model is rejected.
    for (fam, model) in [(0x19u8, 0x11u8), (0x19, 0x99), (0x1a, 0x02)] {
        let mut bad = testing::signed_report(&fields);
        bad[0] = 3;
        bad[0x188..0x18b].copy_from_slice(&[fam, model, 0x01]);
        testing::resign(&mut bad);
        let err = verify_with_roots(&bad, testing::VCEK_DER, &e, &roots).unwrap_err();
        assert!(
            matches!(err, Error::Report(_)),
            "{fam:#x}/{model:#x}: {err}"
        );
    }
}

#[test]
fn invalid_key_info_bits_are_rejected() {
    for (bits, needle) in [
        (1u32 << 1, "MASK_CHIP_KEY"),
        (1u32 << 2, "signing key"),
        (1u32 << 5, "KEY_INFO"),
        (1u32 << 31, "KEY_INFO"),
    ] {
        let mut raw = testing::signed_report(&testing::ReportFields::default());
        raw[0x48..0x4c].copy_from_slice(&bits.to_le_bytes());
        testing::resign(&mut raw);
        let err = Report::from_bytes(&raw).unwrap_err().to_string();
        assert!(err.contains(needle), "{bits:#x}: {err}");
    }
}
