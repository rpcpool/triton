//! Genesis record checks with test-signed reports.

use triton_attest::genesis::{MAX_RECORD_LEN, parse_pin};
use triton_attest::testing::{self, ReportFields};
use triton_attest::{
    Allowlist, Error, Expectations, GenesisDoc, GenesisRecord, Revocations, Roots,
};

const MEASUREMENT: [u8; 48] = [0x11; 48];

fn doc() -> GenesisDoc {
    GenesisDoc {
        v: 1,
        genesis_id: "ab".repeat(16),
        release: "kbs-v0.1.0".into(),
        ca_epoch: 0,
        ca_pub: "Y2E".into(),
        token_pub: "dG9rZW4".into(),
        reg_pub: "cmVn".into(),
    }
}

fn record_with(fields: ReportFields) -> GenesisRecord {
    GenesisRecord {
        doc: doc(),
        report: testing::signed_report(&fields),
        vcek: Some(testing::VCEK_DER.to_vec()),
    }
}

fn record() -> GenesisRecord {
    record_with(ReportFields {
        report_data: doc().hash().unwrap(),
        ..ReportFields::default()
    })
}

fn allowlist(measurement: [u8; 48], policy: &str) -> Allowlist {
    let json = format!(
        r#"{{"version":1,"releases":[{{"release":"kbs-v0.1.0","measurement":"{}","policy":"{policy}"}}]}}"#,
        hex::encode(measurement)
    );
    Allowlist::from_json(json.as_bytes()).unwrap()
}

fn expect<'a>(allow: &'a Allowlist, revoked: &'a Revocations) -> Expectations<'a> {
    Expectations {
        min_tcb: testing::TCB,
        allowlist: allow,
        revocations: revoked,
        report_data: [0; 64],
        host_data: [0; 32],
        vmpl: 0,
    }
}

fn check(record: &GenesisRecord, allow: &Allowlist) -> Result<(), Error> {
    let none = Revocations::default();
    record
        .verify(&expect(allow, &none), &testing::roots())
        .map(|_| ())
}

#[test]
fn a_good_record_round_trips_and_verifies() {
    let r = record();
    let json = r.to_json().unwrap();
    assert!(json.starts_with(br#"{"doc":"{\"ca_epoch\":0,"#));
    let parsed = GenesisRecord::from_json(&json).unwrap();
    assert_eq!(parsed, r);
    assert_eq!(parsed.to_json().unwrap(), json);
    let none = Revocations::default();
    let allow = allowlist(MEASUREMENT, "0x30000");
    let v = parsed
        .verify(&expect(&allow, &none), &testing::roots())
        .unwrap();
    assert_eq!(v.release, "kbs-v0.1.0");
    assert_eq!(v.measurement, MEASUREMENT);
    assert_eq!(
        parse_pin(&hex::encode(r.hash().unwrap())).unwrap(),
        r.hash().unwrap()
    );
}

#[test]
fn a_measurement_outside_the_allowlist_fails() {
    let err = check(&record(), &allowlist([0x22; 48], "0x30000")).unwrap_err();
    assert!(matches!(err, Error::UnknownMeasurement(_)), "{err}");
}

#[test]
fn a_bad_signature_fails() {
    let mut r = record();
    r.report[0x90] ^= 1;
    let err = check(&r, &allowlist(MEASUREMENT, "0x30000")).unwrap_err();
    assert!(matches!(err, Error::BadSignature), "{err}");
}

#[test]
fn a_changed_doc_no_longer_matches_report_data() {
    let mut r = record();
    r.doc.ca_pub = "b3RoZXI".into();
    let err = check(&r, &allowlist(MEASUREMENT, "0x30000")).unwrap_err();
    assert!(matches!(err, Error::ReportData), "{err}");
    let err = check(
        &record_with(ReportFields::default()),
        &allowlist(MEASUREMENT, "0x30000"),
    )
    .unwrap_err();
    assert!(matches!(err, Error::ReportData), "{err}");
}

#[test]
fn a_debug_policy_or_low_tcb_fails() {
    let debug = record_with(ReportFields {
        report_data: doc().hash().unwrap(),
        policy: 0xb0000,
        ..ReportFields::default()
    });
    assert!(matches!(
        check(&debug, &allowlist(MEASUREMENT, "0x30000")),
        Err(Error::Policy(_))
    ));
    let none = Revocations::default();
    let allow = allowlist(MEASUREMENT, "0x30000");
    let mut want = expect(&allow, &none);
    want.min_tcb.snp += 1;
    assert!(matches!(
        record().verify(&want, &testing::roots()),
        Err(Error::TcbTooLow { .. })
    ));
}

#[test]
fn the_doc_must_name_the_allowlisted_release() {
    let json = format!(
        r#"{{"version":1,"releases":[{{"release":"kbs-v0.2.0","measurement":"{}","policy":"0x30000"}}]}}"#,
        hex::encode(MEASUREMENT)
    );
    let allow = Allowlist::from_json(json.as_bytes()).unwrap();
    assert!(matches!(check(&record(), &allow), Err(Error::Genesis(_))));
}

#[test]
fn malformed_records_are_rejected() {
    let good: serde_json::Value = serde_json::from_slice(&record().to_json().unwrap()).unwrap();
    let mutate = |f: &dyn Fn(&mut serde_json::Map<String, serde_json::Value>)| {
        let mut v = good.clone();
        f(v.as_object_mut().unwrap());
        serde_json::to_vec(&v).unwrap()
    };
    let text = String::from_utf8(record().to_json().unwrap()).unwrap();
    let bad = [
        mutate(&|m| {
            m.insert("extra".into(), 1.into());
        }),
        mutate(&|m| {
            m.remove("report");
        }),
        mutate(&|m| {
            m.insert("vcek".into(), serde_json::Value::Null);
        }),
        mutate(&|m| {
            m.insert("v".into(), 2.into());
        }),
        mutate(&|m| {
            m.insert("report".into(), "AQID".into());
        }),
        mutate(&|m| {
            m.insert("vcek".into(), "".into());
        }),
        mutate(&|m| {
            m.insert("vcek".into(), "A".repeat(8000).into());
        }),
        mutate(&|m| {
            let doc = m["doc"].as_str().unwrap().replace(',', ", ");
            m.insert("doc".into(), doc.into());
        }),
        text.replacen('{', r#"{"v":1,"#, 1).into_bytes(),
        format!("{text} ")
            .repeat(MAX_RECORD_LEN / text.len() + 1)
            .into_bytes(),
    ];
    for json in bad {
        assert!(
            GenesisRecord::from_json(&json).is_err(),
            "{}",
            String::from_utf8_lossy(&json[..json.len().min(200)])
        );
    }
}

#[test]
fn a_record_without_a_vcek_verifies_with_one_from_elsewhere() {
    let r = GenesisRecord {
        vcek: None,
        ..record()
    };
    let json = r.to_json().unwrap();
    assert!(!String::from_utf8_lossy(&json).contains("vcek"));
    let parsed = GenesisRecord::from_json(&json).unwrap();
    assert_eq!(parsed, r);
    let allow = allowlist(MEASUREMENT, "0x30000");
    assert!(matches!(check(&parsed, &allow), Err(Error::Genesis(_))));
    let none = Revocations::default();
    parsed
        .verify_with_vcek(testing::VCEK_DER, &expect(&allow, &none), &testing::roots())
        .unwrap();
    let milan = include_bytes!("data/vcek_milan.der");
    assert!(
        parsed
            .verify_with_vcek(milan, &expect(&allow, &none), &testing::roots())
            .is_err()
    );
}

#[test]
fn kds_urls_name_the_chip_and_tcb() {
    let urls = triton_attest::genesis::kds_vcek_urls(&record().report).unwrap();
    let chip = hex::encode(testing::chip_id());
    assert_eq!(
        urls,
        [
            format!(
                "https://kdsintf.amd.com/vcek/v1/Milan/{chip}?blSPL=03&teeSPL=00&snpSPL=08&ucodeSPL=115"
            ),
            format!(
                "https://kdsintf.amd.com/vcek/v1/Genoa/{chip}?blSPL=03&teeSPL=00&snpSPL=08&ucodeSPL=115"
            ),
        ]
    );
}

#[test]
fn the_origin_check_ignores_releases_and_still_binds_the_report() {
    // A MEASUREMENT that no allowlist holds: the origin check passes, the full check fails.
    let old = record_with(ReportFields {
        report_data: doc().hash().unwrap(),
        measurement: [0x33; 48],
        ..ReportFields::default()
    });
    let vcek = testing::VCEK_DER;
    let o = old.verify_origin(vcek, &testing::roots()).unwrap();
    assert_eq!(o.measurement, [0x33; 48]);
    assert_eq!(o.tcb, testing::TCB);
    assert_eq!(o.chip_id, testing::chip_id());
    assert!(check(&old, &allowlist(MEASUREMENT, "0x30000")).is_err());
    // The chain, the signature and REPORT_DATA still hold.
    let err = old.verify_origin(vcek, &Roots::pinned().unwrap());
    assert!(err.is_err());
    let unbound = record_with(ReportFields::default());
    let err = unbound.verify_origin(vcek, &testing::roots()).unwrap_err();
    assert!(matches!(err, Error::ReportData), "{err}");
    let mut forged = old.clone();
    forged.report[0x90] ^= 1;
    let err = forged.verify_origin(vcek, &testing::roots()).unwrap_err();
    assert!(matches!(err, Error::BadSignature), "{err}");
}
