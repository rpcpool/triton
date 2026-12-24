use p384::ecdsa::signature::Signer as _;
use p384::ecdsa::{Signature, SigningKey};

use super::*;

fn tag(s: &str) -> ReleaseTag {
    ReleaseTag::parse(s).unwrap()
}

fn entry() -> SuccessorEntry {
    SuccessorEntry {
        genesis_id: "ab".repeat(16),
        release: tag("kbs-v1.2.3"),
        measurement: [0x22; 48],
        policy: GuestPolicy(0x30000),
    }
}

fn key() -> SigningKey {
    SigningKey::from_slice(&[7; 48]).unwrap()
}

fn sign(key: &SigningKey, entry: &SuccessorEntry) -> Vec<u8> {
    let signature: Signature = key.sign(&entry.approval_message().unwrap());
    signature.normalize_s().to_bytes().to_vec()
}

#[test]
fn tags_parse_strictly() {
    for good in [
        "kbs-v0.0.0",
        "kbs-v1.2.3",
        "kbs-v999999.999999.999999",
        "kbs-v1.0.0-rc.1",
        "kbs-v0.0.0-dev",
        "kbs-v1.0.0-alpha.beta.3",
    ] {
        assert_eq!(tag(good).as_str(), good);
    }
    for bad in [
        "",
        "v1.2.3",
        "kbs-1.2.3",
        "kbs-v1.2",
        "kbs-v1.2.3.4",
        "kbs-v01.2.3",
        "kbs-v1.02.3",
        "kbs-v1.2.3-",
        "kbs-v1.2.3-rc..1",
        "kbs-v1.2.3-rc.01",
        "kbs-v1.2.3-rc_1",
        "kbs-v1.2.3-rc-1",
        "kbs-v1.2.3+build",
        "kbs-v1.2.3 ",
        " kbs-v1.2.3",
        "kbs-v1000000.0.0",
        "kbs-v1.2.3\n",
        "KBS-v1.2.3",
        "kbs-v1.2.x",
        "kbs-v-1.2.3",
    ] {
        assert!(ReleaseTag::parse(bad).is_err(), "{bad:?}");
    }
    let long = format!("kbs-v1.2.3-{}", "a".repeat(MAX_TAG_LEN));
    assert!(ReleaseTag::parse(&long).is_err());
}

#[test]
fn seq_and_precedence() {
    assert_eq!(tag("kbs-v0.0.0").seq(), 0);
    assert_eq!(tag("kbs-v1.2.3").seq(), 1_000_002_000_003);
    assert_eq!(tag("kbs-v1.2.3-rc.1").seq(), 1_000_002_000_003);
    assert_eq!(
        tag("kbs-v999999.999999.999999").seq(),
        999_999_999_999_999_999
    );
    assert!(tag("kbs-v1.2.3").is_stable());
    assert!(!tag("kbs-v1.2.3-rc.1").is_stable());
    // The order of semver 2.0.0 section 11.
    let order = [
        "kbs-v1.0.0-alpha",
        "kbs-v1.0.0-alpha.1",
        "kbs-v1.0.0-alpha.beta",
        "kbs-v1.0.0-beta",
        "kbs-v1.0.0-beta.2",
        "kbs-v1.0.0-beta.11",
        "kbs-v1.0.0-rc.1",
        "kbs-v1.0.0",
        "kbs-v1.0.1",
        "kbs-v1.1.0",
        "kbs-v2.0.0",
    ];
    for (i, a) in order.iter().enumerate() {
        for (j, b) in order.iter().enumerate() {
            assert_eq!(tag(a).precedence(&tag(b)), i.cmp(&j), "{a} {b}");
        }
    }
}

#[test]
fn the_order_rule() {
    let floor = tag("kbs-v0.0.0-a");
    let ok = |from: &str, to: &str| check_succession(&tag(from), &tag(to), &floor).is_ok();
    // A stable sender accepts only a strictly greater stable release.
    assert!(ok("kbs-v1.2.3", "kbs-v1.2.4"));
    assert!(ok("kbs-v1.2.3", "kbs-v2.0.0"));
    assert!(!ok("kbs-v1.2.3", "kbs-v1.2.2"), "lower seq");
    assert!(!ok("kbs-v1.2.3", "kbs-v1.2.3"), "the same release");
    assert!(!ok("kbs-v1.2.3", "kbs-v1.2.4-rc.1"), "rc after stable");
    assert!(!ok("kbs-v1.2.3", "kbs-v9.0.0-rc.1"), "rc after stable");
    assert!(!ok("kbs-v1.2.3", "kbs-v1.2.3-rc.1"), "rc after stable");
    // A pre-release sender accepts a tag of higher precedence.
    assert!(ok("kbs-v1.2.3-rc.1", "kbs-v1.2.3-rc.2"));
    assert!(ok("kbs-v1.2.3-rc.1", "kbs-v1.2.3"));
    assert!(ok("kbs-v1.2.3-rc.1", "kbs-v1.3.0-rc.1"));
    assert!(!ok("kbs-v1.2.3-rc.1", "kbs-v1.2.3-rc.1"));
    assert!(!ok("kbs-v1.2.3-rc.2", "kbs-v1.2.3-rc.1"));
    assert!(!ok("kbs-v1.2.3-rc.1", "kbs-v1.2.2"));
    // The sealed floor refuses a lower successor.
    let floor = tag("kbs-v2.0.0");
    assert!(check_succession(&tag("kbs-v1.0.0"), &tag("kbs-v1.5.0"), &floor).is_err());
    assert!(check_succession(&tag("kbs-v1.0.0"), &tag("kbs-v2.0.0"), &floor).is_ok());
}

const ENTRY_JSON: &str = concat!(
    r#"{"genesis_id":"abababababababababababababababab","measurement":""#,
    "222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222",
    r#"","policy":"0x30000","release":"kbs-v1.2.3","seq":1000002000003,"v":1}"#
);

/// Known answer of the entry hash. A change to it is a format change.
const ENTRY_HASH: &str = "0fb1b9e16e68f7f817822f11c6c53859ef2748b70628145bd2efcc09bd60373b9f921a116777967c7479b458c0e8a8e3316cd202a34e9ae9387745663a295e8e";

#[test]
fn entry_known_answer() {
    let e = entry();
    let json = e.canonical_json().unwrap();
    assert_eq!(std::str::from_utf8(&json).unwrap(), ENTRY_JSON);
    assert_eq!(SuccessorEntry::from_canonical_json(&json).unwrap(), e);
    assert_eq!(hex::encode(e.hash().unwrap()), ENTRY_HASH);
    let mut h = Sha512::new();
    h.update(b"triton-kbs/v1 successor");
    h.update(&json);
    assert_eq!(e.hash().unwrap(), <[u8; 64]>::from(h.finalize()));
    assert_eq!(
        e.approval_message().unwrap(),
        [b"triton-kbs/v1 handoff-approval".as_slice(), &json].concat()
    );
}

#[test]
fn entries_parse_strictly() {
    let parse = |s: &str| SuccessorEntry::from_canonical_json(s.as_bytes());
    parse(ENTRY_JSON).unwrap();
    let cases: Vec<(&str, String)> = vec![
        ("whitespace", ENTRY_JSON.replace("\"v\":1", "\"v\": 1")),
        ("version", ENTRY_JSON.replace("\"v\":1", "\"v\":2")),
        (
            "extra field",
            ENTRY_JSON.replace("\"v\":1", "\"v\":1,\"x\":1"),
        ),
        ("missing field", ENTRY_JSON.replace(",\"v\":1", "")),
        ("seq", ENTRY_JSON.replace("1000002000003", "1000002000004")),
        ("tag", ENTRY_JSON.replace("kbs-v1.2.3", "v1.2.3")),
        ("wide tag", ENTRY_JSON.replace("kbs-v1.2.3", "kbs-v1.2.3+b")),
        ("policy", ENTRY_JSON.replace("0x30000", "0xb0000")),
        ("policy form", ENTRY_JSON.replace("0x30000", "0x030000")),
        (
            "genesis id",
            ENTRY_JSON.replace(&"ab".repeat(16), &"AB".repeat(16)),
        ),
        (
            "short genesis id",
            ENTRY_JSON.replace(&"ab".repeat(16), "abab"),
        ),
        (
            "measurement",
            ENTRY_JSON.replace(&"22".repeat(48), &"22".repeat(47)),
        ),
        (
            "key order",
            ENTRY_JSON.replace(
                r#""seq":1000002000003,"v":1"#,
                r#""v":1,"seq":1000002000003"#,
            ),
        ),
        ("trailing", format!("{ENTRY_JSON}\n")),
    ];
    for (name, json) in cases {
        assert_ne!(json, ENTRY_JSON, "{name}");
        assert!(parse(&json).is_err(), "{name}");
    }
}

#[test]
fn an_oversize_entry_is_refused() {
    let padded = format!("{ENTRY_JSON}{}", " ".repeat(MAX_ENTRY_LEN));
    assert!(SuccessorEntry::from_canonical_json(padded.as_bytes()).is_err());
}

#[test]
fn the_approval_covers_the_whole_entry() {
    let key = key();
    let e = entry();
    let signature = sign(&key, &e);
    assert_eq!(signature.len(), APPROVAL_LEN);
    e.verify_approval(key.verifying_key(), &signature).unwrap();
    // Another key, a changed entry, and malformed signatures fail.
    let other = SigningKey::from_slice(&[8; 48]).unwrap();
    assert!(
        e.verify_approval(other.verifying_key(), &signature)
            .is_err()
    );
    let mut changed = entry();
    changed.measurement[47] ^= 1;
    assert!(
        changed
            .verify_approval(key.verifying_key(), &signature)
            .is_err()
    );
    let mut renamed = entry();
    renamed.release = tag("kbs-v1.2.4");
    assert!(
        renamed
            .verify_approval(key.verifying_key(), &signature)
            .is_err()
    );
    assert!(e.verify_approval(key.verifying_key(), &[]).is_err());
    assert!(
        e.verify_approval(key.verifying_key(), &signature[..95])
            .is_err()
    );
    assert!(e.verify_approval(key.verifying_key(), &[0; 96]).is_err());
    let mut flipped = signature.clone();
    flipped[5] ^= 1;
    assert!(e.verify_approval(key.verifying_key(), &flipped).is_err());
    // A signature over the bare entry, without the prefix, fails.
    let bare: Signature = key.sign(&e.canonical_json().unwrap());
    assert!(
        e.verify_approval(key.verifying_key(), &bare.normalize_s().to_bytes())
            .is_err()
    );
}

#[test]
fn an_approval_has_one_encoding() {
    use p384::ecdsa::signature::Verifier as _;

    let key = key();
    let e = entry();
    let low = Signature::from_slice(&sign(&key, &e)).unwrap();
    let high = Signature::from_scalars(low.r(), -*low.s()).unwrap();
    assert_ne!(low, high);
    assert_eq!(high.normalize_s(), low);
    // The other S is a valid ECDSA signature over the same bytes.
    key.verifying_key()
        .verify(&e.approval_message().unwrap(), &high)
        .unwrap();
    e.verify_approval(key.verifying_key(), &low.to_bytes())
        .unwrap();
    let err = e
        .verify_approval(key.verifying_key(), &high.to_bytes())
        .unwrap_err();
    assert!(err.to_string().contains("high S"), "{err}");
}

#[test]
fn the_entry_names_the_one_measurement_of_the_release() {
    let published = |measurements: &[[u8; 48]]| crate::release::Measurements {
        measurements: measurements.to_vec(),
        policy: GuestPolicy(0x30000),
    };
    let check = |release| entry().check_measurements(&release);
    check(published(&[[0x22; 48]])).unwrap();
    assert!(check(published(&[[0x12; 48]])).is_err());
    assert!(check(published(&[])).is_err());
    assert!(check(published(&[[0x22; 48], [0x33; 48]])).is_err());
    let mut policy = published(&[[0x22; 48]]);
    policy.policy = GuestPolicy(0x20000);
    assert!(check(policy).is_err());
}

fn offer() -> Offer {
    Offer {
        data: "da".repeat(48),
        genesis_id: "ab".repeat(16),
        handoff_authority: "cd".repeat(64),
        hpke_pub: "AAECAwQF".into(),
        nonce: "ef".repeat(32),
        release: "kbs-v1.2.3".into(),
        v: 1,
    }
}

fn record() -> Record {
    Record {
        ca_epoch: 0,
        data: "da".repeat(48),
        entry: String::new(),
        from: RecordFrom {
            chip_id: "01".repeat(64),
            measurement: "11".repeat(48),
            release: "kbs-v1.2.3".into(),
        },
        generation: 1,
        genesis: "aa".repeat(64),
        grants: 1,
        parent: "aa".repeat(64),
        to: RecordTo {
            chip_id: "02".repeat(64),
            handoff_authority: "cd".repeat(64),
            hpke_pub: "AAECAwQF".into(),
            measurement: "11".repeat(48),
            release: "kbs-v1.2.3".into(),
        },
        v: 1,
    }
}

/// Known answers of the offer and record hashes. A change to one is a format change.
const OFFER_REPORT_DATA: &str = "dfd0f6a594f6edbb51880246c34d9961346a8c1fc0412a65553a723953cf22af6c6a742038f8f6e825078c706455b78415be9530c98731ee787398b598d43522";
const RECORD_HASH: &str = "afd1f2ac9332df3bfe07c03ee2121edcc895216df665028ab144cdc1649d925b6658ddfea5ff07f97a5ef1e4933b72bedb93bcb85314c829b6d75470a55e0f7a";
const GRANT_REPORT_DATA: &str = "8ef63f36943ba9e45e4464b2a7c972659387e9baa3c49f5301ad5117a7a0f671bb73a64276799875f45afce991c43d618002c00d4c21383f9580191139584a6d";

#[test]
fn offer_known_answer() {
    let o = offer();
    let json = o.canonical_json().unwrap();
    assert_eq!(
        std::str::from_utf8(&json).unwrap(),
        format!(
            r#"{{"data":"{}","genesis_id":"{}","handoff_authority":"{}","hpke_pub":"AAECAwQF","nonce":"{}","release":"kbs-v1.2.3","v":1}}"#,
            "da".repeat(48),
            "ab".repeat(16),
            "cd".repeat(64),
            "ef".repeat(32)
        )
    );
    assert_eq!(Offer::from_canonical_json(&json).unwrap(), o);
    assert_eq!(hex::encode(o.report_data().unwrap()), OFFER_REPORT_DATA);
    assert_eq!(o.nonce().unwrap(), [0xef; 32]);
    assert_eq!(o.hpke_spki().unwrap(), [0, 1, 2, 3, 4, 5]);
}

#[test]
fn offers_parse_strictly() {
    let json = String::from_utf8(offer().canonical_json().unwrap()).unwrap();
    let parse = |s: &str| Offer::from_canonical_json(s.as_bytes());
    for (name, bad) in [
        ("version", json.replace("\"v\":1", "\"v\":2")),
        ("extra", json.replace("\"v\":1", "\"v\":1,\"x\":0")),
        ("space", json.replace("\"v\":1", "\"v\": 1")),
        ("nonce", json.replace(&"ef".repeat(32), &"EF".repeat(32))),
        ("short nonce", json.replace(&"ef".repeat(32), "ef")),
        ("key", json.replace("AAECAwQF", "AAECAwQF==")),
        ("data", json.replace(&"da".repeat(48), &"da".repeat(47))),
        ("empty key", json.replace("AAECAwQF", "")),
        ("tag", json.replace("kbs-v1.2.3", "kbs-v1.2")),
        (
            "authority",
            json.replace(&"cd".repeat(64), &"cd".repeat(63)),
        ),
        (
            "genesis id",
            json.replace(&"ab".repeat(16), &"ab".repeat(17)),
        ),
    ] {
        assert_ne!(bad, json, "{name}");
        assert!(parse(&bad).is_err(), "{name}");
    }
    let long = format!("{json}{}", " ".repeat(MAX_OFFER_LEN));
    assert!(parse(&long).is_err());
}

#[test]
fn record_known_answer() {
    let r = record();
    let json = r.canonical_json().unwrap();
    assert_eq!(
        std::str::from_utf8(&json).unwrap(),
        format!(
            r#"{{"ca_epoch":0,"data":"{d}","entry":"","from":{{"chip_id":"{c1}","measurement":"{m}","release":"kbs-v1.2.3"}},"generation":1,"genesis":"{g}","grants":1,"parent":"{g}","to":{{"chip_id":"{c2}","handoff_authority":"{a}","hpke_pub":"AAECAwQF","measurement":"{m}","release":"kbs-v1.2.3"}},"v":1}}"#,
            d = "da".repeat(48),
            c1 = "01".repeat(64),
            c2 = "02".repeat(64),
            m = "11".repeat(48),
            g = "aa".repeat(64),
            a = "cd".repeat(64),
        )
    );
    assert_eq!(Record::from_canonical_json(&json).unwrap(), r);
    assert_eq!(hex::encode(r.hash().unwrap()), RECORD_HASH);
    assert_eq!(
        hex::encode(r.grant_report_data().unwrap()),
        GRANT_REPORT_DATA
    );
    assert_ne!(r.hash().unwrap(), r.grant_report_data().unwrap());
}

#[test]
fn records_parse_strictly() {
    let json = String::from_utf8(record().canonical_json().unwrap()).unwrap();
    let parse = |s: &str| Record::from_canonical_json(s.as_bytes());
    for (name, bad) in [
        ("version", json.replace("\"v\":1", "\"v\":2")),
        ("extra", json.replace("\"v\":1", "\"v\":1,\"x\":0")),
        (
            "generation",
            json.replace("\"generation\":1", "\"generation\":0"),
        ),
        ("grants", json.replace("\"grants\":1", "\"grants\":0")),
        (
            "entry",
            json.replace("\"entry\":\"\"", "\"entry\":\"abcd\""),
        ),
        ("data", json.replace(&"da".repeat(48), "")),
        ("chip", json.replace(&"02".repeat(64), &"02".repeat(63))),
        ("tag", json.replace("kbs-v1.2.3", "kbs-v1.2.3+x")),
        (
            "leading zero",
            json.replace("\"ca_epoch\":0", "\"ca_epoch\":00"),
        ),
    ] {
        assert_ne!(bad, json, "{name}");
        assert!(parse(&bad).is_err(), "{name}");
    }
    let mut with_entry = record();
    with_entry.entry = "ee".repeat(64);
    let json = with_entry.canonical_json().unwrap();
    assert_eq!(Record::from_canonical_json(&json).unwrap(), with_entry);
}

#[test]
fn void_known_answer() {
    let void = Void::of(&record(), &"ab".repeat(16), "b").unwrap();
    let json = void.canonical_json().unwrap();
    assert_eq!(
        std::str::from_utf8(&json).unwrap(),
        format!(
            r#"{{"chip_id":"{}","generation":1,"genesis_id":"{}","grants":1,"measurement":"{}","record":"{RECORD_HASH}","series":"b","v":1}}"#,
            "02".repeat(64),
            "ab".repeat(16),
            "11".repeat(48),
        )
    );
    assert_eq!(Void::from_canonical_json(&json).unwrap(), void);
    let message = void.message().unwrap();
    assert_eq!(message.strip_prefix(VOID_DOMAIN), Some(json.as_slice()));
    let text = String::from_utf8(json).unwrap();
    for bad in [
        text.replace("\"v\":1", "\"v\":2"),
        text.replace("\"v\":1", "\"v\":1,\"x\":0"),
        text.replace("\"series\":\"b\"", "\"series\":\"B\""),
        text.replace(RECORD_HASH, &RECORD_HASH[2..]),
        text.replace(",\"v\"", ", \"v\""),
        text.clone() + &" ".repeat(MAX_VOID_LEN),
    ] {
        assert_ne!(bad, text);
        assert!(Void::from_canonical_json(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn a_void_needs_the_approval_key_and_names_one_grant() {
    let void = Void::of(&record(), &"ab".repeat(16), "b").unwrap();
    let sign = |message: &[u8]| -> Vec<u8> {
        let signature: Signature = key().sign(message);
        signature.normalize_s().to_bytes().to_vec()
    };
    let good = sign(&void.message().unwrap());
    void.verify(key().verifying_key(), &good).unwrap();
    let other = SigningKey::from_slice(&[8; 48]).unwrap();
    assert!(void.verify(other.verifying_key(), &good).is_err());
    // The signature covers the domain, so no entry approval passes as a void.
    let bare = sign(&void.canonical_json().unwrap());
    assert!(void.verify(key().verifying_key(), &bare).is_err());
    let next = Void { grants: 2, ..void };
    assert!(next.verify(key().verifying_key(), &good).is_err());
}
