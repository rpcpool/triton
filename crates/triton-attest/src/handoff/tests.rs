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
        products: vec![
            ProductEntry {
                product: Product::Genoa,
                measurement: [0x22; 48],
                chips: vec![],
                min_tcb: None,
            },
            ProductEntry {
                product: Product::Milan,
                measurement: [0x11; 48],
                chips: vec![[0x01; 64], [0x02; 64]],
                min_tcb: Some(Tcb {
                    bootloader: 4,
                    tee: 0,
                    snp: 24,
                    microcode: 219,
                    fmc: None,
                }),
            },
        ],
        policy: GuestPolicy(0x30000),
        sums_sha256: [0x5a; 32],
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
    let ok = |from: &str, to: &str, own: bool| {
        check_succession(&tag(from), &tag(to), own, &floor).is_ok()
    };
    // A stable sender accepts only a strictly greater stable release.
    assert!(ok("kbs-v1.2.3", "kbs-v1.2.4", false));
    assert!(ok("kbs-v1.2.3", "kbs-v2.0.0", false));
    assert!(!ok("kbs-v1.2.3", "kbs-v1.2.2", false), "lower seq");
    assert!(
        !ok("kbs-v1.2.3", "kbs-v1.2.3", false),
        "equal seq, other build"
    );
    assert!(
        !ok("kbs-v1.2.3", "kbs-v1.2.4-rc.1", false),
        "rc after stable"
    );
    assert!(
        !ok("kbs-v1.2.3", "kbs-v9.0.0-rc.1", false),
        "rc after stable"
    );
    assert!(
        !ok("kbs-v1.2.3", "kbs-v1.2.3-rc.1", false),
        "rc after stable"
    );
    // The same tag passes only with the sender's own MEASUREMENT.
    assert!(ok("kbs-v1.2.3", "kbs-v1.2.3", true));
    assert!(ok("kbs-v1.2.3-rc.1", "kbs-v1.2.3-rc.1", true));
    assert!(!ok("kbs-v1.2.3", "kbs-v1.2.4", true), "own build renamed");
    // A pre-release sender accepts a tag of higher precedence.
    assert!(ok("kbs-v1.2.3-rc.1", "kbs-v1.2.3-rc.2", false));
    assert!(ok("kbs-v1.2.3-rc.1", "kbs-v1.2.3", false));
    assert!(ok("kbs-v1.2.3-rc.1", "kbs-v1.3.0-rc.1", false));
    assert!(!ok("kbs-v1.2.3-rc.2", "kbs-v1.2.3-rc.1", false));
    assert!(!ok("kbs-v1.2.3-rc.1", "kbs-v1.2.2", false));
    // The sealed floor refuses a lower successor, own build included.
    let floor = tag("kbs-v2.0.0");
    assert!(check_succession(&tag("kbs-v1.0.0"), &tag("kbs-v1.5.0"), false, &floor).is_err());
    assert!(check_succession(&tag("kbs-v1.0.0"), &tag("kbs-v1.0.0"), true, &floor).is_err());
    assert!(check_succession(&tag("kbs-v1.0.0"), &tag("kbs-v2.0.0"), false, &floor).is_ok());
}

const ENTRY_JSON: &str = concat!(
    r#"{"chips":{"milan":[""#,
    "01010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101",
    r#"",""#,
    "02020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202",
    r#""]},"genesis_id":"abababababababababababababababab","measurements":{"genoa":""#,
    "222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222",
    r#"","milan":""#,
    "111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111",
    r#""},"min_tcb":{"milan":{"bootloader":4,"microcode":219,"snp":24,"tee":0}},"policy":"0x30000","release":"kbs-v1.2.3","seq":1000002000003,"sums_sha256":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a","v":1}"#
);

/// Known answer of the entry hash. A change to it is a format change.
const ENTRY_HASH: &str = "a8016e404025bb19832484463da79e223460c6b9dc8acb8e5a8118e164b80e4f143b62cb7d27ede8644a2751afc228f026b69a82657c4cc83ee8d6cb36b31255";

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
fn turin_floor_carries_fmc() {
    let mut e = entry();
    e.products.push(ProductEntry {
        product: Product::Turin,
        measurement: [0x33; 48],
        chips: vec![[0x09; 64]],
        min_tcb: Some(Tcb {
            bootloader: 1,
            tee: 2,
            snp: 3,
            microcode: 4,
            fmc: Some(5),
        }),
    });
    let json = e.canonical_json().unwrap();
    let text = std::str::from_utf8(&json).unwrap();
    assert!(text.contains(r#""turin":{"bootloader":1,"fmc":5,"microcode":4,"snp":3,"tee":2}"#));
    assert_eq!(SuccessorEntry::from_canonical_json(&json).unwrap(), e);
    e.products[2].min_tcb.as_mut().unwrap().fmc = None;
    assert!(e.canonical_json().is_err());
    let mut milan = entry();
    milan.products[1].min_tcb.as_mut().unwrap().fmc = Some(1);
    assert!(milan.canonical_json().is_err());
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
            "sums",
            ENTRY_JSON.replace(&"5a".repeat(32), &"5A".repeat(32)),
        ),
        (
            "measurement",
            ENTRY_JSON.replace(&"22".repeat(48), &"22".repeat(47)),
        ),
        ("product", ENTRY_JSON.replace("\"genoa\"", "\"epyc\"")),
        (
            "chip",
            ENTRY_JSON.replace(&"01".repeat(64), &"01".repeat(63)),
        ),
        (
            "chip order",
            ENTRY_JSON
                .replace(&"01".repeat(64), &"zz".repeat(64))
                .replace(&"02".repeat(64), &"01".repeat(64))
                .replace(&"zz".repeat(64), &"02".repeat(64)),
        ),
        (
            "chip twice",
            ENTRY_JSON.replace(&"02".repeat(64), &"01".repeat(64)),
        ),
        (
            "chips without a MEASUREMENT",
            ENTRY_JSON.replace("\"chips\":{\"milan\"", "\"chips\":{\"turin\""),
        ),
        (
            "floor without chips",
            ENTRY_JSON.replace("\"min_tcb\":{\"milan\"", "\"min_tcb\":{\"genoa\""),
        ),
        (
            "key order",
            ENTRY_JSON.replace(
                r#""bootloader":4,"microcode":219"#,
                r#""microcode":219,"bootloader":4"#,
            ),
        ),
        (
            "fmc on Milan",
            ENTRY_JSON.replace("\"microcode\":219", "\"fmc\":1,\"microcode\":219"),
        ),
        ("tcb range", ENTRY_JSON.replace("\"snp\":24", "\"snp\":256")),
        ("trailing", format!("{ENTRY_JSON}\n")),
    ];
    for (name, json) in cases {
        assert_ne!(json, ENTRY_JSON, "{name}");
        assert!(parse(&json).is_err(), "{name}");
    }
    // An entry needs a chip, and a MEASUREMENT.
    let mut e = entry();
    e.products[1].chips.clear();
    e.products[1].min_tcb = None;
    assert!(e.canonical_json().is_err());
    let mut e = entry();
    e.products.clear();
    assert!(e.canonical_json().is_err());
    let mut e = entry();
    e.products.swap(0, 1);
    assert!(e.canonical_json().is_err());
}

#[test]
fn an_oversize_entry_is_refused() {
    let mut e = entry();
    e.products[1].chips = (0u16..200)
        .map(|i| {
            let mut chip = [0u8; 64];
            chip[..2].copy_from_slice(&i.to_be_bytes());
            chip
        })
        .collect();
    assert!(e.canonical_json().is_err());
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
    changed.products[1].chips.pop();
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
fn the_entry_names_the_release_measurements() {
    let published = crate::release::Measurements {
        products: vec![(Product::Milan, [0x11; 48]), (Product::Genoa, [0x22; 48])],
        policy: GuestPolicy(0x30000),
    };
    entry().check_measurements(&published).unwrap();
    let mut other = published.clone();
    other.products[0].1 = [0x12; 48];
    assert!(entry().check_measurements(&other).is_err());
    let mut fewer = published.clone();
    fewer.products.pop();
    assert!(entry().check_measurements(&fewer).is_err());
    let mut more = published.clone();
    more.products.push((Product::Turin, [0x33; 48]));
    assert!(entry().check_measurements(&more).is_err());
    let mut policy = published;
    policy.policy = GuestPolicy(0x20000);
    assert!(entry().check_measurements(&policy).is_err());
}

fn offer() -> Offer {
    Offer {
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
const OFFER_REPORT_DATA: &str = "d3e04a117592fc8b26de5fd6ed118cda88aa7d5132a0ddf1b503415840a293b7429f0169c5ca5cf43545ddacd8818519da4e5ad7c074e2ed0b6c3321c2165e71";
const RECORD_HASH: &str = "bf0bbc5549c511043786b56cfb8109e763d51566f00a14f1b7d2dfa2f73274ad44f4b635d4a71648afecc5d31a8eea3f86473819d6d5be47132c62b33bbc823e";
const GRANT_REPORT_DATA: &str = "da2511b452952a70b5d14866afb5ac2b85c7ce28cac73ff860a422545db8621ab79942376186d51fe08aa4b2b4f4ff32a792fba7bc567997553489339ea2d4f3";

#[test]
fn offer_known_answer() {
    let o = offer();
    let json = o.canonical_json().unwrap();
    assert_eq!(
        std::str::from_utf8(&json).unwrap(),
        format!(
            r#"{{"genesis_id":"{}","handoff_authority":"{}","hpke_pub":"AAECAwQF","nonce":"{}","release":"kbs-v1.2.3","v":1}}"#,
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
            r#"{{"ca_epoch":0,"entry":"","from":{{"chip_id":"{c1}","measurement":"{m}","release":"kbs-v1.2.3"}},"generation":1,"genesis":"{g}","grants":1,"parent":"{g}","to":{{"chip_id":"{c2}","handoff_authority":"{a}","hpke_pub":"AAECAwQF","measurement":"{m}","release":"kbs-v1.2.3"}},"v":1}}"#,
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
