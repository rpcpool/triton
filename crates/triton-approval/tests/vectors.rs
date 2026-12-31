//! `vectors-v1.json` comes from another implementation. The KBS and the CLI can test against it too.

use serde::Deserialize;
use serde_json::Value;
use triton_approval::{GroupId, KeySet, Scope, Signed, Statement, verify, verify_change};

#[derive(Deserialize)]
struct Accepted {
    statement: String,
    signed: Signed,
}

#[derive(Deserialize)]
struct Refused {
    why: String,
    error: String,
    statement: String,
    signed: Signed,
}

#[derive(Deserialize)]
struct ChangeRefused {
    why: String,
    error: String,
    signed: Vec<Signed>,
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors-v1.json")).unwrap()
}

fn read<T: for<'a> Deserialize<'a>>(v: &Value, name: &str) -> T {
    T::deserialize(&v[name]).unwrap()
}

fn bytes<const N: usize>(v: &Value, name: &str) -> [u8; N] {
    let text: String = read(v, name);
    hex::decode(text).unwrap().try_into().unwrap()
}

fn keys(v: &Value, name: &str) -> KeySet {
    KeySet::parse(&read::<Vec<String>>(v, name)).unwrap()
}

/// Builds a statement of the file from its fields.
fn statement(v: &Value, name: &str) -> Statement {
    let genesis = bytes(v, "genesis");
    let text = |name| v[name].as_str().unwrap();
    let scope = Scope {
        genesis: &genesis,
        account: text("account"),
    };
    let (new, old) = (bytes(v, "init_data_sha256"), bytes(v, "replaces"));
    let group = keys(v, "keys").group_id();
    match name {
        "approval" => Statement::approval(scope, text("machine"), &new, None),
        "handover" => Statement::approval(scope, text("machine"), &new, Some(&old)),
        "store" => Statement::store(scope, &group, text("secret"), &bytes(v, "value_sha384")),
        _ => Statement::key_change(scope, &group, 1, &keys(v, "keys"), &keys(v, "new_keys")),
    }
    .unwrap()
}

#[test]
fn statements_and_group_ids_match_the_vectors() {
    let v = vectors();
    for (name, text) in v["statements"].as_object().unwrap() {
        let want = text.as_str().unwrap().as_bytes();
        assert_eq!(statement(&v, name).as_bytes(), want, "{name}");
    }
    let mut reversed: Vec<String> = read(&v, "keys");
    reversed.reverse();
    let set = KeySet::parse(&reversed).unwrap();
    assert_eq!(set.hash(), v["keys_hash"]);
    assert_eq!(set.group_id().as_str(), v["group"]);
    assert_eq!(keys(&v, "new_keys").hash(), v["new_keys_hash"]);
}

#[test]
fn each_verification_rule_refuses_its_vector() {
    let v = vectors();
    let members = keys(&v, "keys");
    for a in read::<Vec<Accepted>>(&v, "accepted") {
        let (name, key) = (&a.statement, &a.signed.key);
        verify(&statement(&v, name), &members, &a.signed)
            .unwrap_or_else(|e| panic!("{name} of {key}: {e}"));
    }
    for r in read::<Vec<Refused>>(&v, "refused") {
        let error = verify(&statement(&v, &r.statement), &members, &r.signed).unwrap_err();
        assert_eq!(error.to_string(), r.error, "{}", r.why);
    }
}

#[test]
fn a_key_change_needs_a_member_and_each_added_key() {
    let v = vectors();
    let (old, new) = (keys(&v, "keys"), keys(&v, "new_keys"));
    let change = statement(&v, "change");
    let signed: Vec<Signed> = read(&v, "change_accepted");
    verify_change(&change, &old, &new, &signed).unwrap();
    for r in read::<Vec<ChangeRefused>>(&v, "change_refused") {
        let error = verify_change(&change, &old, &new, &r.signed).unwrap_err();
        assert_eq!(error.to_string(), r.error, "{}", r.why);
    }
}

#[test]
fn text_with_two_readings_is_refused() {
    let v = vectors();
    let good: Vec<String> = read(&v, "keys");
    let (one, group) = (&good[0], keys(&v, "keys").group_id());
    // No point, another case, an unknown type, a repeated key and five keys.
    let off_curve = format!("fido2-p256:02{}", "ff".repeat(32));
    for bad in [
        vec![],
        vec![off_curve],
        vec![one.to_uppercase()],
        vec![one.replace("fido2", "u2f")],
        vec![one.clone(), one.clone()],
        vec![one.clone(); 5],
    ] {
        assert!(KeySet::parse(&bad).is_err(), "{bad:?}");
    }
    assert!("AB".repeat(24).parse::<GroupId>().is_err());
    let genesis = [0; 64];
    let account = v["account"].as_str().unwrap();
    let scope = Scope {
        genesis: &genesis,
        account,
    };
    let store = |scope, name| Statement::store(scope, &group, name, &[0; 48]);
    assert!(store(scope, "db").is_ok());
    assert!(store(scope, "db\nvalue-sha384=0").is_err());
    let line = format!("{}\n", &account[..35]);
    let bad = Scope {
        genesis: &genesis,
        account: &line,
    };
    assert!(store(bad, "db").is_err());
    assert!(Statement::approval(scope, "0123456789abcde\n", &[1; 32], None).is_err());
}

#[test]
fn a_device_signature_becomes_the_one_accepted_form() {
    let v = vectors();
    let refused: Vec<Refused> = read(&v, "refused");
    for high in refused
        .iter()
        .filter(|r| r.why.starts_with("s in the upper"))
    {
        let raw = hex::decode(&high.signed.signature).unwrap();
        let der = match raw.len() {
            64 => p256::ecdsa::Signature::from_slice(&raw)
                .unwrap()
                .to_der()
                .as_bytes()
                .to_vec(),
            _ => p384::ecdsa::Signature::from_slice(&raw)
                .unwrap()
                .to_der()
                .as_bytes()
                .to_vec(),
        };
        let signed = Signed::from_der(&high.signed.key.parse().unwrap(), &der, None).unwrap();
        verify(&statement(&v, "approval"), &keys(&v, "keys"), &signed).unwrap();
    }
}
