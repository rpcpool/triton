use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use p384::ecdsa::Signature;
use p384::ecdsa::signature::Signer as _;
use serde_json::json;

use super::*;
use crate::testing::{self, Claims, OTHER_OWNER, TEST_KID, TEST_OWNER};

const NOW: i64 = 1_765_280_100;
const IAT: i64 = 1_765_280_000;

fn keys() -> Keys {
    Keys::from_json(testing::TEST_TICKET_KEYS)
        .and_then(|keys| keys.for_audience(testing::TEST_AUDIENCE))
        .unwrap()
}

fn claims() -> Claims {
    Claims::new(TEST_OWNER, IAT)
}

fn verify(token: &str) -> Result<Ticket, TicketError> {
    keys().verify(token, NOW)
}

fn with(f: impl FnOnce(&mut serde_json::Map<String, Value>)) -> String {
    let mut c = claims().to_value();
    f(c.as_object_mut().unwrap());
    testing::sign(&testing::test_key(), &testing::header(TEST_KID), &c)
}

/// The scheduler's exact bytes: serde_json without `preserve_order` sorts object keys.
const GOLDEN_HEADER: &str = r#"{"alg":"ES384","kid":"triton-kbs-test-ticket-v1","typ":"JWT"}"#;
const GOLDEN_CLAIMS: &str = r#"{"account_id":"00000000-0000-4000-8000-000000000001","aud":"kbs-a.ontriton.io","exp":1765280300,"iat":1765280000,"iss":"https://api.ontriton.io","jti":"5f0c1e2d3a4b5c6d7e8f901a2b3c4d5e","scope":"kbs:write","sub":"00000000-0000-4000-8000-000000000001"}"#;
/// GOLDEN_HEADER and GOLDEN_CLAIMS signed by the test key (RFC 6979, so the bytes are fixed).
const GOLDEN: &str = include_str!("../../tests/data/golden-ticket.txt");

#[test]
fn shipped_key_set_parses() {
    let keys = Keys::from_json(TICKET_KEYS).unwrap();
    assert!(keys.kids().all(|k| k != TEST_KID));
    // One key: version 1 of the machine API's ticket signing key.
    assert_eq!(
        keys.kids().collect::<Vec<_>>(),
        ["machine-scheduler-kbs-v1"]
    );
    // A ticket that another key signed under that key ID is refused.
    let keys = keys.for_audience(testing::TEST_AUDIENCE).unwrap();
    let forged = testing::sign(
        &testing::test_key(),
        &testing::header("machine-scheduler-kbs-v1"),
        &claims().to_value(),
    );
    assert_eq!(keys.verify(&forged, NOW), Err(TicketError::Signature));
    let unknown = testing::ticket(&claims());
    assert_eq!(keys.verify(&unknown, NOW), Err(TicketError::UnknownKid));
}

/// A build without a ticket key verifies no ticket.
#[test]
fn an_empty_key_set_verifies_no_ticket() {
    let keys = Keys::from_json(r#"{"keys":[]}"#).unwrap();
    assert!(keys.is_empty());
    let keys = keys.for_audience(testing::TEST_AUDIENCE).unwrap();
    let ticket = testing::ticket(&claims());
    assert_eq!(keys.verify(&ticket, NOW), Err(TicketError::UnknownKid));
}

#[test]
fn golden_ticket_is_the_scheduler_format() {
    let golden = GOLDEN.trim();
    let mut parts = golden.split('.');
    let h = URL_SAFE_NO_PAD.decode(parts.next().unwrap()).unwrap();
    let c = URL_SAFE_NO_PAD.decode(parts.next().unwrap()).unwrap();
    assert_eq!(std::str::from_utf8(&h).unwrap(), GOLDEN_HEADER);
    assert_eq!(std::str::from_utf8(&c).unwrap(), GOLDEN_CLAIMS);
    // The test minter builds the same bytes as the scheduler's JwtIssuer.
    let mut minted = claims();
    minted.jti = "5f0c1e2d3a4b5c6d7e8f901a2b3c4d5e".into();
    assert_eq!(testing::ticket(&minted), golden);
    let t = verify(golden).unwrap();
    assert_eq!(
        t,
        Ticket {
            owner: TEST_OWNER.into(),
            jti: "5f0c1e2d3a4b5c6d7e8f901a2b3c4d5e".into(),
            kid: TEST_KID.into(),
            role: Role::Customer,
        }
    );
}

/// The scheduler's signer does not normalise S, so a high-S signature must verify too.
#[test]
fn high_s_signatures_verify() {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(GOLDEN_HEADER),
        URL_SAFE_NO_PAD.encode(GOLDEN_CLAIMS)
    );
    let sig: Signature = testing::test_key().sign(input.as_bytes());
    let (r, s) = sig.split_scalars();
    let high = Signature::from_scalars(r, -*s).unwrap();
    assert_ne!(high.to_bytes(), sig.to_bytes());
    let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(high.to_bytes()));
    assert!(verify(&token).is_ok());
}

#[test]
fn malformed_tickets_fail() {
    let good = testing::ticket(&claims());
    let parts: Vec<&str> = good.split('.').collect();
    // A 96-byte signature has no base64 padding, so the padded part is the header.
    let padded_header = URL_SAFE.encode(URL_SAFE_NO_PAD.decode(parts[0]).unwrap());
    assert!(padded_header.ends_with('='));
    let std_sig = STANDARD.encode(URL_SAFE_NO_PAD.decode(parts[2]).unwrap());
    assert_ne!(std_sig, parts[2]);
    let cases = [
        String::new(),
        ".".into(),
        "..".into(),
        "a.b".into(),
        format!("{}.{}", parts[0], parts[1]),
        format!("{good}.x"),
        format!("{}..{}", parts[0], parts[2]),
        format!("{}.{}.", parts[0], parts[1]),
        format!(".{}.{}", parts[1], parts[2]),
        format!("{padded_header}.{}.{}", parts[1], parts[2]),
        format!("{}.{}.{std_sig}", parts[0], parts[1]),
        format!("{} ", good),
        format!(" {}", good),
        good.replace('.', ".."),
        "x".repeat(MAX_TICKET_LEN + 1),
        format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode("not json"),
            parts[1],
            parts[2]
        ),
        format!("{}.{}.{}", URL_SAFE_NO_PAD.encode("[]"), parts[1], parts[2]),
    ];
    for token in cases {
        assert!(verify(&token).is_err(), "{token}");
    }
}

#[test]
fn header_must_be_the_scheduler_header() {
    let c = claims().to_value();
    let key = testing::test_key();
    for (header, want) in [
        (
            json!({"alg":"none","kid":TEST_KID,"typ":"JWT"}),
            TicketError::Header("alg must be ES384"),
        ),
        (
            json!({"alg":"HS384","kid":TEST_KID}),
            TicketError::Header("alg must be ES384"),
        ),
        (
            json!({"alg":"ES256","kid":TEST_KID}),
            TicketError::Header("alg must be ES384"),
        ),
        (
            json!({"alg":"es384","kid":TEST_KID}),
            TicketError::Header("alg must be ES384"),
        ),
        (
            json!({"alg":"ES384","kid":TEST_KID,"typ":"JOSE"}),
            TicketError::Header("typ must be JWT"),
        ),
        (
            json!({"alg":"ES384","kid":"machine-scheduler-kbs-v9"}),
            TicketError::UnknownKid,
        ),
        (
            json!({"alg":"ES384","kid":"triton-kbs-test-ticket-v2"}),
            TicketError::UnknownKid,
        ),
        (
            json!({"alg":"ES384"}),
            TicketError::Malformed("header is not the expected JSON"),
        ),
        (
            json!({"alg":"ES384","kid":1}),
            TicketError::Malformed("header is not the expected JSON"),
        ),
        (
            json!({"alg":"ES384","kid":TEST_KID,"jwk":{"kty":"EC"}}),
            TicketError::Malformed("header is not the expected JSON"),
        ),
        (
            json!({"alg":"ES384","kid":TEST_KID,"crit":["exp"]}),
            TicketError::Malformed("header is not the expected JSON"),
        ),
        (
            json!({"alg":"ES384","kid":TEST_KID,"x5c":["AA"]}),
            TicketError::Malformed("header is not the expected JSON"),
        ),
    ] {
        let token = testing::sign(&key, &header, &c);
        assert_eq!(verify(&token), Err(want), "{header}");
    }
    // No typ is accepted, as long as alg and kid are right.
    let token = testing::sign(&key, &json!({"alg":"ES384","kid":TEST_KID}), &c);
    assert!(verify(&token).is_ok());
}

#[test]
fn signatures_must_match() {
    let forged = testing::sign(
        &testing::forged_key(),
        &testing::header(TEST_KID),
        &claims().to_value(),
    );
    assert_eq!(verify(&forged), Err(TicketError::Signature));

    // Another owner's claims under a valid signature.
    let good = testing::ticket(&claims());
    let other = testing::ticket(&Claims::new(OTHER_OWNER, IAT));
    let g: Vec<&str> = good.split('.').collect();
    let o: Vec<&str> = other.split('.').collect();
    let spliced = format!("{}.{}.{}", g[0], o[1], g[2]);
    assert_eq!(verify(&spliced), Err(TicketError::Signature));

    // A DER signature, a short one and a zero one.
    let input = format!("{}.{}", g[0], g[1]);
    let raw: Signature = testing::test_key().sign(input.as_bytes());
    for sig in [
        raw.to_der().as_bytes().to_vec(),
        vec![1; 95],
        vec![0; 96],
        vec![1; 97],
        // The size of an ES256 signature.
        raw.to_bytes()[..64].to_vec(),
    ] {
        let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig));
        assert_eq!(verify(&token), Err(TicketError::Signature));
    }
}

#[test]
fn claims_are_checked() {
    use TicketError::*;
    let cases: Vec<(String, TicketError)> = vec![
        (
            with(|c| drop(c.insert("iss".into(), json!("https://api.ontriton.io/")))),
            Claim("iss"),
        ),
        (
            with(|c| drop(c.insert("iss".into(), json!("https://kbs.ontriton.io")))),
            Claim("iss"),
        ),
        (with(|c| drop(c.remove("iss"))), Claim("iss")),
        (
            with(|c| drop(c.insert("aud".into(), json!("registry.ontriton.io")))),
            Claim("aud"),
        ),
        (
            with(|c| drop(c.insert("aud".into(), json!(["registry.ontriton.io"])))),
            Claim("aud"),
        ),
        (with(|c| drop(c.remove("aud"))), Claim("aud")),
        (
            with(|c| drop(c.insert("sub".into(), json!(OTHER_OWNER)))),
            Claim("account_id"),
        ),
        (
            with(|c| drop(c.insert("account_id".into(), json!(OTHER_OWNER)))),
            Claim("account_id"),
        ),
        (with(|c| drop(c.remove("account_id"))), Claim("account_id")),
        (
            with(|c| drop(c.insert("sub".into(), json!("0000000A-0000-4000-8000-000000000001")))),
            Claim("sub"),
        ),
        (
            with(|c| drop(c.insert("sub".into(), json!("../x")))),
            Claim("sub"),
        ),
        (with(|c| drop(c.remove("sub"))), Claim("sub")),
        (with(|c| drop(c.remove("scope"))), Claim("scope")),
        (
            with(|c| drop(c.insert("scope".into(), json!("pull")))),
            Claim("scope"),
        ),
        (
            with(|c| drop(c.insert("scope".into(), json!("kbs:writer")))),
            Claim("scope"),
        ),
        (
            with(|c| drop(c.insert("scope".into(), json!(["kbs:read"])))),
            Claim("scope"),
        ),
        (
            with(|c| drop(c.insert("scope".into(), json!(true)))),
            Claim("scope"),
        ),
        (
            with(|c| drop(c.insert("iat".into(), json!("1765280000")))),
            Claim("iat"),
        ),
        (with(|c| drop(c.remove("exp"))), Claim("exp")),
        (
            with(|c| drop(c.insert("exp".into(), json!(IAT + 301)))),
            Claim("exp"),
        ),
        (
            with(|c| drop(c.insert("exp".into(), json!(IAT)))),
            Claim("exp"),
        ),
        (
            with(|c| drop(c.insert("exp".into(), json!(1.5e9)))),
            Claim("exp"),
        ),
        // A lifetime that overflows i64.
        (
            with(|c| {
                c.insert("iat".into(), json!(i64::MIN));
                c.insert("exp".into(), json!(i64::MAX));
            }),
            Claim("exp"),
        ),
        (
            with(|c| {
                c.insert("iat".into(), json!(-2));
                c.insert("exp".into(), json!(i64::MAX));
            }),
            Claim("exp"),
        ),
        (with(|c| drop(c.remove("jti"))), Claim("jti")),
        (
            with(|c| drop(c.insert("jti".into(), json!("a b")))),
            Claim("jti"),
        ),
        (
            with(|c| drop(c.insert("jti".into(), json!("")))),
            Claim("jti"),
        ),
    ];
    for (token, want) in cases {
        assert_eq!(verify(&token), Err(want));
    }
    for ok in [
        with(|c| drop(c.insert("aud".into(), json!(["x", testing::TEST_AUDIENCE])))),
        with(|c| drop(c.insert("scope".into(), json!("pull kbs:write")))),
        with(|c| drop(c.insert("scope".into(), json!(["kbs:write"])))),
        with(|c| drop(c.insert("extra".into(), json!({"any": 1})))),
    ] {
        assert!(verify(&ok).is_ok());
    }
}

/// A usage ticket names the fixed subject and no account, and an account's ticket has no usage
/// scope.
#[test]
fn a_usage_ticket_names_no_account() {
    let usage = |f: fn(&mut serde_json::Map<String, Value>)| {
        let mut c = Claims::usage(IAT).to_value();
        f(c.as_object_mut().unwrap());
        verify(&testing::sign(
            &testing::test_key(),
            &testing::header(TEST_KID),
            &c,
        ))
    };
    let ticket = usage(|_| ()).unwrap();
    assert_eq!(
        (ticket.role, ticket.owner.as_str()),
        (Role::Usage, USAGE_SUBJECT)
    );
    for (result, claim) in [
        (
            usage(|c| drop(c.insert("sub".into(), json!(TEST_OWNER)))),
            "sub",
        ),
        (usage(|c| drop(c.remove("sub"))), "sub"),
        (
            usage(|c| drop(c.insert("account_id".into(), json!("triton-usage")))),
            "account_id",
        ),
        (
            usage(|c| drop(c.insert("account_id".into(), Value::Null))),
            "account_id",
        ),
        (
            usage(|c| drop(c.insert("scope".into(), json!("kbs:write")))),
            "sub",
        ),
        (
            usage(|c| drop(c.insert("aud".into(), json!("kbs-b.ontriton.io")))),
            "aud",
        ),
        (
            usage(|c| drop(c.insert("exp".into(), json!(IAT + 301)))),
            "exp",
        ),
    ] {
        assert_eq!(result, Err(TicketError::Claim(claim)));
    }
    let account = with(|c| drop(c.insert("scope".into(), json!("kbs:usage"))));
    assert_eq!(verify(&account), Err(TicketError::Claim("sub")));
}

/// A ticket has the customer scope or the operator scope. Other scope values beside it are
/// ignored, as they always were. A ticket with both scopes, or with a near name, is refused.
#[test]
fn a_ticket_has_one_role() {
    let scope = |scope: serde_json::Value| with(|c| drop(c.insert("scope".into(), scope)));
    for (value, role) in [
        (json!("kbs:write"), Role::Customer),
        (json!("pull kbs:write"), Role::Customer),
        (json!("kbs:write kbs:op:other"), Role::Customer),
        (json!(["kbs:write", "unknown"]), Role::Customer),
        (json!("kbs:op:registry-auth"), Role::Operator),
        (json!(["kbs:op:registry-auth"]), Role::Operator),
        (json!("pull kbs:op:registry-auth"), Role::Operator),
        (
            json!(["unknown", "kbs:op:registry-auth", "kbs:read"]),
            Role::Operator,
        ),
    ] {
        let ticket = verify(&scope(value.clone())).unwrap_or_else(|e| panic!("{value}: {e}"));
        assert_eq!(ticket.role, role, "{value}");
        assert_eq!(ticket.owner, testing::TEST_OWNER);
    }
    for value in [
        json!("kbs:write kbs:op:registry-auth"),
        json!("kbs:write kbs:usage"),
        json!("kbs:op:registry-auth kbs:usage"),
        json!(["kbs:usage", "kbs:write", "kbs:op:registry-auth"]),
        json!("kbs:usage2"),
        json!("kbs:op:registry-auth2"),
        json!("KBS:OP:REGISTRY-AUTH"),
        json!("kbs:op:registry-auth,kbs:read"),
        json!({"kbs:op:registry-auth": true}),
        json!(""),
        json!([]),
    ] {
        assert_eq!(
            verify(&scope(value.clone())),
            Err(TicketError::Claim("scope")),
            "{value}"
        );
    }
    assert_eq!(OPERATOR_SCOPE, "kbs:op:registry-auth");
}

/// A ticket names the series of this writer. The bare name and another series are refused.
#[test]
fn a_ticket_for_another_series_or_for_no_series_is_refused() {
    let aud = |aud: serde_json::Value| with(|c| drop(c.insert("aud".into(), aud)));
    for other in [
        json!("kbs.ontriton.io"),
        json!("kbs-b.ontriton.io"),
        json!(["kbs.ontriton.io", "kbs-b.ontriton.io"]),
        json!("KBS-A.ontriton.io"),
        json!(""),
    ] {
        assert_eq!(
            verify(&aud(other.clone())),
            Err(TicketError::Claim("aud")),
            "{other}"
        );
    }
    // The same ticket verifies at the writer of series b alone.
    let b = Keys::from_json(testing::TEST_TICKET_KEYS)
        .and_then(|keys| keys.for_audience("kbs-b.ontriton.io"))
        .unwrap();
    assert!(b.verify(&aud(json!("kbs-b.ontriton.io")), NOW).is_ok());
    assert_eq!(
        b.verify(&testing::ticket(&claims()), NOW),
        Err(TicketError::Claim("aud"))
    );
}

/// Keys without an audience verify no ticket, and an audience is a lowercase DNS name.
#[test]
fn the_audience_is_set_once_and_is_a_host_name() {
    let unbound = Keys::from_json(testing::TEST_TICKET_KEYS).unwrap();
    assert_eq!(unbound.audience(), None);
    assert_eq!(
        unbound.verify(&testing::ticket(&claims()), NOW),
        Err(TicketError::Claim("aud"))
    );
    assert_eq!(keys().audience(), Some(testing::TEST_AUDIENCE));
    for bad in [
        "",
        "kbs",
        "Kbs-a.ontriton.io",
        "kbs-a.ontriton.io.",
        "kbs a.io",
        "-a.io",
        "a..io",
    ] {
        assert!(unbound.clone().for_audience(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn times_are_checked_against_the_vm_clock() {
    let k = keys();
    let t = testing::ticket(&claims());
    assert!(k.verify(&t, IAT).is_ok());
    assert!(k.verify(&t, IAT + 300 + LEEWAY - 1).is_ok());
    assert_eq!(k.verify(&t, IAT + 300 + LEEWAY), Err(TicketError::Expired));
    assert_eq!(k.verify(&t, IAT + 86_400), Err(TicketError::Expired));
    assert!(k.verify(&t, IAT - LEEWAY).is_ok());
    assert_eq!(
        k.verify(&t, IAT - LEEWAY - 1),
        Err(TicketError::NotYetValid)
    );
    let with_nbf = with(|c| drop(c.insert("nbf".into(), json!(NOW + LEEWAY))));
    assert!(k.verify(&with_nbf, NOW).is_ok());
    let future_nbf = with(|c| drop(c.insert("nbf".into(), json!(NOW + LEEWAY + 1))));
    assert_eq!(k.verify(&future_nbf, NOW), Err(TicketError::NotYetValid));
    let bad_nbf = with(|c| drop(c.insert("nbf".into(), json!("soon"))));
    assert_eq!(k.verify(&bad_nbf, NOW), Err(TicketError::Claim("nbf")));
}

#[test]
fn key_sets_are_strict() {
    for bad in [
        "",
        "{}",
        r#"{"keys":{}}"#,
        r#"{"keys":[],"extra":1}"#,
        r#"{"keys":[{"kid":"a"}]}"#,
        r#"{"keys":[{"kid":"a b","jwk":{"kty":"EC","crv":"P-384","x":"OG52fqXLcWyc1iD_c0ISnIkqb8zv5hIUDIC_9Z6UNGgBndoW5QebDB2QAdI6Yktt","y":"0IjQw4JjlBlHh0A-in0H5eIvfpwLjoD6H6_10otLtZeyZ_C4cCPKYfyEVL3e_S4O"}}]}"#,
        r#"{"keys":[{"kid":"a","jwk":{"kty":"RSA","crv":"P-384","x":"OG52fqXLcWyc1iD_c0ISnIkqb8zv5hIUDIC_9Z6UNGgBndoW5QebDB2QAdI6Yktt","y":"0IjQw4JjlBlHh0A-in0H5eIvfpwLjoD6H6_10otLtZeyZ_C4cCPKYfyEVL3e_S4O"}}]}"#,
        // A P-256 key, as P-256 and under the P-384 name.
        r#"{"keys":[{"kid":"a","jwk":{"kty":"EC","crv":"P-256","x":"AhfmF_C2RDkoJ4-WmZ5pojpPLBUr321s32bluAKC1O0","y":"GUp968uXcS0t2jyoWqh2Wlb0X8dYWZZS8ol8ZTBuV5Q"}}]}"#,
        r#"{"keys":[{"kid":"a","jwk":{"kty":"EC","crv":"P-384","x":"AhfmF_C2RDkoJ4-WmZ5pojpPLBUr321s32bluAKC1O0","y":"GUp968uXcS0t2jyoWqh2Wlb0X8dYWZZS8ol8ZTBuV5Q"}}]}"#,
        r#"{"keys":[{"kid":"a","jwk":{"kty":"EC","crv":"P-256","x":"OG52fqXLcWyc1iD_c0ISnIkqb8zv5hIUDIC_9Z6UNGgBndoW5QebDB2QAdI6Yktt","y":"0IjQw4JjlBlHh0A-in0H5eIvfpwLjoD6H6_10otLtZeyZ_C4cCPKYfyEVL3e_S4O"}}]}"#,
        r#"{"keys":[{"kid":"a","jwk":{"kty":"EC","crv":"P-521","x":"OG52fqXLcWyc1iD_c0ISnIkqb8zv5hIUDIC_9Z6UNGgBndoW5QebDB2QAdI6Yktt","y":"0IjQw4JjlBlHh0A-in0H5eIvfpwLjoD6H6_10otLtZeyZ_C4cCPKYfyEVL3e_S4O"}}]}"#,
        r#"{"keys":[{"kid":"a","jwk":{"kty":"EC","crv":"P-384","x":"OG52fqXLcWyc1iD_c0ISnIkqb8zv5hIUDIC_9Z6UNGgBndoW5QebDB2QAdI6Yktt","y":"0IjQw4JjlBlHh0A-in0H5eIvfpwLjoD6H6_10otLtZeyZ_C4cCPKYfyEVL3e_S4O="}}]}"#,
        // A point that is not on the curve.
        r#"{"keys":[{"kid":"a","jwk":{"kty":"EC","crv":"P-384","x":"OG52fqXLcWyc1iD_c0ISnIkqb8zv5hIUDIC_9Z6UNGgBndoW5QebDB2QAdI6Yktt","y":"0IjQw4JjlBlHh0A-in0H5eIvfpwLjoD6H6_10otLtZeyZ_C4cCPKYfyEVL3e_S4P"}}]}"#,
        r#"{"keys":[{"kid":"a","jwk":{"kty":"EC","crv":"P-384","x":"OG52fqXLcWyc1iD_c0ISnIkqb8zv5hIUDIC_9Z6UNGgBndoW5QebDB2QAdI6Yktt","y":"0IjQw4JjlBlHh0A-in0H5eIvfpwLjoD6H6_10otLtZeyZ_C4cCPKYfyEVL3e_S4O"}},{"kid":"a","jwk":{"kty":"EC","crv":"P-384","x":"OG52fqXLcWyc1iD_c0ISnIkqb8zv5hIUDIC_9Z6UNGgBndoW5QebDB2QAdI6Yktt","y":"0IjQw4JjlBlHh0A-in0H5eIvfpwLjoD6H6_10otLtZeyZ_C4cCPKYfyEVL3e_S4O"}}]}"#,
        r#"{"keys":[{"kid":"a","jwk":{"kty":"EC","crv":"P-384","kid":"b","x":"OG52fqXLcWyc1iD_c0ISnIkqb8zv5hIUDIC_9Z6UNGgBndoW5QebDB2QAdI6Yktt","y":"0IjQw4JjlBlHh0A-in0H5eIvfpwLjoD6H6_10otLtZeyZ_C4cCPKYfyEVL3e_S4O"}}]}"#,
        r#"{"keys":[{"kid":"a","jwk":{"kty":"EC","crv":"P-384","alg":"ES256","x":"OG52fqXLcWyc1iD_c0ISnIkqb8zv5hIUDIC_9Z6UNGgBndoW5QebDB2QAdI6Yktt","y":"0IjQw4JjlBlHh0A-in0H5eIvfpwLjoD6H6_10otLtZeyZ_C4cCPKYfyEVL3e_S4O"}}]}"#,
        r#"{"keys":[{"kid":"a","jwk":{"kty":"EC","crv":"P-384","alg":"ES512","x":"OG52fqXLcWyc1iD_c0ISnIkqb8zv5hIUDIC_9Z6UNGgBndoW5QebDB2QAdI6Yktt","y":"0IjQw4JjlBlHh0A-in0H5eIvfpwLjoD6H6_10otLtZeyZ_C4cCPKYfyEVL3e_S4O"}}]}"#,
        r#"{"keys":[{"kid":"a","jwk":{"kty":"EC","crv":"P-384","use":"enc","x":"OG52fqXLcWyc1iD_c0ISnIkqb8zv5hIUDIC_9Z6UNGgBndoW5QebDB2QAdI6Yktt","y":"0IjQw4JjlBlHh0A-in0H5eIvfpwLjoD6H6_10otLtZeyZ_C4cCPKYfyEVL3e_S4O"}}]}"#,
        r#"{"keys":[{"kid":"a","jwk":{"kty":"EC","crv":"P-384","d":"AA","x":"OG52fqXLcWyc1iD_c0ISnIkqb8zv5hIUDIC_9Z6UNGgBndoW5QebDB2QAdI6Yktt","y":"0IjQw4JjlBlHh0A-in0H5eIvfpwLjoD6H6_10otLtZeyZ_C4cCPKYfyEVL3e_S4O"}}]}"#,
    ] {
        assert!(Keys::from_json(bad).is_err(), "{bad}");
    }
    // The export form of the scheduler's key, with alg, use and kid.
    let good = r#"{"keys":[{"kid":"machine-scheduler-kbs-v1","jwk":{"kty":"EC","crv":"P-384","alg":"ES384","use":"sig","kid":"machine-scheduler-kbs-v1","x":"OG52fqXLcWyc1iD_c0ISnIkqb8zv5hIUDIC_9Z6UNGgBndoW5QebDB2QAdI6Yktt","y":"0IjQw4JjlBlHh0A-in0H5eIvfpwLjoD6H6_10otLtZeyZ_C4cCPKYfyEVL3e_S4O"}}]}"#;
    assert_eq!(Keys::from_json(good).unwrap().len(), 1);
}

/// Deterministic mutations of a good ticket: every changed ticket fails, none panics.
#[test]
fn mutated_tickets_fail() {
    let good = testing::ticket(&claims());
    let k = keys();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.=+/ ";
    let mut checked = 0;
    for _ in 0..100 {
        let mut bytes = good.clone().into_bytes();
        for _ in 0..=(next() % 3) {
            let i = (next() as usize) % bytes.len();
            match next() % 3 {
                0 => bytes[i] = alphabet[(next() as usize) % alphabet.len()],
                1 => {
                    bytes.remove(i);
                }
                _ => bytes.insert(i, alphabet[(next() as usize) % alphabet.len()]),
            }
        }
        let token = String::from_utf8(bytes).unwrap();
        if token != good {
            assert!(k.verify(&token, NOW).is_err(), "{token}");
            checked += 1;
        }
    }
    assert!(checked > 80);
}
