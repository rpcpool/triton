//! INSECURE test ticket key and a ticket minter in the scheduler's exact JWT format. Unit tests
//! and the INSECURE test boot use them. A release build trusts none of these keys.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::ecdsa::signature::Signer as _;
use p384::ecdsa::{Signature, SigningKey};
use serde_json::{Map, Value, json};
pub use triton_approval;
use triton_approval::{Key, Signed, Statement};

/// The `kid` of the test key, in the scheduler's `<key name>-v<version>` form.
pub const TEST_KID: &str = "triton-kbs-test-ticket-v1";
/// The public test key set that test builds add to the compiled keys.
pub const TEST_TICKET_KEYS: &str = include_str!("../tests/data/test-ticket-keys.json");
/// The account that the test boot writes as.
pub const TEST_OWNER: &str = "00000000-0000-4000-8000-000000000001";
/// A second account, for the owner checks.
pub const OTHER_OWNER: &str = "00000000-0000-4000-8000-000000000002";

/// The audience of every test ticket: the host name of series `a`.
pub const TEST_AUDIENCE: &str = "kbs-a.ontriton.io";

/// The fixed test signing key. Its public half is in `tests/data/test-ticket-keys.json`.
pub fn test_key() -> SigningKey {
    SigningKey::from_slice(&[0x11; 48]).expect("fixed test scalar")
}

/// A key that no key set trusts, for forged tickets.
pub fn forged_key() -> SigningKey {
    SigningKey::from_slice(&[0x22; 48]).expect("fixed test scalar")
}

/// What a ticket says.
#[derive(Debug, Clone)]
pub struct Claims {
    pub owner: String,
    pub aud: String,
    pub iat: i64,
    pub ttl: i64,
    pub jti: String,
    pub scope: Value,
    /// A usage ticket names no account.
    pub account_id: Option<String>,
}

impl Claims {
    pub fn new(owner: &str, iat: i64) -> Self {
        Self {
            owner: owner.into(),
            aud: TEST_AUDIENCE.into(),
            iat,
            ttl: 300,
            jti: format!("{:016x}{:016x}", iat, 0x5eed),
            scope: json!("kbs:write"),
            account_id: Some(owner.into()),
        }
    }

    /// The claims of a ticket that reads the usage.
    pub fn usage(iat: i64) -> Self {
        Self {
            scope: json!("kbs:usage"),
            account_id: None,
            ..Self::new("triton-usage", iat)
        }
    }

    /// The claims object as the scheduler's `JwtIssuer::issue` builds it.
    pub fn to_value(&self) -> Value {
        let mut claims = Map::new();
        claims.insert("scope".into(), self.scope.clone());
        for (k, v) in [
            ("iss", json!(crate::ticket::ISSUER)),
            ("sub", json!(self.owner)),
            ("aud", json!(self.aud)),
            ("iat", json!(self.iat)),
            ("exp", json!(self.iat + self.ttl)),
            ("jti", json!(self.jti)),
        ] {
            claims.insert(k.into(), v);
        }
        if let Some(account) = &self.account_id {
            claims.insert("account_id".into(), json!(account));
        }
        Value::Object(claims)
    }
}

/// Signs `header` and `claims` as the scheduler does: unpadded base64url of the compact
/// serde_json bytes, and the raw 96-byte R || S signature.
pub fn sign(key: &SigningKey, header: &Value, claims: &Value) -> String {
    let b64 = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).expect("JSON"));
    let input = format!("{}.{}", b64(header), b64(claims));
    let sig: Signature = key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

/// The `Authorization` header of a guest that writes `value` with the key that Trustee gave it.
pub fn guest_proof(key: &str, value: &[u8]) -> String {
    use hmac::Mac as _;
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes()).expect("any length");
    mac.update(value);
    let tag = hex::encode(mac.finalize().into_bytes());
    format!("Triton-Guest {}.{tag}", &key[..16])
}

/// The scheduler's header for `kid`.
pub fn header(kid: &str) -> Value {
    json!({ "alg": "ES384", "typ": "JWT", "kid": kid })
}

/// A ticket signed by the test key.
pub fn ticket(claims: &Claims) -> String {
    sign(&test_key(), &header(TEST_KID), &claims.to_value())
}

/// A customer key as a PIV smart card holds it.
pub struct CustomerKey(SigningKey);

impl CustomerKey {
    pub fn new(seed: u8) -> Self {
        Self(SigningKey::from_slice(&[seed; 48]).expect("fixed test scalar"))
    }

    pub fn text(&self) -> String {
        let point = self.0.verifying_key().to_encoded_point(true);
        format!("piv-p384:{}", hex::encode(point.as_bytes()))
    }

    pub fn sign(&self, statement: &Statement) -> Signed {
        let signature: Signature = self.0.sign(statement.as_bytes());
        let key: Key = self.text().parse().expect("a key");
        Signed::from_der(&key, signature.to_der().as_bytes(), None).expect("a signature")
    }
}

/// Init-data as the CLI sends it to the KBS, and its hash in lowercase hex.
pub fn init_data(group: &str, owner: &str, note: &str) -> (String, String) {
    use base64::engine::general_purpose::STANDARD;
    use sha2::Digest as _;
    use std::io::Write as _;
    // The text of the policy names another group, and only the field of the table counts.
    let text = format!(
        "version = \"0.1.0\"\nalgorithm = \"sha256\"\n\n[data]\n\"policy.rego\" = '''\n\
         \"triton.group\" = \"{}\"\n{note}'''\n\
         \"triton.group\" = \"{group}\"\n\"triton.owner\" = \"{owner}\"\n",
        "0".repeat(48)
    );
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(text.as_bytes()).expect("a Vec");
    let packed = STANDARD.encode(gz.finish().expect("a Vec"));
    (packed, hex::encode(sha2::Sha256::digest(&text)))
}
