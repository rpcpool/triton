//! The handoff authority: who may authorise a successor build to take over a KBS identity.
//! The descriptor names the approval key. The genesis doc and the binding doc carry its hash.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::ecdsa::VerifyingKey;
use p384::pkcs8::DecodePublicKey as _;
use sha2::{Digest as _, Sha512};

use crate::{Error, Result};

mod approval_key;

pub use approval_key::APPROVAL_KEY;

/// Domain separator hashed before the canonical descriptor.
pub const DOMAIN: &[u8] = b"triton-kbs/v1 handoff-authority";
/// The descriptor format version.
pub const VERSION: u32 = 2;
/// ECDSA with P-384 and SHA-384, the only algorithm of the approval key.
pub const ALG_ECDSA_P384_SHA384: &str = "ecdsa-p384-sha384";

/// `{approval_key, v:2}`: the key that signs the entry of each successor build. A build without
/// one has `null` there, and grants the identity only to its own build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    pub approval_key: Option<ApprovalKey>,
}

/// `{alg, key_id, public_key}`. `key_id` names the key and its version. `public_key` is unpadded
/// base64url of the DER SubjectPublicKeyInfo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalKey {
    pub key_id: String,
    pub public_key: String,
}

/// The descriptor of this build, from [`APPROVAL_KEY`].
pub fn descriptor() -> Descriptor {
    descriptor_with(APPROVAL_KEY)
}

/// The descriptor of a build with the approval key `(key_id, public_key)`, or without one.
pub fn descriptor_with(approval_key: Option<(&str, &str)>) -> Descriptor {
    Descriptor {
        approval_key: approval_key.map(|(key_id, public_key)| ApprovalKey {
            key_id: key_id.into(),
            public_key: public_key.into(),
        }),
    }
}

fn bad<T>(m: impl Into<String>) -> Result<T> {
    Err(Error::Authority(m.into()))
}

/// A JSON string body. Values are printable ASCII, so only `"` and `\` need an escape.
fn escaped(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"")
}

impl ApprovalKey {
    fn validate(&self) -> Result<()> {
        if self.key_id.is_empty() || !self.key_id.bytes().all(|b| b.is_ascii_graphic()) {
            return bad("key_id must be printable ASCII without spaces");
        }
        self.key().map(|_| ())
    }

    /// The P-384 key. `public_key` must be the canonical encoding of its DER.
    pub fn key(&self) -> Result<VerifyingKey> {
        let der = URL_SAFE_NO_PAD
            .decode(&self.public_key)
            .map_err(|_| Error::Authority("public_key is not unpadded base64url".into()))?;
        VerifyingKey::from_public_key_der(&der)
            .map_err(|e| Error::Authority(format!("public_key is not a P-384 key: {e}")))
    }

    fn canonical_json(&self) -> String {
        format!(
            r#"{{"alg":"{ALG_ECDSA_P384_SHA384}","key_id":"{}","public_key":"{}"}}"#,
            escaped(&self.key_id),
            escaped(&self.public_key),
        )
    }
}

impl Descriptor {
    /// Checks the approval key, if there is one.
    pub fn validate(&self) -> Result<()> {
        self.approval_key.as_ref().map_or(Ok(()), |k| k.validate())
    }

    /// The RFC 8785 canonical JSON bytes: sorted keys, no whitespace.
    pub fn canonical_json(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let key = self
            .approval_key
            .as_ref()
            .map_or_else(|| "null".into(), ApprovalKey::canonical_json);
        Ok(format!(r#"{{"approval_key":{key},"v":{VERSION}}}"#).into_bytes())
    }

    /// `SHA-512("triton-kbs/v1 handoff-authority" || canonical JSON)`: the genesis doc value.
    pub fn hash(&self) -> Result<[u8; 64]> {
        let mut h = Sha512::new_with_prefix(DOMAIN);
        h.update(self.canonical_json()?);
        Ok(h.finalize().into())
    }

    /// The key that signs the successors of the build whose descriptor hash is `authority`, in
    /// lowercase hex. This descriptor must be that build's. `who` checks it, for the error.
    pub fn successor_key(&self, authority: &str, who: &str) -> Result<VerifyingKey> {
        if hex::encode(self.hash()?) != authority {
            return bad(format!("the sender's is unknown to this {who}"));
        }
        match &self.approval_key {
            Some(key) => key.key(),
            None => bad("the sender's has no approval key"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The SPKI of the test-only key of the scalar with 48 bytes of 7, unpadded base64url.
    const TEST_KEY: &str = "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEsBv8Si1_4gleZifMXK-avRU9W1Uf5_baYV2p0b_RAejRkehZAsCjTqo6FuZmiAtzBZ9ljE1qblfAlZ3oAQmw-mtWvWPR1XAak9FTIvImehVSZkHGDNB8kSpt9Yqpk9ib";
    /// `printf 'triton-kbs/v1 handoff-authority%s' "$JSON" | sha512sum`, without and with a key.
    const NONE_HASH: &str = "896ab9e3273aee259933af26321ae87daf4842a2b46dcce2d7578453273df70bdcf32810992888d977a6efca440caea6425604106e3fc6763711f19c7e634f36";
    const KEY_HASH: &str = "b67bd60bc7bb78a41d95fac5453a04a9cc23b7279b9ec572236a7271e9eab9a02009d125eb14b37bf13b099460190924d1882b7965aa5c581dffed8f566e5bc1";

    fn with_key(f: impl FnOnce(&mut ApprovalKey)) -> Descriptor {
        let mut d = descriptor_with(Some(("test-only:v1", TEST_KEY)));
        f(d.approval_key.as_mut().unwrap());
        d
    }

    fn json(d: &Descriptor) -> String {
        String::from_utf8(d.canonical_json().unwrap()).unwrap()
    }

    #[test]
    fn the_descriptor_names_only_the_approval_key() {
        let some = with_key(|_| ());
        assert_eq!(
            json(&some),
            format!(
                r#"{{"approval_key":{{"alg":"ecdsa-p384-sha384","key_id":"test-only:v1","public_key":"{TEST_KEY}"}},"v":2}}"#
            )
        );
        assert_eq!(
            json(&descriptor_with(None)),
            r#"{"approval_key":null,"v":2}"#
        );
        // A JSON serializer with sorted keys gives the same bytes.
        let quoted = with_key(|k| k.key_id = r#"a"b\c"#.into());
        for d in [some, quoted] {
            let sorted: std::collections::BTreeMap<String, serde_json::Value> =
                serde_json::from_str(&json(&d)).unwrap();
            assert_eq!(serde_json::to_string(&sorted).unwrap(), json(&d));
        }
    }

    /// The build's descriptor follows the one constant, in both states.
    #[test]
    fn the_approval_key_constant_selects_the_descriptor() {
        assert_eq!(descriptor(), descriptor_with(APPROVAL_KEY));
        descriptor().validate().unwrap();
        assert_eq!(descriptor().approval_key.is_some(), APPROVAL_KEY.is_some());
    }

    #[test]
    fn hash_known_answers() {
        let hash = |d: Descriptor| hex::encode(d.hash().unwrap());
        assert_eq!(hash(descriptor_with(None)), NONE_HASH);
        assert_eq!(hash(with_key(|_| ())), KEY_HASH);
        let other = with_key(|k| k.key_id = "test-only:v2".into());
        assert_ne!(hash(other), KEY_HASH);
    }

    #[test]
    fn an_invalid_key_has_no_hash() {
        for bad in [
            with_key(|k| k.key_id = String::new()),
            with_key(|k| k.key_id = "a b".into()),
            with_key(|k| k.public_key.push('=')),
            with_key(|k| k.public_key = "AAAA".into()),
            with_key(|k| k.public_key.truncate(40)),
        ] {
            assert!(bad.hash().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_approval_key_is_p384_only() {
        use p256::pkcs8::EncodePublicKey as _;
        let key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let der = key.verifying_key().to_public_key_der().unwrap();
        let p256 = with_key(|k| k.public_key = URL_SAFE_NO_PAD.encode(der.as_bytes()));
        let err = p256.hash().unwrap_err().to_string();
        assert!(err.contains("not a P-384 key"), "{err}");
    }

    #[test]
    fn only_the_descriptor_of_the_sender_gives_the_key_of_its_successors() {
        let some = with_key(|_| ());
        let none = descriptor_with(None);
        some.successor_key(KEY_HASH, "test").unwrap();
        for (descriptor, authority, why) in [
            (&some, NONE_HASH, "is unknown to this test"),
            (&none, KEY_HASH, "is unknown to this test"),
            (&none, NONE_HASH, "has no approval key"),
        ] {
            let err = descriptor.successor_key(authority, "test").unwrap_err();
            assert!(err.to_string().contains(why), "{err}");
        }
    }
}
