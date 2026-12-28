//! The genesis doc: the start of a KBS series. It names the series label, the release that ran
//! genesis and the public keys of the identity. Clients pin the hash of its canonical JSON.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::ecdsa::signature::Verifier as _;
use p384::ecdsa::{DerSignature, VerifyingKey};
use p384::pkcs8::DecodePublicKey as _;
use serde::Deserialize;
use sha2::{Digest as _, Sha512};
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::{Decode as _, Encode as _, Reader as _, SliceReader};

use crate::allowlist::check_release_tag;
use crate::binding::BindingDoc;
use crate::ratls::verify_leaf;
use crate::roots::Roots;
use crate::verify::{Expectations, Verified};
use crate::{Error, Result};

/// The format version of the doc.
pub const VERSION: u32 = 3;
/// The largest canonical doc.
pub const MAX_DOC_LEN: usize = 2 * 1024;
/// The largest base64url public key in the doc.
const MAX_KEY_LEN: usize = 256;
/// Domain separator hashed before the canonical genesis doc.
pub const DOMAIN: &[u8] = b"triton-kbs/v1 genesis";
/// `ecdsa-with-SHA384`, the only signature the KBS CA makes.
const ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");

/// `{v:3, release, series, ca_pub, token_pub, reg_pub}`. Public keys are unpadded base64url of
/// DER SubjectPublicKeyInfo, each a P-384 key. The doc holds no time: the VM has no trusted clock.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisDoc {
    pub v: u32,
    /// The release that ran genesis.
    pub release: String,
    /// The label of the series that this genesis starts. See [`crate::series`].
    pub series: String,
    pub ca_pub: String,
    pub token_pub: String,
    pub reg_pub: String,
}

impl GenesisDoc {
    /// Checks every field against the format. Values that pass need no JSON escaping.
    pub fn validate(&self) -> Result<()> {
        let bad = |m: String| Err(Error::Genesis(m));
        if self.v != VERSION {
            return bad(format!("unknown version {}", self.v));
        }
        for (name, value) in [
            ("ca_pub", &self.ca_pub),
            ("token_pub", &self.token_pub),
            ("reg_pub", &self.reg_pub),
        ] {
            let ok = !value.is_empty()
                && value.len() <= MAX_KEY_LEN
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            if !ok {
                return bad(format!("{name} must be unpadded base64url"));
            }
        }
        crate::series::check_label(&self.series).map_err(|e| Error::Genesis(e.to_string()))?;
        check_release_tag(&self.release).map_err(|e| Error::Genesis(e.to_string()))
    }

    /// The RFC 8785 canonical JSON bytes: sorted keys, no whitespace.
    pub fn canonical_json(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let json = format!(
            r#"{{"ca_pub":"{}","reg_pub":"{}","release":"{}","series":"{}","token_pub":"{}","v":{}}}"#,
            self.ca_pub, self.reg_pub, self.release, self.series, self.token_pub, self.v,
        );
        Ok(json.into_bytes())
    }

    /// Parses a doc and requires the input to be exactly its canonical form.
    pub fn from_canonical_json(json: &[u8]) -> Result<Self> {
        if json.len() > MAX_DOC_LEN {
            return Err(Error::Genesis("the doc is too long".into()));
        }
        let doc: Self = serde_json::from_slice(json).map_err(|e| Error::Genesis(e.to_string()))?;
        if doc.canonical_json()? != json {
            return Err(Error::Genesis("the doc is not in canonical form".into()));
        }
        Ok(doc)
    }

    /// `SHA-512("triton-kbs/v1 genesis" || canonical JSON)`: the pinned value.
    pub fn hash(&self) -> Result<[u8; 64]> {
        let mut h = Sha512::new_with_prefix(DOMAIN);
        h.update(self.canonical_json()?);
        Ok(h.finalize().into())
    }
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parses a pinned genesis hash: 128 lowercase hex characters.
pub fn parse_pin(pin: &str) -> Result<[u8; 64]> {
    let mut out = [0u8; 64];
    if pin.len() != 128 || !is_lower_hex(pin) {
        return Err(Error::Genesis(
            "a genesis hash is 128 lowercase hex characters".into(),
        ));
    }
    hex::decode_to_slice(pin, &mut out).map_err(|e| Error::Genesis(e.to_string()))?;
    Ok(out)
}

/// Verifies a live RA-TLS leaf as [`verify_leaf`] does, then requires the genesis identity:
/// the CA key in `doc` signed the leaf, and the binding doc names the genesis keys. Every key
/// of the identity and the leaf key are P-384.
pub fn verify_leaf_for_genesis(
    leaf_der: &[u8],
    doc: &GenesisDoc,
    expect: &Expectations<'_>,
    roots: &Roots,
) -> Result<(Verified, BindingDoc)> {
    check_issued_by(leaf_der, &doc.ca_pub)?;
    let (verified, binding) = verify_leaf(leaf_der, expect, roots)?;
    for (name, live, genesis) in [
        ("ca_pub", &binding.ca_pub, &doc.ca_pub),
        ("token_pub", &binding.token_pub, &doc.token_pub),
        ("reg_pub", &binding.reg_pub, &doc.reg_pub),
    ] {
        if live != genesis {
            return Err(Error::Genesis(format!(
                "the live {name} is not the genesis {name}"
            )));
        }
    }
    for (name, key) in [
        ("token_pub", &binding.token_pub),
        ("reg_pub", &binding.reg_pub),
    ] {
        let spki = URL_SAFE_NO_PAD
            .decode(key)
            .map_err(|_| Error::Genesis(format!("{name} is not unpadded base64url")))?;
        check_p384_spki(name, &spki)?;
    }
    let leaf = x509_cert::Certificate::from_der(leaf_der)
        .map_err(|e| Error::Genesis(format!("certificate: {e}")))?;
    let spki = leaf
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| Error::Genesis(format!("certificate: {e}")))?;
    check_p384_spki("the leaf key", &spki)?;
    Ok((verified, binding))
}

/// Requires a DER SubjectPublicKeyInfo with a P-384 point.
fn check_p384_spki(name: &str, spki: &[u8]) -> Result<()> {
    p384::PublicKey::from_public_key_der(spki)
        .map(|_| ())
        .map_err(|e| Error::Genesis(format!("{name} is not a P-384 key: {e}")))
}

/// Checks that the P-384 key in `ca_pub` (base64url SPKI) signed the DER certificate. The
/// signature covers the TBS bytes as received, and both algorithm fields are ECDSA SHA-384.
pub fn check_issued_by(cert_der: &[u8], ca_pub: &str) -> Result<()> {
    let err = |m: String| Error::Genesis(m);
    let spki = URL_SAFE_NO_PAD
        .decode(ca_pub)
        .map_err(|_| err("ca_pub is not unpadded base64url".into()))?;
    let key = VerifyingKey::from_public_key_der(&spki)
        .map_err(|e| err(format!("ca_pub is not a P-384 key: {e}")))?;
    let cert =
        x509_cert::Certificate::from_der(cert_der).map_err(|e| err(format!("certificate: {e}")))?;
    for (name, alg) in [
        ("outer", cert.signature_algorithm()),
        ("TBS", cert.tbs_certificate().signature()),
    ] {
        if alg.oid != ECDSA_SHA384 || alg.parameters.is_some() {
            return Err(err(format!(
                "the {name} signature algorithm is not ECDSA SHA-384"
            )));
        }
    }
    let tbs = raw_tbs(cert_der).map_err(|e| err(format!("certificate: {e}")))?;
    let sig = cert
        .signature()
        .as_bytes()
        .ok_or_else(|| err("the certificate signature has unused bits".into()))?;
    let sig = DerSignature::try_from(sig)
        .map_err(|_| err("the certificate signature is not DER ECDSA".into()))?;
    key.verify(tbs, &sig)
        .map_err(|_| err("the genesis CA key did not sign the certificate".into()))
}

/// The TBSCertificate TLV of a DER certificate, as its raw bytes.
pub(crate) fn raw_tbs(cert_der: &[u8]) -> x509_cert::der::Result<&[u8]> {
    let mut reader = SliceReader::new(cert_der)?;
    let tbs = reader.sequence(|inner| {
        let tbs = inner.tlv_bytes()?;
        inner.tlv_bytes()?;
        inner.tlv_bytes()?;
        Ok::<_, x509_cert::der::Error>(tbs)
    })?;
    reader.finish()?;
    Ok(tbs)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn doc() -> GenesisDoc {
        GenesisDoc {
            v: 3,
            release: "kbs-v0.1.0".into(),
            series: "a".into(),
            ca_pub: "Y2E".into(),
            token_pub: "dG9rZW4".into(),
            reg_pub: "cmVn".into(),
        }
    }

    #[test]
    fn canonical_json_is_sorted_and_round_trips() {
        let json = doc().canonical_json().unwrap();
        assert_eq!(
            String::from_utf8(json.clone()).unwrap(),
            concat!(
                r#"{"ca_pub":"Y2E","reg_pub":"cmVn","release":"kbs-v0.1.0","series":"a","#,
                r#""token_pub":"dG9rZW4","v":3}"#
            )
        );
        assert_eq!(GenesisDoc::from_canonical_json(&json).unwrap(), doc());
        let map: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(serde_json::to_vec(&map).unwrap(), json);
        let mut h = Sha512::new_with_prefix(b"triton-kbs/v1 genesis");
        h.update(&json);
        assert_eq!(doc().hash().unwrap(), <[u8; 64]>::from(h.finalize()));
        assert_ne!(
            doc().hash().unwrap(),
            <[u8; 64]>::from(Sha512::digest(&json))
        );
    }

    #[test]
    fn every_field_changes_the_hash() {
        let base = doc().hash().unwrap();
        for changed in [
            GenesisDoc {
                release: "kbs-v0.1.1".into(),
                ..doc()
            },
            GenesisDoc {
                series: "b".into(),
                ..doc()
            },
            GenesisDoc {
                ca_pub: "Y2F".into(),
                ..doc()
            },
            GenesisDoc {
                token_pub: "dG9rZW5".into(),
                ..doc()
            },
            GenesisDoc {
                reg_pub: "cmVo".into(),
                ..doc()
            },
        ] {
            assert_ne!(changed.hash().unwrap(), base, "{changed:?}");
        }
    }

    #[test]
    fn invalid_or_non_canonical_docs_are_rejected() {
        let json = String::from_utf8(doc().canonical_json().unwrap()).unwrap();
        for bad in [
            json.replace(',', ", "),
            json.replace(r#""v":3"#, r#""v":2"#),
            json.replace(r#""series":"a","#, ""),
            json.replace(r#""series":"a""#, r#""series":"""#),
            json.replace(r#""series":"a""#, r#""series":"A""#),
            json.replace(r#""series":"a""#, r#""series":"a-b""#),
            json.replace(r#""series":"a""#, r#""series":"a23456789""#),
            json.replace(r#","v":3"#, r#","v":3,"x":1"#),
            json.replace(r#""ca_pub":"Y2E""#, r#""ca_pub":"Y2E=""#),
            json.replace("kbs-v0.1.0", "v0.1.0"),
            format!(r#"{{"v":3,{}"#, &json[1..]),
            "a".repeat(MAX_DOC_LEN + 1),
        ] {
            assert!(
                GenesisDoc::from_canonical_json(bad.as_bytes()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn pins_parse_strictly() {
        let hash = doc().hash().unwrap();
        assert_eq!(parse_pin(&hex::encode(hash)).unwrap(), hash);
        for bad in [
            String::new(),
            hex::encode(hash).to_uppercase(),
            hex::encode(&hash[..32]),
            format!("{} ", hex::encode(hash)),
        ] {
            assert!(parse_pin(&bad).is_err(), "{bad}");
        }
    }
}
