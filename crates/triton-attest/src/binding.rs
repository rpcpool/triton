//! The RA-TLS binding doc and the REPORT_DATA values that commit to it.
//! The canonical form is RFC 8785 JSON. Every value is restricted to characters that JSON
//! never escapes, so sorted keys with no whitespace give the same bytes as RFC 8785.

use serde::Deserialize;
use sha2::{Digest as _, Sha256, Sha512};
use x509_cert::der::{Decode as _, Encode as _};

use crate::allowlist::check_release_tag;
use crate::{Error, Result};

/// Domain separator hashed before the canonical binding doc.
pub const DOMAIN: &[u8] = b"triton-kbs/v1";
/// Domain separator hashed before the evidence nonce and binding hash.
pub const EVIDENCE_DOMAIN: &[u8] = b"triton-kbs/v1 evidence";

/// `{v:1, tls_spki_sha256, hpke_pub, token_pub, reg_pub, ca_pub, release, host_data:0,
/// state_version, ca_epoch}`. Public keys are base64url without padding; this crate does not
/// interpret them. `state_version` and `ca_epoch` come from the sealed state, so a client can
/// require that they never go down.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingDoc {
    pub v: u32,
    pub tls_spki_sha256: String,
    pub hpke_pub: String,
    pub token_pub: String,
    pub reg_pub: String,
    pub ca_pub: String,
    pub release: String,
    pub host_data: u32,
    pub state_version: u64,
    pub ca_epoch: u32,
}

impl BindingDoc {
    /// Checks every field against the format. Values that pass need no JSON escaping.
    pub fn validate(&self) -> Result<()> {
        if self.v != 1 {
            return Err(Error::Binding(format!("unknown version {}", self.v)));
        }
        if self.host_data != 0 {
            return Err(Error::Binding("host_data must be 0".into()));
        }
        let hex_ok = self.tls_spki_sha256.len() == 64
            && self
                .tls_spki_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !hex_ok {
            return Err(Error::Binding(
                "tls_spki_sha256 must be 64 lowercase hex characters".into(),
            ));
        }
        for (name, value) in [
            ("hpke_pub", &self.hpke_pub),
            ("token_pub", &self.token_pub),
            ("reg_pub", &self.reg_pub),
            ("ca_pub", &self.ca_pub),
        ] {
            let ok = !value.is_empty()
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            if !ok {
                return Err(Error::Binding(format!("{name} must be unpadded base64url")));
            }
        }
        check_release_tag(&self.release).map_err(|e| Error::Binding(e.to_string()))
    }

    /// The RFC 8785 canonical JSON bytes. Fails if the doc does not validate.
    pub fn canonical_json(&self) -> Result<Vec<u8>> {
        self.validate()?;
        // Keys in byte order; values are validated above, so none needs escaping.
        let json = format!(
            r#"{{"ca_epoch":{},"ca_pub":"{}","host_data":{},"hpke_pub":"{}","reg_pub":"{}","release":"{}","state_version":{},"tls_spki_sha256":"{}","token_pub":"{}","v":{}}}"#,
            self.ca_epoch,
            self.ca_pub,
            self.host_data,
            self.hpke_pub,
            self.reg_pub,
            self.release,
            self.state_version,
            self.tls_spki_sha256,
            self.token_pub,
            self.v,
        );
        Ok(json.into_bytes())
    }

    /// Parses a doc and requires the input to be exactly its canonical form.
    pub fn from_canonical_json(json: &[u8]) -> Result<Self> {
        let doc: Self = serde_json::from_slice(json).map_err(|e| Error::Binding(e.to_string()))?;
        if doc.canonical_json()? != json {
            return Err(Error::Binding("input is not in canonical form".into()));
        }
        Ok(doc)
    }

    /// `SHA-512("triton-kbs/v1" || canonical JSON)`: the REPORT_DATA in the RA-TLS leaf.
    pub fn report_data(&self) -> Result<[u8; 64]> {
        let mut h = Sha512::new_with_prefix(DOMAIN);
        h.update(self.canonical_json()?);
        Ok(h.finalize().into())
    }

    /// Checks that `tls_spki_sha256` names the key in this DER leaf certificate.
    pub fn check_tls_certificate(&self, leaf_der: &[u8]) -> Result<()> {
        if hex::encode(spki_sha256(leaf_der)?) != self.tls_spki_sha256 {
            return Err(Error::Binding(
                "tls_spki_sha256 does not match the TLS server key".into(),
            ));
        }
        Ok(())
    }
}

/// `SHA-512("triton-kbs/v1 evidence" || nonce || binding hash)`: the REPORT_DATA from the
/// evidence endpoint.
pub fn evidence_report_data(nonce: &[u8; 32], binding_report_data: &[u8; 64]) -> [u8; 64] {
    let mut h = Sha512::new_with_prefix(EVIDENCE_DOMAIN);
    h.update(nonce);
    h.update(binding_report_data);
    h.finalize().into()
}

/// SHA-256 of the DER SubjectPublicKeyInfo of a DER certificate.
pub fn spki_sha256(cert_der: &[u8]) -> Result<[u8; 32]> {
    let cert = x509_cert::Certificate::from_der(cert_der)
        .map_err(|e| Error::Binding(format!("certificate: {e}")))?;
    let spki = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| Error::Binding(format!("SPKI: {e}")))?;
    Ok(Sha256::digest(spki).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MILAN_VCEK: &[u8] = include_bytes!("../tests/data/vcek_milan.der");

    fn doc() -> BindingDoc {
        BindingDoc {
            v: 1,
            tls_spki_sha256: "ab".repeat(32),
            hpke_pub: "aHBrZQ".into(),
            token_pub: "dG9rZW4".into(),
            reg_pub: "cmVn".into(),
            ca_pub: "Y2E-_w".into(),
            release: "kbs-v0.1.0".into(),
            host_data: 0,
            state_version: 7,
            ca_epoch: 2,
        }
    }

    #[test]
    fn canonical_json_is_sorted_and_compact() {
        let json = String::from_utf8(doc().canonical_json().unwrap()).unwrap();
        assert_eq!(
            json,
            concat!(
                r#"{"ca_epoch":2,"ca_pub":"Y2E-_w","host_data":0,"hpke_pub":"aHBrZQ","reg_pub":"cmVn","#,
                r#""release":"kbs-v0.1.0","state_version":7,"tls_spki_sha256":"abababababababababababababababababababababababababababababababab","#,
                r#""token_pub":"dG9rZW4","v":1}"#
            )
        );
        assert_eq!(
            BindingDoc::from_canonical_json(json.as_bytes()).unwrap(),
            doc()
        );
    }

    #[test]
    fn canonical_json_matches_sorted_map() {
        // Keys are ASCII, so byte order equals the RFC 8785 UTF-16 order.
        let d = doc();
        let map: std::collections::BTreeMap<&str, serde_json::Value> = [
            ("v", d.v.into()),
            ("tls_spki_sha256", d.tls_spki_sha256.clone().into()),
            ("hpke_pub", d.hpke_pub.clone().into()),
            ("token_pub", d.token_pub.clone().into()),
            ("reg_pub", d.reg_pub.clone().into()),
            ("ca_pub", d.ca_pub.clone().into()),
            ("release", d.release.clone().into()),
            ("host_data", d.host_data.into()),
            ("state_version", d.state_version.into()),
            ("ca_epoch", d.ca_epoch.into()),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            d.canonical_json().unwrap(),
            serde_json::to_vec(&map).unwrap()
        );
    }

    #[test]
    fn report_data_is_domain_separated_sha512() {
        let d = doc();
        let mut h = Sha512::new();
        h.update(b"triton-kbs/v1");
        h.update(d.canonical_json().unwrap());
        let expected: [u8; 64] = h.finalize().into();
        assert_eq!(d.report_data().unwrap(), expected);
        for other in [
            BindingDoc {
                release: "kbs-v0.1.1".into(),
                ..d.clone()
            },
            BindingDoc {
                state_version: 8,
                ..d.clone()
            },
            BindingDoc {
                ca_epoch: 3,
                ..d.clone()
            },
        ] {
            assert_ne!(other.report_data().unwrap(), expected, "{other:?}");
        }
    }

    #[test]
    fn evidence_report_data_covers_the_nonce() {
        let binding = doc().report_data().unwrap();
        let a = evidence_report_data(&[1; 32], &binding);
        assert_ne!(a, evidence_report_data(&[2; 32], &binding));
        let mut h = Sha512::new();
        h.update(b"triton-kbs/v1 evidence");
        h.update([1u8; 32]);
        h.update(binding);
        assert_eq!(a, <[u8; 64]>::from(h.finalize()));
        // The prefix separates it from a plain hash of the same bytes.
        let mut plain = Sha512::new();
        plain.update([1u8; 32]);
        plain.update(binding);
        assert_ne!(a, <[u8; 64]>::from(plain.finalize()));
    }

    #[test]
    fn non_canonical_or_invalid_docs_are_rejected() {
        let canonical = doc().canonical_json().unwrap();
        let spaced = String::from_utf8(canonical.clone())
            .unwrap()
            .replace(",", ", ");
        assert!(BindingDoc::from_canonical_json(spaced.as_bytes()).is_err());
        let bad = [
            BindingDoc { v: 2, ..doc() },
            BindingDoc {
                host_data: 1,
                ..doc()
            },
            BindingDoc {
                tls_spki_sha256: "AB".repeat(32),
                ..doc()
            },
            BindingDoc {
                hpke_pub: "a+b/".into(),
                ..doc()
            },
            BindingDoc {
                ca_pub: "x\"".into(),
                ..doc()
            },
            BindingDoc {
                release: "v0.1.0".into(),
                ..doc()
            },
        ];
        for d in bad {
            assert!(d.canonical_json().is_err(), "{d:?}");
        }
    }

    #[test]
    fn spki_hash_matches_openssl() {
        // openssl x509 -inform der -in vcek_milan.der -pubkey -noout | openssl pkey -pubin -outform der | sha256sum
        let expected = "dbe2632257a1107452599de674e7061eb4967d1859bb7c967813698eb7cec3e1";
        assert_eq!(hex::encode(spki_sha256(MILAN_VCEK).unwrap()), expected);
        let d = BindingDoc {
            tls_spki_sha256: expected.into(),
            ..doc()
        };
        d.check_tls_certificate(MILAN_VCEK).unwrap();
        assert!(doc().check_tls_certificate(MILAN_VCEK).is_err());
    }
}
