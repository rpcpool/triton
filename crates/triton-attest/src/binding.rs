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
/// require that they never go down. `generation` counts handoffs and `chain_head` is 128 hex:
/// the genesis hash at generation 0, then the hash of the latest handoff record. `grants` counts
/// the handoff grants that this instance and its predecessors gave; it is 0 until a grant.
/// `handoff_authority` is 128 hex: the hash of the authority descriptor of the build that serves.
/// It equals the genesis doc's value at generation 0 and may differ after a handoff.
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
    pub generation: u64,
    pub chain_head: String,
    pub grants: u64,
    pub handoff_authority: String,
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
            ("chain_head", &self.chain_head),
            ("handoff_authority", &self.handoff_authority),
        ] {
            let ok = value.len() == 128
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            if !ok {
                return Err(Error::Binding(format!(
                    "{name} must be 128 lowercase hex characters"
                )));
            }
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
            r#"{{"ca_epoch":{},"ca_pub":"{}","chain_head":"{}","generation":{},"grants":{},"handoff_authority":"{}","host_data":{},"hpke_pub":"{}","reg_pub":"{}","release":"{}","state_version":{},"tls_spki_sha256":"{}","token_pub":"{}","v":{}}}"#,
            self.ca_epoch,
            self.ca_pub,
            self.chain_head,
            self.generation,
            self.grants,
            self.handoff_authority,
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

    /// Checks the chain start: at generation 0 `chain_head` is the genesis hash. A later
    /// generation names a handoff record, which the caller verifies through the chain.
    pub fn check_chain_start(&self, genesis_hash: &[u8; 64]) -> Result<()> {
        if self.generation == 0 && self.chain_head != hex::encode(genesis_hash) {
            return Err(Error::Binding(
                "chain_head at generation 0 is not the genesis hash".into(),
            ));
        }
        Ok(())
    }

    /// Checks the authority start: at generation 0 `handoff_authority` is the genesis doc's
    /// value. A later generation may name the authority of a successor build.
    pub fn check_authority_start(&self, genesis_authority: &str) -> Result<()> {
        if self.generation == 0 && self.handoff_authority != genesis_authority {
            return Err(Error::Binding(
                "handoff_authority at generation 0 is not the genesis handoff_authority".into(),
            ));
        }
        Ok(())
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
            generation: 0,
            chain_head: "cd".repeat(64),
            grants: 0,
            handoff_authority: "a7".repeat(64),
        }
    }

    #[test]
    fn canonical_json_is_sorted_and_compact() {
        let json = String::from_utf8(doc().canonical_json().unwrap()).unwrap();
        assert_eq!(
            json,
            concat!(
                r#"{"ca_epoch":2,"ca_pub":"Y2E-_w","chain_head":""#,
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
                "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
                r#"","generation":0,"grants":0,"handoff_authority":""#,
                "a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7",
                "a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7",
                r#"","host_data":0,"hpke_pub":"aHBrZQ","reg_pub":"cmVn","#,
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
            ("generation", d.generation.into()),
            ("chain_head", d.chain_head.clone().into()),
            ("grants", d.grants.into()),
            ("handoff_authority", d.handoff_authority.clone().into()),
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
            BindingDoc {
                generation: 1,
                ..d.clone()
            },
            BindingDoc {
                chain_head: "ce".repeat(64),
                ..d.clone()
            },
            BindingDoc {
                grants: 1,
                ..d.clone()
            },
            BindingDoc {
                handoff_authority: "a8".repeat(64),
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
            BindingDoc {
                chain_head: "cd".repeat(63),
                ..doc()
            },
            BindingDoc {
                chain_head: "CD".repeat(64),
                ..doc()
            },
            BindingDoc {
                handoff_authority: "a7".repeat(63),
                ..doc()
            },
            BindingDoc {
                handoff_authority: "A7".repeat(64),
                ..doc()
            },
        ];
        for d in bad {
            assert!(d.canonical_json().is_err(), "{d:?}");
        }
    }

    #[test]
    fn report_data_known_answer() {
        // printf 'triton-kbs/v1%s' "$json" | sha512sum, for the JSON in the test above.
        assert_eq!(
            hex::encode(doc().report_data().unwrap()),
            "443ad401c855ab2b64e932d2443d48cfff9a423d57259e6f72ae8f14677fb9305adadee0cdbd1ec3cfb551a26dc978b62e3a8f9166c65d21839feee6e7e4033b"
        );
    }

    #[test]
    fn docs_without_the_handoff_fields_are_rejected() {
        let json = String::from_utf8(doc().canonical_json().unwrap()).unwrap();
        let head = format!(r#""chain_head":"{}","#, "cd".repeat(64));
        for missing in [
            json.replace(&head, ""),
            json.replace(r#""generation":0,"#, ""),
            json.replace(r#""grants":0,"#, ""),
            json.replace(
                &format!(r#""handoff_authority":"{}","#, "a7".repeat(64)),
                "",
            ),
        ] {
            assert_ne!(missing, json);
            assert!(BindingDoc::from_canonical_json(missing.as_bytes()).is_err());
        }
    }

    #[test]
    fn a_later_generation_parses_and_only_generation_0_pins_the_chain_head() {
        let genesis = [0xcd; 64];
        doc().check_chain_start(&genesis).unwrap();
        assert!(doc().check_chain_start(&[0xce; 64]).is_err());
        // A handoff raises the generation and names a record this build cannot check yet.
        let later = BindingDoc {
            generation: u64::MAX,
            chain_head: "ef".repeat(64),
            grants: u64::MAX,
            ..doc()
        };
        let json = later.canonical_json().unwrap();
        assert_eq!(BindingDoc::from_canonical_json(&json).unwrap(), later);
        later.check_chain_start(&genesis).unwrap();
    }

    #[test]
    fn only_generation_0_pins_the_handoff_authority() {
        let genesis = "a7".repeat(64);
        let other = "b8".repeat(64);
        doc().check_authority_start(&genesis).unwrap();
        // Generation 0 is the genesis build, so another authority is a mismatch.
        let forged = BindingDoc {
            handoff_authority: other.clone(),
            ..doc()
        };
        assert!(forged.check_authority_start(&genesis).is_err());
        // A successor build may compile another authority list.
        let rotated = BindingDoc {
            generation: 1,
            chain_head: "ef".repeat(64),
            ..forged
        };
        let json = rotated.canonical_json().unwrap();
        assert_eq!(BindingDoc::from_canonical_json(&json).unwrap(), rotated);
        rotated.check_authority_start(&genesis).unwrap();
        let same = BindingDoc {
            generation: 1,
            ..doc()
        };
        same.check_authority_start(&genesis).unwrap();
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
