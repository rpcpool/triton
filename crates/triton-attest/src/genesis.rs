//! The genesis record: the start of a KBS series, bound to an SNP report. The genesis doc
//! names the series label and the TMK-derived public keys. REPORT_DATA is SHA-512 of its canonical
//! JSON with a domain prefix, and that hash is the value clients pin. The record adds the raw report and, when the
//! host supplies one, the VCEK.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::ecdsa::signature::Verifier as _;
use p384::ecdsa::{DerSignature, VerifyingKey};
use p384::pkcs8::DecodePublicKey as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha512};
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::{Decode as _, Encode as _, Reader as _, SliceReader};

use crate::allowlist::check_release_tag;
use crate::binding::BindingDoc;
use crate::ratls::verify_leaf;
use crate::report::{REPORT_LEN, Report};
use crate::roots::{Product, Roots};
use crate::verify::{Expectations, Verified, verify_with_roots};
use crate::{Error, Result};

/// The format version of the doc and of the record.
pub const VERSION: u32 = 2;
/// The largest record a parser accepts.
pub const MAX_RECORD_LEN: usize = 16 * 1024;
/// The largest DER VCEK a record may carry.
pub const MAX_VCEK_LEN: usize = 4 * 1024;
/// The largest canonical doc.
pub const MAX_DOC_LEN: usize = 2 * 1024;
/// The largest base64url public key in the doc.
const MAX_KEY_LEN: usize = 256;
/// Domain separator hashed before the canonical genesis doc.
pub const DOMAIN: &[u8] = b"triton-kbs/v1 genesis";
/// `ecdsa-with-SHA384`, the only signature the KBS CA makes.
const ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");

/// `{v:2, genesis_id, release, series, ca_epoch:0, ca_pub, token_pub, reg_pub, handoff_authority}`.
/// Public keys are unpadded base64url of DER SubjectPublicKeyInfo, each a P-384 key. The doc
/// holds no time: the VM has no trusted clock. The MEASUREMENT and TCB come from the report,
/// not from the doc.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisDoc {
    pub v: u32,
    /// 32 lowercase hex characters, derived from TMK.
    pub genesis_id: String,
    /// The release that ran genesis.
    pub release: String,
    /// The label of the series that this genesis starts. See [`crate::series`].
    pub series: String,
    pub ca_epoch: u32,
    pub ca_pub: String,
    pub token_pub: String,
    pub reg_pub: String,
    /// 128 lowercase hex characters: the hash of the [`crate::authority::Descriptor`] of the
    /// build that ran genesis. It names who may authorise a successor build for this identity.
    pub handoff_authority: String,
}

impl GenesisDoc {
    /// Checks every field against the format. Values that pass need no JSON escaping.
    pub fn validate(&self) -> Result<()> {
        let bad = |m: String| Err(Error::Genesis(m));
        if self.v != VERSION {
            return bad(format!("unknown version {}", self.v));
        }
        if self.ca_epoch != 0 {
            return bad("ca_epoch must be 0".into());
        }
        if self.genesis_id.len() != 32 || !is_lower_hex(&self.genesis_id) {
            return bad("genesis_id must be 32 lowercase hex characters".into());
        }
        if self.handoff_authority.len() != 128 || !is_lower_hex(&self.handoff_authority) {
            return bad("handoff_authority must be 128 lowercase hex characters".into());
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
            r#"{{"ca_epoch":{},"ca_pub":"{}","genesis_id":"{}","handoff_authority":"{}","reg_pub":"{}","release":"{}","series":"{}","token_pub":"{}","v":{}}}"#,
            self.ca_epoch,
            self.ca_pub,
            self.genesis_id,
            self.handoff_authority,
            self.reg_pub,
            self.release,
            self.series,
            self.token_pub,
            self.v,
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

    /// `SHA-512("triton-kbs/v1 genesis" || canonical JSON)`: the REPORT_DATA of the genesis
    /// report and the pinned value.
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

/// The JSON form of a record: `{doc, report, v, vcek?}`. `report` and `vcek` are unpadded base64url.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordJson {
    doc: String,
    report: String,
    v: u32,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    vcek: Option<String>,
}

/// An optional field that, when present, must be a string and never `null`.
fn present_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

/// The genesis doc with the raw report whose REPORT_DATA is the doc hash. The DER VCEK comes
/// from the host's certificate table when it has one; otherwise a verifier fetches it from AMD KDS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisRecord {
    pub doc: GenesisDoc,
    pub report: Vec<u8>,
    pub vcek: Option<Vec<u8>>,
}

impl GenesisRecord {
    /// The record JSON, with sorted keys and no whitespace.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        let doc = String::from_utf8(self.doc.canonical_json()?)
            .map_err(|e| Error::Genesis(e.to_string()))?;
        let out = serde_json::to_vec(&RecordJson {
            doc,
            report: URL_SAFE_NO_PAD.encode(&self.report),
            v: VERSION,
            vcek: self.vcek.as_ref().map(|v| URL_SAFE_NO_PAD.encode(v)),
        })
        .map_err(|e| Error::Genesis(e.to_string()))?;
        Ok(out)
    }

    /// Parses a record strictly: bounded size, no unknown or repeated fields, a canonical doc,
    /// a report of the SNP length and a bounded VCEK.
    pub fn from_json(json: &[u8]) -> Result<Self> {
        let bad = |m: &str| Error::Genesis(m.into());
        if json.len() > MAX_RECORD_LEN {
            return Err(bad("the record is too long"));
        }
        let raw: RecordJson =
            serde_json::from_slice(json).map_err(|e| Error::Genesis(e.to_string()))?;
        if raw.v != VERSION {
            return Err(Error::Genesis(format!("unknown record version {}", raw.v)));
        }
        let doc = GenesisDoc::from_canonical_json(raw.doc.as_bytes())?;
        let report = URL_SAFE_NO_PAD
            .decode(&raw.report)
            .map_err(|_| bad("report is not unpadded base64url"))?;
        if report.len() != REPORT_LEN {
            return Err(bad("report has the wrong length"));
        }
        let vcek = match raw.vcek {
            Some(v) => {
                let vcek = URL_SAFE_NO_PAD
                    .decode(v)
                    .map_err(|_| bad("vcek is not unpadded base64url"))?;
                if vcek.is_empty() || vcek.len() > MAX_VCEK_LEN {
                    return Err(bad("vcek length out of range"));
                }
                Some(vcek)
            }
            None => None,
        };
        Ok(Self { doc, report, vcek })
    }

    /// The pinned value: the doc hash.
    pub fn hash(&self) -> Result<[u8; 64]> {
        self.doc.hash()
    }

    /// Verifies the report against `roots` and `expect` with REPORT_DATA = the doc hash, and
    /// that the doc names the release the allowlist assigns to the MEASUREMENT.
    /// `expect.report_data` is ignored.
    /// The record must carry a VCEK; see [`GenesisRecord::verify_with_vcek`] otherwise.
    pub fn verify(&self, expect: &Expectations<'_>, roots: &Roots) -> Result<Verified> {
        let vcek = self.vcek.as_deref().ok_or_else(|| {
            Error::Genesis("the record carries no VCEK; fetch it from AMD KDS".into())
        })?;
        self.verify_with_vcek(vcek, expect, roots)
    }

    /// [`GenesisRecord::verify`] with a VCEK from elsewhere, such as AMD KDS. The VCEK still
    /// has to chain to `roots` and match the report's chip ID and TCB.
    pub fn verify_with_vcek(
        &self,
        vcek: &[u8],
        expect: &Expectations<'_>,
        roots: &Roots,
    ) -> Result<Verified> {
        let expect = Expectations {
            report_data: self.hash()?,
            ..expect.clone()
        };
        let verified = verify_with_roots(&self.report, vcek, &expect, roots)?;
        if self.doc.release != verified.release {
            return Err(Error::Genesis(format!(
                "release {} is not the allowlisted release {}",
                self.doc.release, verified.release
            )));
        }
        Ok(verified)
    }
}

/// The AMD KDS URLs that may serve the VCEK for a raw report, one per product that matches the
/// report's TCB layout. KDS answers 404 for the wrong product.
pub fn kds_vcek_urls(report: &[u8]) -> Result<Vec<String>> {
    let report = Report::from_bytes(report)?;
    let tcb = report.reported_tcb()?;
    let mut urls = Vec::new();
    for product in Product::ALL {
        if product.has_fmc() != report.turin_tcb_layout() {
            continue;
        }
        // Turin keys the VCEK by the first 8 bytes of CHIP_ID.
        let chip = match product {
            Product::Turin => &report.chip_id()[..8],
            _ => &report.chip_id()[..],
        };
        let mut url = format!(
            "{KDS}/vcek/v1/{product}/{}?blSPL={:02}&teeSPL={:02}&snpSPL={:02}&ucodeSPL={:02}",
            hex::encode(chip),
            tcb.bootloader,
            tcb.tee,
            tcb.snp,
            tcb.microcode
        );
        if let Some(fmc) = tcb.fmc {
            url.push_str(&format!("&fmcSPL={fmc:02}"));
        }
        urls.push(url);
    }
    Ok(urls)
}

/// The AMD Key Distribution Service.
pub const KDS: &str = "https://kdsintf.amd.com";

/// Verifies a live RA-TLS leaf as [`verify_leaf`] does, then requires the genesis identity:
/// the CA key in `doc` signed the leaf, and the binding doc names the genesis keys. At
/// generation 0 it also names the genesis hash and the genesis handoff authority. Every key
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
        ("hpke_pub", &binding.hpke_pub),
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
    binding.check_chain_start(&doc.hash()?)?;
    binding.check_authority_start(&doc.handoff_authority)?;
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
            v: 2,
            genesis_id: "0f".repeat(16),
            release: "kbs-v0.1.0".into(),
            series: "a".into(),
            ca_epoch: 0,
            ca_pub: "Y2E".into(),
            token_pub: "dG9rZW4".into(),
            reg_pub: "cmVn".into(),
            handoff_authority: "a7".repeat(64),
        }
    }

    #[test]
    fn canonical_json_is_sorted_and_round_trips() {
        let json = doc().canonical_json().unwrap();
        assert_eq!(
            String::from_utf8(json.clone()).unwrap(),
            concat!(
                r#"{"ca_epoch":0,"ca_pub":"Y2E","genesis_id":"0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f","#,
                r#""handoff_authority":""#,
                "a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7",
                "a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7",
                r#"","reg_pub":"cmVn","release":"kbs-v0.1.0","series":"a","token_pub":"dG9rZW4","v":2}"#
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
                genesis_id: "0e".repeat(16),
                ..doc()
            },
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
            GenesisDoc {
                handoff_authority: "a8".repeat(64),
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
            json.replace(r#""v":2"#, r#""v":1"#),
            json.replace(r#""v":2"#, r#""v":3"#),
            json.replace(r#""series":"a","#, ""),
            json.replace(r#""series":"a""#, r#""series":"""#),
            json.replace(r#""series":"a""#, r#""series":"A""#),
            json.replace(r#""series":"a""#, r#""series":"a-b""#),
            json.replace(r#""series":"a""#, r#""series":"a23456789""#),
            json.replace(r#""ca_epoch":0"#, r#""ca_epoch":1"#),
            json.replace(r#","v":2"#, r#","v":2,"x":1"#),
            json.replace(r#""ca_pub":"Y2E""#, r#""ca_pub":"Y2E=""#),
            json.replace("kbs-v0.1.0", "v0.1.0"),
            json.replace("0f0f", "0F0F"),
            json.replace("a7a7", "A7A7"),
            json.replace(
                &format!(r#""handoff_authority":"{}","#, "a7".repeat(64)),
                "",
            ),
            json.replace(&"a7".repeat(64), &"a7".repeat(63)),
            format!(r#"{{"ca_epoch":0,{}"#, &json[1..]),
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
