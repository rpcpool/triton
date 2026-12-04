//! RA-TLS evidence: the CMW (RFC 9999) in the KBS leaf certificate, and the checks a client
//! runs on the leaf and on the evidence endpoint. The CMW is a JSON collection of records.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::{Map, Value};
use x509_cert::der::Decode as _;
use x509_cert::der::asn1::{ObjectIdentifier, Utf8StringRef};

use crate::binding::{BindingDoc, evidence_report_data};
use crate::roots::Roots;
use crate::verify::{Expectations, Verified, verify_with_roots};
use crate::{Error, Result};

/// `id-pe-cmw`, RFC 9999 section 4.4.
pub const OID_CMW: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.35");
/// The `__cmwc_t` of the collection.
pub const COLLECTION_TYPE: &str = "tag:ontriton.io,2026:triton-kbs/ra-tls/v1";
/// Media type of a raw 1184-byte SNP ATTESTATION_REPORT.
pub const MEDIA_SNP_REPORT: &str = "application/vnd.triton.sev-snp-report";
/// Media type of a DER certificate (RFC 2585).
pub const MEDIA_CERT: &str = "application/pkix-cert";
/// Media type of the canonical binding doc.
pub const MEDIA_BINDING: &str = "application/vnd.triton.kbs-binding+json";

/// The evidence in an RA-TLS leaf. ASK and ARK are informational; verifiers use pinned roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaTlsEvidence {
    pub report: Vec<u8>,
    pub vcek: Vec<u8>,
    pub ask: Option<Vec<u8>>,
    pub ark: Option<Vec<u8>>,
    /// The canonical binding doc bytes.
    pub binding: Vec<u8>,
}

impl RaTlsEvidence {
    /// The CMW JSON collection. Keys are sorted, so the output is deterministic.
    pub fn to_cmw_json(&self) -> String {
        let rec = |t: &str, v: &[u8]| Value::from(vec![t.into(), URL_SAFE_NO_PAD.encode(v)]);
        let mut map = Map::new();
        map.insert("__cmwc_t".into(), COLLECTION_TYPE.into());
        map.insert("binding".into(), rec(MEDIA_BINDING, &self.binding));
        map.insert("report".into(), rec(MEDIA_SNP_REPORT, &self.report));
        map.insert("vcek".into(), rec(MEDIA_CERT, &self.vcek));
        if let Some(ask) = &self.ask {
            map.insert("ask".into(), rec(MEDIA_CERT, ask));
        }
        if let Some(ark) = &self.ark {
            map.insert("ark".into(), rec(MEDIA_CERT, ark));
        }
        Value::Object(map).to_string()
    }

    /// Parses a CMW collection. Unknown or repeated labels, types or record shapes are errors.
    pub fn from_cmw_json(json: &str) -> Result<Self> {
        let cmw = |m: String| Error::Cmw(m);
        let map = serde_json::from_str::<UniqueObject>(json)
            .map_err(|e| cmw(e.to_string()))?
            .0;
        for key in map.keys() {
            if !["__cmwc_t", "binding", "report", "vcek", "ask", "ark"].contains(&key.as_str()) {
                return Err(cmw(format!("unknown label {key:?}")));
            }
        }
        if map.get("__cmwc_t").and_then(Value::as_str) != Some(COLLECTION_TYPE) {
            return Err(cmw("collection type is not triton-kbs RA-TLS v1".into()));
        }
        let record = |label: &str, media: &str| -> Result<Option<Vec<u8>>> {
            let Some(value) = map.get(label) else {
                return Ok(None);
            };
            let items = value
                .as_array()
                .filter(|a| a.len() == 2)
                .ok_or_else(|| cmw(format!("{label} is not a [type, value] record")))?;
            if items[0].as_str() != Some(media) {
                return Err(cmw(format!("{label} media type is not {media}")));
            }
            let data = items[1]
                .as_str()
                .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
                .ok_or_else(|| cmw(format!("{label} value is not unpadded base64url")))?;
            Ok(Some(data))
        };
        let required = |label: &str, media: &str| {
            record(label, media)?.ok_or_else(|| cmw(format!("missing {label}")))
        };
        Ok(Self {
            report: required("report", MEDIA_SNP_REPORT)?,
            vcek: required("vcek", MEDIA_CERT)?,
            binding: required("binding", MEDIA_BINDING)?,
            ask: record("ask", MEDIA_CERT)?,
            ark: record("ark", MEDIA_CERT)?,
        })
    }

    /// Reads the single CMW extension of a DER certificate.
    pub fn from_certificate(cert_der: &[u8]) -> Result<Self> {
        let cert = x509_cert::Certificate::from_der(cert_der)
            .map_err(|e| Error::Cmw(format!("certificate: {e}")))?;
        let mut found = cert
            .tbs_certificate()
            .extensions()
            .into_iter()
            .flatten()
            .filter(|e| e.extn_id == OID_CMW);
        let ext = found
            .next()
            .ok_or_else(|| Error::Cmw("certificate has no CMW extension".into()))?;
        if found.next().is_some() {
            return Err(Error::Cmw(
                "certificate has more than one CMW extension".into(),
            ));
        }
        // CMW ::= CHOICE { json UTF8String, cbor OCTET STRING }. Only JSON is produced.
        let json = Utf8StringRef::from_der(ext.extn_value.as_bytes())
            .map_err(|e| Error::Cmw(format!("CMW is not a JSON UTF8String: {e}")))?;
        Self::from_cmw_json(json.as_str())
    }
}

/// A JSON object that rejects a repeated key. `serde_json::Value` keeps the last one silently.
struct UniqueObject(Map<String, Value>);

impl<'de> Deserialize<'de> for UniqueObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor;
        impl<'de> Visitor<'de> for ObjectVisitor {
            type Value = UniqueObject;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<UniqueObject, A::Error> {
                let mut map = Map::new();
                while let Some((key, value)) = access.next_entry::<String, Value>()? {
                    if map.contains_key(&key) {
                        return Err(serde::de::Error::custom(format!("repeated label {key:?}")));
                    }
                    map.insert(key, value);
                }
                Ok(UniqueObject(map))
            }
        }
        deserializer.deserialize_map(ObjectVisitor)
    }
}

/// Verifies an RA-TLS leaf: its CMW report against `roots` and `expect`, REPORT_DATA against
/// the binding doc, the binding doc against the leaf key and the allowlisted release.
/// `expect.report_data` is ignored.
pub fn verify_leaf(
    leaf_der: &[u8],
    expect: &Expectations<'_>,
    roots: &Roots,
) -> Result<(Verified, BindingDoc)> {
    let evidence = RaTlsEvidence::from_certificate(leaf_der)?;
    let binding = BindingDoc::from_canonical_json(&evidence.binding)?;
    binding.check_tls_certificate(leaf_der)?;
    let expect = Expectations {
        report_data: binding.report_data()?,
        ..expect.clone()
    };
    let verified = verify_with_roots(&evidence.report, &evidence.vcek, &expect, roots)?;
    check_release(&binding, &verified)?;
    Ok((verified, binding))
}

/// Verifies an evidence endpoint answer for `nonce`, from the TLS session whose leaf is
/// `leaf_der`. `expect.report_data` is ignored.
pub fn verify_evidence(
    report: &[u8],
    vcek_der: &[u8],
    binding_json: &[u8],
    nonce: &[u8; 32],
    leaf_der: &[u8],
    expect: &Expectations<'_>,
    roots: &Roots,
) -> Result<(Verified, BindingDoc)> {
    let binding = BindingDoc::from_canonical_json(binding_json)?;
    binding.check_tls_certificate(leaf_der)?;
    let expect = Expectations {
        report_data: evidence_report_data(nonce, &binding.report_data()?),
        ..expect.clone()
    };
    let verified = verify_with_roots(report, vcek_der, &expect, roots)?;
    check_release(&binding, &verified)?;
    Ok((verified, binding))
}

/// Checks that the leaf's subjectAltName names `host`: an IP address entry for an IP literal,
/// otherwise a DNS entry equal to `host` without case or a trailing dot. Wildcards never match.
pub fn check_server_name(leaf_der: &[u8], host: &str) -> Result<()> {
    use std::net::IpAddr;
    use x509_cert::ext::pkix::SubjectAltName;
    use x509_cert::ext::pkix::name::GeneralName;

    let mismatch = || Error::ServerName(host.to_owned());
    let cert = x509_cert::Certificate::from_der(leaf_der).map_err(|e| Error::Cmw(e.to_string()))?;
    let (_, san) = cert
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .map_err(|e| Error::Cmw(format!("subjectAltName: {e}")))?
        .ok_or_else(mismatch)?;
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let ip: Option<IpAddr> = bare.parse().ok();
    let dns = host.strip_suffix('.').unwrap_or(host);
    let found = san.0.iter().any(|name| match (name, ip) {
        (GeneralName::IpAddress(octets), Some(ip)) => {
            let want = match ip {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            octets.as_bytes() == want.as_slice()
        }
        (GeneralName::DnsName(name), None) => {
            !dns.is_empty()
                && !name.as_str().contains('*')
                && name.as_str().eq_ignore_ascii_case(dns)
        }
        _ => false,
    });
    if found { Ok(()) } else { Err(mismatch()) }
}

/// The binding doc must name the release that the allowlist assigns to the MEASUREMENT.
fn check_release(binding: &BindingDoc, verified: &Verified) -> Result<()> {
    if binding.release != verified.release {
        return Err(Error::Binding(format!(
            "release {} is not the allowlisted release {}",
            binding.release, verified.release
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> RaTlsEvidence {
        RaTlsEvidence {
            report: vec![1, 2, 3],
            vcek: vec![4, 5],
            ask: None,
            ark: Some(vec![6]),
            binding: br#"{"v":1}"#.to_vec(),
        }
    }

    #[test]
    fn cmw_round_trips() {
        let json = sample().to_cmw_json();
        assert!(json.starts_with(r#"{"__cmwc_t":"tag:ontriton.io,2026:triton-kbs/ra-tls/v1","#));
        assert_eq!(RaTlsEvidence::from_cmw_json(&json).unwrap(), sample());
    }

    #[test]
    fn cmw_rejects_malformed_collections() {
        let good: Value = serde_json::from_str(&sample().to_cmw_json()).unwrap();
        let mutate = |f: &dyn Fn(&mut Map<String, Value>)| {
            let mut v = good.clone();
            f(v.as_object_mut().unwrap());
            v.to_string()
        };
        let bad = [
            mutate(&|m| {
                m.remove("report");
            }),
            mutate(&|m| {
                m.insert("extra".into(), Value::Null);
            }),
            mutate(&|m| {
                m.insert("__cmwc_t".into(), "other".into());
            }),
            mutate(&|m| {
                m.insert("report".into(), serde_json::json!([MEDIA_CERT, "AQID"]));
            }),
            mutate(&|m| {
                m.insert(
                    "report".into(),
                    serde_json::json!([MEDIA_SNP_REPORT, "AQID", 1]),
                );
            }),
            mutate(&|m| {
                m.insert(
                    "report".into(),
                    serde_json::json!([MEDIA_SNP_REPORT, "AQ=="]),
                );
            }),
            "[]".into(),
            good.to_string()
                .replacen('{', r#"{"vcek":["application/pkix-cert","AQ"],"#, 1),
            format!("{good}{{}}"),
        ];
        for json in bad {
            assert!(RaTlsEvidence::from_cmw_json(&json).is_err(), "{json}");
        }
    }

    #[test]
    fn certificate_without_cmw_is_rejected() {
        let vcek = include_bytes!("../tests/data/vcek_milan.der");
        assert!(matches!(
            RaTlsEvidence::from_certificate(vcek),
            Err(Error::Cmw(_))
        ));
    }
}
