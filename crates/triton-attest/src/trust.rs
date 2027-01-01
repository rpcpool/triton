//! The signed part of the trust document: the approved releases, each with its MEASUREMENT and
//! policy, and the genesis hash of each series. One approval key signs it with ES384. Clients
//! check each KBS against it, and both VMs of a handoff check each other against it.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::ecdsa::signature::Verifier as _;
use p384::ecdsa::{Signature, VerifyingKey};
use p384::pkcs8::DecodePublicKey as _;
use serde::{Deserialize, Serialize};

use crate::allowlist::AllowlistEntry;
use crate::handoff::ReleaseTag;
use crate::{Error, GuestPolicy, Result};

/// The prefix of the signed bytes.
pub const DOMAIN: &[u8] = b"triton-kbs/v1 trust-document";
/// The longest signed part. A request to the key holder carries it in one frame.
pub const MAX_LEN: usize = 64 * 1024;
/// The length of the signature: raw `R || S` of ECDSA P-384.
pub const SIGNATURE_LEN: usize = 96;
const VERSION: u64 = 3;

fn bad<T>(m: impl Into<String>) -> Result<T> {
    Err(Error::Trust(m.into()))
}

/// The key that signs the trust document.
#[derive(Debug, Clone)]
pub struct ApprovalKey {
    pub id: String,
    pub key: VerifyingKey,
}

#[cfg(not(feature = "insecure-test-approval-key"))]
const KEY_FILE: &str = include_str!("trust/approval-key.json");
#[cfg(feature = "insecure-test-approval-key")]
const KEY_FILE: &str = include_str!("../tests/data/test-approval-key.json");

impl ApprovalKey {
    /// The key of this build. `trust/approval-key.json` is the one place that sets it.
    pub fn compiled() -> Result<Self> {
        Self::parse(KEY_FILE)
    }

    /// Parses `{"kid":"<id>","spki":"<unpadded base64url DER of a P-384 key>"}`.
    pub fn parse(json: &str) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct File {
            kid: String,
            spki: String,
        }
        let err = |e: String| Error::Trust(format!("approval key: {e}"));
        let file: File = serde_json::from_str(json).map_err(|e| err(e.to_string()))?;
        let der = URL_SAFE_NO_PAD
            .decode(&file.spki)
            .map_err(|e| err(e.to_string()))?;
        Ok(Self {
            id: file.kid,
            key: VerifyingKey::from_public_key_der(&der).map_err(|e| err(e.to_string()))?,
        })
    }
}

/// One approved release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    #[serde(with = "crate::allowlist::hex_48")]
    pub measurement: [u8; 48],
    pub policy: GuestPolicy,
}

/// The signed part. The fields are in the order of the canonical JSON: sorted keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    /// The default series label when clients do not select one locally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_series: Option<String>,
    /// Unix seconds. Clients refuse the document after it. A VM has no trusted clock.
    pub not_after: u64,
    /// The approved releases by tag.
    pub releases: BTreeMap<String, Release>,
    /// Monotonic sequence number for replay protection in handoffs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    /// The genesis hash of each series, 128 hex characters, by label.
    pub series: BTreeMap<String, String>,
    pub v: u64,
}

impl Signed {
    pub fn new(
        not_after: u64,
        releases: BTreeMap<String, Release>,
        series: BTreeMap<String, String>,
    ) -> Self {
        Self {
            default_series: None,
            not_after,
            releases,
            seq: None,
            series,
            v: VERSION,
        }
    }

    pub fn with_default_series(mut self, series: String) -> Self {
        self.default_series = Some(series);
        self
    }

    pub fn with_seq(mut self, seq: u64) -> Self {
        self.seq = Some(seq);
        self
    }

    fn validate(&self) -> Result<()> {
        if self.v != VERSION {
            return bad(format!(
                "format version {}, and this build reads version {VERSION}",
                self.v
            ));
        }
        let mut measurements = BTreeSet::new();
        for (tag, release) in &self.releases {
            ReleaseTag::parse(tag)?;
            release.policy.check_confidential()?;
            if !measurements.insert(release.measurement) {
                return bad(format!("{tag} has the MEASUREMENT of another release"));
            }
        }
        for (label, genesis) in &self.series {
            crate::series::check_label(label)?;
            crate::genesis::parse_pin(genesis)?;
        }
        if let Some(ref default) = self.default_series {
            crate::series::check_label(default)?;
            if !self.series.contains_key(default) {
                return bad(format!(
                    "default_series {default:?} is not listed in series"
                ));
            }
        }
        if let Some(seq) = self.seq
            && seq < 1
        {
            return bad("sequence number must be at least 1");
        }
        Ok(())
    }

    /// The canonical JSON bytes: sorted keys, no whitespace.
    pub fn canonical_json(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let json = serde_json::to_vec(self).map_err(|e| Error::Trust(e.to_string()))?;
        if json.len() > MAX_LEN {
            return bad(format!("{} bytes, more than {MAX_LEN}", json.len()));
        }
        Ok(json)
    }

    /// Verifies the signature over `json`, and parses it. Only the canonical form passes.
    pub fn verify(json: &[u8], signature: &[u8], key: &VerifyingKey) -> Result<Self> {
        if json.len() > MAX_LEN {
            return bad("the signed part is too long");
        }
        if signature.len() != SIGNATURE_LEN {
            return bad("the signature is not 96 bytes");
        }
        let signature = Signature::from_slice(signature)
            .map_err(|_| Error::Trust("the signature is malformed".into()))?;
        key.verify(&message(json), &signature)
            .map_err(|_| Error::Trust("the signature does not verify".into()))?;
        let signed: Self = serde_json::from_slice(json).map_err(|e| Error::Trust(e.to_string()))?;
        if signed.canonical_json()? != json {
            return bad("the signed part is not in canonical form");
        }
        Ok(signed)
    }

    /// The approved releases, as a report check takes them.
    pub fn allowlist(&self) -> Vec<AllowlistEntry> {
        self.releases
            .iter()
            .map(|(tag, release)| AllowlistEntry {
                release: tag.clone(),
                measurement: release.measurement,
                policy: release.policy,
            })
            .collect()
    }

    fn tag_of(&self, build: &Release) -> Result<ReleaseTag> {
        match self.releases.iter().find(|(_, r)| *r == build) {
            Some((tag, _)) => ReleaseTag::parse(tag),
            None => bad(format!(
                "MEASUREMENT {} with policy {} is not an approved release",
                hex::encode(build.measurement),
                build.policy
            )),
        }
    }
}

/// The bytes that the approval key signs.
pub fn message(canonical: &[u8]) -> Vec<u8> {
    [DOMAIN, canonical].concat()
}

/// The one rule of a handoff, for both sides. An identity moves to the same build, or to a newer
/// release when a document that `key` signed lists both. Only that case reads the document.
pub fn check_move(
    from: &Release,
    to: &Release,
    json: &[u8],
    signature: &[u8],
    key: &VerifyingKey,
) -> Result<()> {
    check_move_seq(from, to, json, signature, key, None).map(|_| ())
}

/// Like [`check_move`], and when `min_seq` is set requires the signed trust document to carry a
/// `seq` at least `min_seq`. Returns the verified document's `seq` on a cross-build move, or
/// `None` when `from == to`.
pub fn check_move_seq(
    from: &Release,
    to: &Release,
    json: &[u8],
    signature: &[u8],
    key: &VerifyingKey,
    min_seq: Option<u64>,
) -> Result<Option<u64>> {
    if from == to {
        return Ok(None);
    }
    if json.is_empty() {
        return bad("a handoff to another build needs the signed trust document");
    }
    let signed = Signed::verify(json, signature, key)?;
    if signed.tag_of(to)?.precedence(&signed.tag_of(from)?) != Ordering::Greater {
        return bad("the receiver's release is not newer than the sender's");
    }
    if let Some(min) = min_seq
        && !signed.seq.is_some_and(|s| s >= min)
    {
        return bad(format!(
            "trust document sequence {:?} is below the required minimum {min}",
            signed.seq
        ));
    }
    Ok(signed.seq)
}

#[cfg(test)]
mod tests {
    use p384::ecdsa::SigningKey;
    use p384::ecdsa::signature::Signer as _;

    use super::*;

    fn release(byte: u8) -> Release {
        Release {
            measurement: [byte; 48],
            policy: GuestPolicy(0x30000),
        }
    }

    fn signed() -> Signed {
        Signed::new(
            1_800_086_400,
            BTreeMap::from([
                ("kbs-v0.4.0".into(), release(0x11)),
                ("kbs-v0.5.0-rc.1".into(), release(0x22)),
            ]),
            BTreeMap::from([("a".into(), "01".repeat(64))]),
        )
    }

    fn key() -> SigningKey {
        SigningKey::from_slice(&[7; 48]).unwrap()
    }

    fn sign(json: &[u8]) -> Vec<u8> {
        let signature: Signature = key().sign(&message(json));
        signature.to_bytes().to_vec()
    }

    fn verify(json: &[u8], signature: &[u8]) -> Result<Signed> {
        Signed::verify(json, signature, key().verifying_key())
    }

    #[test]
    fn the_signed_part_has_one_form() {
        let json = signed().canonical_json().unwrap();
        let text = String::from_utf8(json.clone()).unwrap();
        assert_eq!(
            text,
            format!(
                r#"{{"not_after":1800086400,"releases":{{"kbs-v0.4.0":{{"measurement":"{}","policy":"0x30000"}},"kbs-v0.5.0-rc.1":{{"measurement":"{}","policy":"0x30000"}}}},"series":{{"a":"{}"}},"v":3}}"#,
                "11".repeat(48),
                "22".repeat(48),
                "01".repeat(64),
            )
        );
        assert_eq!(verify(&json, &sign(&json)).unwrap(), signed());
        for (from, to) in [
            (r#","v""#, r#", "v""#.to_owned()),
            (r#""v":3"#, r#""v":2"#.into()),
            (r#""v":3"#, r#""v":3,"x":0"#.into()),
            (r#""not_after":1800086400,"#, String::new()),
            ("kbs-v0.4.0", "v0.4.0".into()),
            ("0x30000", "0xb0000".into()),
            (&"22".repeat(48), "11".repeat(48)),
            (&"22".repeat(48), "2".repeat(95)),
            (r#""a":"#, r#""A":"#.into()),
            (&"01".repeat(64), "01".repeat(63)),
        ] {
            let other = text.replace(from, &to);
            assert_ne!(other, text, "{from}");
            assert!(
                verify(other.as_bytes(), &sign(other.as_bytes())).is_err(),
                "{from}"
            );
        }
    }

    #[test]
    fn the_signature_covers_the_bytes_and_the_domain() {
        let json = signed().canonical_json().unwrap();
        let good = sign(&json);
        verify(&json, &good).unwrap();
        let mut other = signed();
        other.not_after += 1;
        assert!(verify(&other.canonical_json().unwrap(), &good).is_err());
        let bare: Signature = key().sign(&json);
        let stranger = *SigningKey::from_slice(&[8; 48]).unwrap().verifying_key();
        assert!(Signed::verify(&json, &good, &stranger).is_err());
        for bad in [&bare.to_bytes()[..], &good[..95], &[0; 96], &[]] {
            assert!(verify(&json, bad).is_err());
        }
    }

    #[test]
    fn an_oversize_document_never_serializes() {
        let mut big = signed();
        for i in 0..600u16 {
            big.releases.insert(
                format!("kbs-v1.0.{i}"),
                Release {
                    measurement: std::array::from_fn(|at| i.to_le_bytes()[at % 2]),
                    policy: GuestPolicy(0x30000),
                },
            );
        }
        let err = big.canonical_json().unwrap_err().to_string();
        assert!(err.contains(&format!("more than {MAX_LEN}")), "{err}");
    }

    #[test]
    fn an_identity_moves_to_its_own_build_or_a_newer_listed_one() {
        let (old, new, unlisted) = (release(0x11), release(0x22), release(0x33));
        let json = signed().canonical_json().unwrap();
        let good = sign(&json);
        let check = |from, to, json: &[u8], signature: &[u8]| {
            check_move(from, to, json, signature, key().verifying_key())
        };
        // The same build needs no document, and a bad one does not matter.
        check(&unlisted, &unlisted, &[], &[]).unwrap();
        check(&unlisted, &unlisted, b"x", &[]).unwrap();
        check(&old, &new, &json, &good).unwrap();
        for (from, to) in [(&new, &old), (&old, &unlisted), (&unlisted, &new)] {
            assert!(check(from, to, &json, &good).is_err());
        }
        for (json, signature) in [(&[][..], &[][..]), (&json, &[]), (&json, &[1; 96])] {
            assert!(check(&old, &new, json, signature).is_err());
        }
        // The policy is a part of the build.
        let other_policy = Release {
            policy: GuestPolicy(0x20000),
            ..new.clone()
        };
        assert!(check(&old, &other_policy, &json, &good).is_err());
        assert!(check(&new, &other_policy, &[], &[]).is_err());
    }

    #[test]
    fn the_approval_key_is_p384() {
        let key = ApprovalKey::parse(include_str!("trust/approval-key.json")).unwrap();
        assert!(!key.id.is_empty());
        ApprovalKey::compiled().unwrap();
        let p256 = {
            use p256::pkcs8::EncodePublicKey as _;
            let key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
            URL_SAFE_NO_PAD.encode(key.verifying_key().to_public_key_der().unwrap())
        };
        for bad in [
            format!(r#"{{"kid":"k","spki":"{p256}"}}"#),
            r#"{"kid":"","spki":""}"#.into(),
            "{}".into(),
        ] {
            assert!(ApprovalKey::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn default_series_and_seq_are_canonical_and_validated() {
        let doc = signed().with_default_series("a".into()).with_seq(42);
        let json = doc.canonical_json().unwrap();
        let text = String::from_utf8(json.clone()).unwrap();
        assert!(
            text.starts_with(r#"{"default_series":"a","not_after":"#),
            "{text}"
        );
        assert!(text.contains(r#","seq":42,"series":{"#), "{text}");
        assert_eq!(verify(&json, &sign(&json)).unwrap(), doc);

        // default_series must be a valid label and present in series.
        assert!(
            signed()
                .with_default_series("b".into())
                .canonical_json()
                .is_err()
        );
        assert!(
            signed()
                .with_default_series("A".into())
                .canonical_json()
                .is_err()
        );

        // seq must be at least 1.
        assert!(signed().with_seq(0).canonical_json().is_err());
        assert!(signed().with_seq(1).canonical_json().is_ok());
    }

    #[test]
    fn check_move_seq_enforces_monotonic_sequence_numbers() {
        let (old, new) = (release(0x11), release(0x22));
        let no_seq = signed().canonical_json().unwrap();
        let no_seq_sig = sign(&no_seq);
        let seq5 = signed().with_seq(5).canonical_json().unwrap();
        let seq5_sig = sign(&seq5);

        // Same-build move returns Ok(None) regardless of min_seq.
        assert_eq!(
            check_move_seq(&old, &old, &[], &[], key().verifying_key(), Some(10)).unwrap(),
            None
        );
        // Without min_seq, documents with or without seq are accepted and return their seq.
        assert_eq!(
            check_move_seq(
                &old,
                &new,
                &no_seq,
                &no_seq_sig,
                key().verifying_key(),
                None
            )
            .unwrap(),
            None
        );
        assert_eq!(
            check_move_seq(&old, &new, &seq5, &seq5_sig, key().verifying_key(), None).unwrap(),
            Some(5)
        );
        // With min_seq, missing or lower seq is rejected; equal or higher succeeds.
        assert!(
            check_move_seq(
                &old,
                &new,
                &no_seq,
                &no_seq_sig,
                key().verifying_key(),
                Some(1)
            )
            .is_err()
        );
        assert!(
            check_move_seq(&old, &new, &seq5, &seq5_sig, key().verifying_key(), Some(6)).is_err()
        );
        assert_eq!(
            check_move_seq(&old, &new, &seq5, &seq5_sig, key().verifying_key(), Some(5)).unwrap(),
            Some(5)
        );
        assert_eq!(
            check_move_seq(&old, &new, &seq5, &seq5_sig, key().verifying_key(), Some(4)).unwrap(),
            Some(5)
        );
    }
}
