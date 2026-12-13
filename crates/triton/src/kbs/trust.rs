//! The trust document: an unsigned series hint, and data that the offline approval key signs.
//! The signed data adds genesis pins and minimums. It only tightens a check.
//! Each run reads and verifies it again. This client keeps no copy.

use std::collections::BTreeMap;
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{Context as _, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::ecdsa::signature::Verifier as _;
use p384::ecdsa::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use triton_attest::handoff::{APPROVAL_LEN, product_key};
use triton_attest::{Product, Tcb};

/// The prefix of the signed bytes. No other message of the approval key starts with it.
pub const DOMAIN: &[u8] = b"triton-kbs/v1 trust-document";
/// The longest signed part. The document that carries it stays under the read limit.
pub const MAX_SIGNED_LEN: usize = 32 * 1024;
/// The latest `not_after`: the last second of the year 9999, which still prints as a date.
pub const MAX_NOT_AFTER: u64 = 253_402_300_799;

/// The TCB minimum of one CPU product. `fmc` exists on Turin only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Min {
    pub bl: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fmc: Option<u8>,
    pub snp: u8,
    pub tee: u8,
    pub ucode: u8,
}

impl Min {
    pub fn tcb(&self) -> Tcb {
        Tcb {
            bootloader: self.bl,
            tee: self.tee,
            snp: self.snp,
            microcode: self.ucode,
            fmc: self.fmc,
        }
    }

    /// The higher value of each component.
    fn raised(self, other: Min) -> Min {
        Min {
            bl: self.bl.max(other.bl),
            fmc: self.fmc.max(other.fmc),
            snp: self.snp.max(other.snp),
            tee: self.tee.max(other.tee),
            ucode: self.ucode.max(other.ucode),
        }
    }

    fn at_least(&self, other: &Min) -> bool {
        self.raised(*other) == *self
    }
}

/// The signed part. The fields are in the order of the canonical JSON: sorted keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    /// The genesis hash of each series, 128 hex characters.
    #[serde(default)]
    pub genesis: BTreeMap<String, String>,
    /// The SHA-256 of `SHA256SUMS` of the genesis release of a series, 64 hex characters.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub genesis_release_sums: BTreeMap<String, String>,
    /// The lowest generation that the KBS of each series may present.
    #[serde(default)]
    pub min_generation: BTreeMap<String, u64>,
    /// The TCB minimum of each CPU product: milan, genoa or turin.
    #[serde(default)]
    pub min_tcb: BTreeMap<String, Min>,
    /// Unix seconds after which the document counts as unreadable. None: no expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<u64>,
    /// The accepted pod templates in the order of their approval: the SHA-384 of each file,
    /// 96 hex characters. The last one is the current one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pod_templates: Vec<String>,
    /// The sequence number. Each new document has a higher one.
    pub seq: u64,
    #[serde(default = "version")]
    pub v: u32,
}

fn version() -> u32 {
    1
}

/// Whether `hash` has the form of a SHA-384: 96 lowercase hex characters.
pub fn is_sha384_hex(hash: &str) -> bool {
    hash.len() == 96 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn product_of(key: &str) -> anyhow::Result<Product> {
    Product::ALL
        .into_iter()
        .find(|p| product_key(*p) == key)
        .with_context(|| format!("min_tcb names the unknown product {key:?}"))
}

impl Signed {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(self.v == 1, "v is {}, and this reader knows 1", self.v);
        ensure!(self.seq >= 1, "seq is 0");
        ensure!(
            self.not_after.is_none_or(|end| end <= MAX_NOT_AFTER),
            "not_after is after the year 9999"
        );
        for (label, hash) in &self.genesis {
            triton_attest::series::check_label(label).context("genesis")?;
            triton_attest::genesis::parse_pin(hash)
                .with_context(|| format!("genesis of series {label}"))?;
        }
        for (label, sums) in &self.genesis_release_sums {
            ensure!(
                self.genesis.contains_key(label),
                "genesis_release_sums names series {label}, and genesis does not"
            );
            ensure!(
                sums.len() == 64 && sums.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "genesis_release_sums of series {label} is not 64 lowercase hex characters"
            );
        }
        for label in self.min_generation.keys() {
            triton_attest::series::check_label(label).context("min_generation")?;
        }
        for (key, min) in &self.min_tcb {
            let product = product_of(key)?;
            ensure!(
                product.has_fmc() || min.fmc.is_none(),
                "min_tcb of {key} has fmc, and {key} reports none"
            );
        }
        for (i, hash) in self.pod_templates.iter().enumerate() {
            ensure!(
                is_sha384_hex(hash),
                "pod_templates entry {hash:?} is not 96 lowercase hex characters"
            );
            ensure!(
                !self.pod_templates[..i].contains(hash),
                "pod_templates names {hash} twice"
            );
        }
        Ok(())
    }

    /// The canonical JSON bytes: sorted keys, no whitespace.
    pub fn canonical_json(&self) -> anyhow::Result<Vec<u8>> {
        self.validate()?;
        let json = serde_json::to_vec(self)?;
        ensure!(
            json.len() <= MAX_SIGNED_LEN,
            "the signed part is {} bytes, more than {MAX_SIGNED_LEN}",
            json.len()
        );
        Ok(json)
    }

    /// The signed data of a build without an approval key: nothing.
    pub fn none() -> Self {
        Self {
            genesis: BTreeMap::new(),
            genesis_release_sums: BTreeMap::new(),
            min_generation: BTreeMap::new(),
            min_tcb: BTreeMap::new(),
            not_after: None,
            pod_templates: Vec::new(),
            seq: 0,
            v: 1,
        }
    }

    /// The pins as (series, genesis hash).
    pub fn pins(&self) -> Vec<(&str, &str)> {
        self.genesis
            .iter()
            .map(|(s, g)| (s.as_str(), g.as_str()))
            .collect()
    }

    /// The TCB minimum of each product.
    pub fn minimums(&self) -> anyhow::Result<Vec<(Product, Tcb)>> {
        self.min_tcb
            .iter()
            .map(|(key, min)| Ok((product_of(key)?, min.tcb())))
            .collect()
    }

    pub fn from_canonical_json(json: &[u8]) -> anyhow::Result<Self> {
        ensure!(json.len() <= MAX_SIGNED_LEN, "it is too long");
        let signed: Self = serde_json::from_slice(json)?;
        ensure!(
            signed.canonical_json()? == json,
            "it is not in canonical form"
        );
        Ok(signed)
    }
}

/// The bytes that the approval key signs: the prefix, then the canonical signed part.
pub fn message(canonical: &[u8]) -> Vec<u8> {
    [DOMAIN, canonical].concat()
}

/// The key that signs the trust document: the approval key of a handoff authority.
#[derive(Clone)]
pub struct Key {
    pub id: String,
    pub key: VerifyingKey,
}

impl Key {
    /// The key of a key ID and an unpadded base64url SubjectPublicKeyInfo. None gives none.
    pub fn of(approval_key: Option<(&str, &str)>) -> anyhow::Result<Option<Self>> {
        let descriptor = triton_attest::authority::descriptor_with(approval_key);
        match descriptor.approval_key()? {
            Some(k) => Ok(Some(Self {
                id: k.key_id.clone(),
                key: k.key()?,
            })),
            None => Ok(None),
        }
    }

    /// Verifies a raw 96-byte `R || S` ES384 signature over [`message`] of `canonical`.
    pub fn verify(&self, canonical: &[u8], signature: &[u8]) -> anyhow::Result<()> {
        ensure!(
            signature.len() == APPROVAL_LEN,
            "the signature is not 96 bytes"
        );
        let signature = Signature::from_slice(signature).context("the signature is malformed")?;
        self.key
            .verify(&message(canonical), &signature)
            .map_err(|_| anyhow::anyhow!("the signature does not verify"))
    }
}

/// The document as the server gives it. Other fields are ignored.
#[derive(Serialize, Deserialize)]
pub struct Document {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub series: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Why a body carries no signed part.
struct Unreadable(String);

/// The date of a time, or the number for a time after the year 9999.
fn date(unix: u64) -> String {
    if unix > MAX_NOT_AFTER {
        return format!("unix time {unix}");
    }
    humantime::format_rfc3339_seconds(UNIX_EPOCH + Duration::from_secs(unix)).to_string()
}

fn decode(field: &str, value: &str, url: &str) -> anyhow::Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(value).with_context(|| {
        format!("the signed part of the trust document {url} is malformed: {field} is not unpadded base64url")
    })
}

/// The signed part and the signature of a document body, or why it has none.
fn parts(body: &[u8]) -> Result<(String, String), Unreadable> {
    let doc: Document = serde_json::from_slice(body)
        .map_err(|e| Unreadable(format!("the document is not a JSON object: {e}")))?;
    match (doc.signed, doc.signature) {
        (Some(signed), Some(signature)) => Ok((signed, signature)),
        _ => Err(Unreadable("the document carries no signed part".into())),
    }
}

/// The signed data that this run stands on: the verified, unexpired document of `fetched`, the
/// body at `url` or why the read failed. The second value is the unsigned series hint of the body.
pub fn read(
    fetched: anyhow::Result<Vec<u8>>,
    key: &Key,
    url: &str,
    now: u64,
) -> anyhow::Result<(Signed, Option<String>)> {
    let cannot = |cause: String| {
        anyhow::anyhow!(
            "cannot read the trust document {url}: {cause}. This triton build checks every KBS \
             against it. Restore the connection to {url} and run the command again"
        )
    };
    let body = fetched.map_err(|e| cannot(format!("{e:#}")))?;
    let (signed, signature) = parts(&body).map_err(|Unreadable(cause)| cannot(cause))?;
    let (_, parsed) = verified(key, &signed, &signature, url)?;
    if let Some(end) = expired(&parsed, now) {
        return Err(cannot(format!("the document expired on {}", date(end))));
    }
    Ok((parsed, super::series::hint_of(&body).ok()))
}

/// Verifies the signature and the form of a signed part.
fn verified(
    key: &Key,
    signed: &str,
    signature: &str,
    url: &str,
) -> anyhow::Result<(Vec<u8>, Signed)> {
    let canonical = decode("signed", signed, url)?;
    let raw = decode("signature", signature, url)?;
    key.verify(&canonical, &raw).with_context(|| {
        format!(
            "the trust document {url} is not signed by the approval key {} of this triton \
             build",
            key.id
        )
    })?;
    let parsed = Signed::from_canonical_json(&canonical)
        .with_context(|| format!("the signed part of the trust document {url} is malformed"))?;
    Ok((canonical, parsed))
}

fn expired(signed: &Signed, now: u64) -> Option<u64> {
    signed.not_after.filter(|end| now > *end)
}

/// The pod templates of a newer document: the kept ones in their order, then the new ones.
/// A document that had templates keeps at least one, so no build falls back to its own copy.
fn check_templates(previous: &[String], next: &[String]) -> anyhow::Result<()> {
    ensure!(
        previous.is_empty() || !next.is_empty(),
        "pod_templates is empty, and the previous document names templates"
    );
    let kept: Vec<&String> = previous.iter().filter(|h| next.contains(h)).collect();
    ensure!(
        next.iter().take(kept.len()).eq(kept.iter().copied()),
        "pod_templates changes the order of the previous templates, or puts a new one before them"
    );
    Ok(())
}

/// What a newer signed part must keep from `previous`. The offline tool checks it.
pub fn check_successor(previous: &Signed, next: &Signed) -> anyhow::Result<()> {
    ensure!(
        next.seq > previous.seq,
        "seq {} is not above the previous seq {}",
        next.seq,
        previous.seq
    );
    for (label, hash) in &previous.genesis {
        ensure!(
            next.genesis.get(label) == Some(hash),
            "the genesis of series {label} is changed or missing: the previous document gives {hash}"
        );
    }
    for (label, sums) in &previous.genesis_release_sums {
        ensure!(
            next.genesis_release_sums.get(label) == Some(sums),
            "genesis_release_sums of series {label} is changed or missing: the previous document gives {sums}"
        );
    }
    for (label, min) in &previous.min_generation {
        ensure!(
            next.min_generation.get(label).is_some_and(|n| n >= min),
            "min_generation of series {label} is below the previous {min}, or missing"
        );
    }
    for (product, min) in &previous.min_tcb {
        ensure!(
            next.min_tcb.get(product).is_some_and(|n| n.at_least(min)),
            "min_tcb of {product} is below the previous one, or missing"
        );
    }
    check_templates(&previous.pod_templates, &next.pod_templates)
}

#[cfg(test)]
pub(crate) mod tests {
    use p384::ecdsa::SigningKey;
    use p384::ecdsa::signature::Signer as _;

    use super::*;

    pub const NOW: u64 = 1_800_000_000;
    pub const URL: &str = "https://kbs.ontriton.io/.well-known/triton-kbs/v1.json";
    const DAY: u64 = 86400;
    const G1: &str = "0101010101010101010101010101010101010101010101010101010101010101\
                      0101010101010101010101010101010101010101010101010101010101010101";
    const G2: &str = "0202020202020202020202020202020202020202020202020202020202020202\
                      0202020202020202020202020202020202020202020202020202020202020202";

    /// A test-only signing key. No build names its public key.
    pub fn signer() -> SigningKey {
        SigningKey::from_slice(&[7; 48]).unwrap()
    }

    pub fn key() -> Key {
        Key {
            id: "test-only:v1".into(),
            key: *signer().verifying_key(),
        }
    }

    pub fn signed(seq: u64) -> Signed {
        Signed {
            seq,
            ..Signed::none()
        }
    }

    /// A document body with `canonical` signed over `prefix`.
    fn body_of(canonical: &[u8], prefix: &[u8]) -> Vec<u8> {
        let signature: Signature = signer().sign(&[prefix, canonical].concat());
        let signature = signature.normalize_s();
        serde_json::to_vec(&Document {
            series: Some("a".into()),
            signed: Some(URL_SAFE_NO_PAD.encode(canonical)),
            signature: Some(URL_SAFE_NO_PAD.encode(signature.to_bytes())),
        })
        .unwrap()
    }

    /// The document body of `signed`, signed by the test key.
    pub fn body(signed: &Signed) -> Vec<u8> {
        body_of(&signed.canonical_json().unwrap(), DOMAIN)
    }

    fn min(ucode: u8) -> Min {
        Min {
            bl: 4,
            fmc: None,
            snp: 20,
            tee: 0,
            ucode,
        }
    }

    fn full(seq: u64) -> Signed {
        let mut s = signed(seq);
        s.genesis.insert("a".into(), G1.into());
        s.min_generation.insert("a".into(), 3);
        s.min_tcb.insert("milan".into(), min(200));
        s
    }

    fn read_at(body: Option<Vec<u8>>, now: u64) -> anyhow::Result<Signed> {
        read(body.context("connection refused"), &key(), URL, now).map(|s| s.0)
    }

    #[test]
    fn the_signed_part_has_one_canonical_form() {
        let mut s = full(7);
        s.not_after = Some(NOW);
        s.min_tcb.insert(
            "turin".into(),
            Min {
                fmc: Some(1),
                ..min(70)
            },
        );
        let json = s.canonical_json().unwrap();
        assert_eq!(
            String::from_utf8(json.clone()).unwrap(),
            format!(
                r#"{{"genesis":{{"a":"{G1}"}},"min_generation":{{"a":3}},"min_tcb":{{"milan":{{"bl":4,"snp":20,"tee":0,"ucode":200}},"turin":{{"bl":4,"fmc":1,"snp":20,"tee":0,"ucode":70}}}},"not_after":1800000000,"seq":7,"v":1}}"#
            )
        );
        assert_eq!(Signed::from_canonical_json(&json).unwrap(), s);
        // The latest expiry still prints as a date.
        s.not_after = Some(MAX_NOT_AFTER);
        s.validate().unwrap();
        assert_eq!(date(MAX_NOT_AFTER), "9999-12-31T23:59:59Z");
        // The hash of the genesis release files sits after the genesis hash of its series.
        let mut bound = signed(1);
        bound.genesis.insert("a".into(), G1.into());
        bound
            .genesis_release_sums
            .insert("a".into(), "0a".repeat(32));
        let json = bound.canonical_json().unwrap();
        assert_eq!(
            String::from_utf8(json.clone()).unwrap(),
            format!(
                r#"{{"genesis":{{"a":"{G1}"}},"genesis_release_sums":{{"a":"{}"}},"min_generation":{{}},"min_tcb":{{}},"seq":1,"v":1}}"#,
                "0a".repeat(32)
            )
        );
        assert_eq!(Signed::from_canonical_json(&json).unwrap(), bound);
        // A hash needs the genesis of its series and 64 lowercase hex characters.
        for (label, sums) in [
            ("b", "0a".repeat(32)),
            ("a", "0A".repeat(32)),
            ("a", "0a".repeat(31)),
        ] {
            let mut bad = bound.clone();
            bad.genesis_release_sums = BTreeMap::from([(label.to_owned(), sums)]);
            assert!(bad.canonical_json().is_err(), "{label}");
        }
        let empty = String::from_utf8(signed(1).canonical_json().unwrap()).unwrap();
        let empty = empty.replace(
            "\"min_generation\"",
            "\"genesis_release_sums\":{},\"min_generation\"",
        );
        assert!(Signed::from_canonical_json(empty.as_bytes()).is_err());
        // The pod templates keep their order: the list is no set.
        let mut listed = signed(1);
        listed.pod_templates = vec!["0b".repeat(48), "0a".repeat(48)];
        let json = listed.canonical_json().unwrap();
        assert_eq!(
            String::from_utf8(json.clone()).unwrap(),
            format!(
                r#"{{"genesis":{{}},"min_generation":{{}},"min_tcb":{{}},"pod_templates":["{}","{}"],"seq":1,"v":1}}"#,
                "0b".repeat(48),
                "0a".repeat(48)
            )
        );
        assert_eq!(Signed::from_canonical_json(&json).unwrap(), listed);
        for bad in [
            vec!["0a".repeat(48), "0a".repeat(48)],
            vec!["0A".repeat(48)],
            vec!["0a".repeat(47)],
            vec!["0a".repeat(32)],
        ] {
            listed.pod_templates = bad;
            assert!(listed.canonical_json().is_err());
        }
        let empty = String::from_utf8(signed(1).canonical_json().unwrap()).unwrap();
        let empty = empty.replace("\"seq\"", "\"pod_templates\":[],\"seq\"");
        assert!(Signed::from_canonical_json(empty.as_bytes()).is_err());
        // Without an expiry the key is absent.
        let plain = signed(1).canonical_json().unwrap();
        assert_eq!(
            plain,
            br#"{"genesis":{},"min_generation":{},"min_tcb":{},"seq":1,"v":1}"#
        );
        // Other bytes of the same value, an unknown key and bad values are refused.
        let text = String::from_utf8(plain).unwrap();
        for bad in [
            text.replace(",\"seq\"", ", \"seq\""),
            text.replace("\"v\":1", "\"v\":1,\"x\":0"),
            text.replace("\"v\":1", "\"v\":2"),
            text.replace("\"seq\":1", "\"seq\":0"),
            text.replace("\"seq\"", "\"not_after\":253402300800,\"seq\""),
            text.replace("\"seq\"", "\"not_after\":18446744073709551615,\"seq\""),
            // A list of revoked releases is no part of the format.
            text.replace("\"seq\"", "\"revoked\":[],\"seq\""),
            text.replace("\"seq\"", "\"revoked\":[\"kbs-v0.1.0\"],\"seq\""),
            text.replace("\"genesis\":{}", "\"genesis\":{\"a\":\"00\"}"),
            text.replace("\"genesis\":{}", &format!("\"genesis\":{{\"A\":\"{G1}\"}}")),
            text.replace(
                "\"min_tcb\":{}",
                "\"min_tcb\":{\"milan\":{\"bl\":1,\"fmc\":1,\"snp\":1,\"tee\":0,\"ucode\":1}}",
            ),
            text.replace(
                "\"min_tcb\":{}",
                "\"min_tcb\":{\"zen\":{\"bl\":1,\"snp\":1,\"tee\":0,\"ucode\":1}}",
            ),
        ] {
            assert!(
                Signed::from_canonical_json(bad.as_bytes()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_verified_document_gives_its_own_data() {
        let got = read_at(Some(body(&full(1))), NOW).unwrap();
        assert_eq!(got.pins(), [("a", G1)]);
        assert_eq!(got.min_generation["a"], 3);
        assert_eq!(got.minimums().unwrap(), [(Product::Milan, min(200).tcb())]);
        // Each read stands on its own document: a later one with less replaces the data.
        let mut next = signed(2);
        next.genesis.insert("b".into(), G2.into());
        next.genesis_release_sums
            .insert("b".into(), "0a".repeat(32));
        next.pod_templates = vec!["0b".repeat(48)];
        let read = read_at(Some(body(&next)), NOW).unwrap();
        assert_eq!(read, next);
        assert!(read.min_generation.is_empty() && read.minimums().unwrap().is_empty());
        // A lower sequence after a higher one is accepted: the client keeps no record of seq.
        assert_eq!(read_at(Some(body(&full(1))), NOW).unwrap(), full(1));
    }

    #[test]
    fn a_response_that_does_not_verify_is_refused() {
        let spaced = br#"{"genesis":{},"min_generation":{},"min_tcb":{}, "seq":9,"v":1}"#;
        let cases: [(&str, Vec<u8>); 4] = [
            // A valid signature of the approval key over a handoff approval message.
            (
                "is not signed by the approval key test-only:v1",
                body_of(
                    &signed(9).canonical_json().unwrap(),
                    triton_attest::handoff::APPROVAL_DOMAIN,
                ),
            ),
            ("is not signed by the approval key", {
                let mut doc: Document = serde_json::from_slice(&body(&signed(9))).unwrap();
                doc.signed = Some(URL_SAFE_NO_PAD.encode(signed(10).canonical_json().unwrap()));
                serde_json::to_vec(&doc).unwrap()
            }),
            ("is malformed", body_of(spaced, DOMAIN)),
            ("is malformed", {
                let mut doc: Document = serde_json::from_slice(&body(&signed(9))).unwrap();
                doc.signature = Some("@@".into());
                serde_json::to_vec(&doc).unwrap()
            }),
        ];
        for (want, response) in cases {
            let err = read_at(Some(response), NOW).unwrap_err();
            assert!(format!("{err:#}").contains(want), "{want}: {err:#}");
        }
    }

    #[test]
    fn an_unreadable_document_stops_the_run() {
        let stripped = br#"{"series":"a"}"#.to_vec();
        let causes = [
            (None, "connection refused"),
            (Some(stripped), "the document carries no signed part"),
            (
                Some(b"<html>".to_vec()),
                "the document is not a JSON object",
            ),
        ];
        for (response, cause) in causes {
            let err = read_at(response, NOW).unwrap_err().to_string();
            let want = format!("cannot read the trust document {URL}: {cause}");
            assert!(
                err.starts_with(&want) && err.contains("Restore the connection to"),
                "{err}"
            );
        }
    }

    #[test]
    fn an_expired_document_is_refused() {
        let mut dated = full(2);
        dated.not_after = Some(NOW + DAY);
        // Before its end the document is accepted. Without an end it never expires.
        read_at(Some(body(&dated)), NOW + DAY).unwrap();
        read_at(Some(body(&full(2))), NOW + 1000 * DAY).unwrap();
        let err = read_at(Some(body(&dated)), NOW + DAY + 1).unwrap_err();
        assert!(
            err.to_string()
                .contains("the document expired on 2027-01-16T08:00:00Z"),
            "{err}"
        );
    }

    #[test]
    fn the_largest_signed_part_fits_the_document_that_a_client_reads() {
        let mut s = full(1);
        s.not_after = Some(MAX_NOT_AFTER);
        let mut i = 0u32;
        while s.canonical_json().is_ok() {
            s.pod_templates.push(format!("{i:096x}"));
            i += 1;
        }
        // One template less is the largest signed part that the tool writes.
        s.pod_templates.pop();
        let canonical = s.canonical_json().unwrap();
        assert!(
            canonical.len() > MAX_SIGNED_LEN - 100,
            "{}",
            canonical.len()
        );
        let mut doc: Document = serde_json::from_slice(&body(&s)).unwrap();
        doc.series = Some("abcdefgh".into());
        let document = serde_json::to_vec(&doc).unwrap();
        assert!(
            document.len() <= crate::kbs::series::MAX_TRUST_LEN,
            "{}",
            document.len()
        );
        read_at(Some(document), NOW).unwrap();
    }

    #[test]
    fn the_hint_comes_from_the_body_alone() {
        let hint = |body: Vec<u8>| read(Ok(body), &key(), URL, NOW).unwrap().1;
        assert_eq!(hint(body(&full(1))).as_deref(), Some("a"));
        // A verified document without a valid hint gives none.
        let mut doc: Document = serde_json::from_slice(&body(&full(2))).unwrap();
        doc.series = Some("NOT A LABEL".into());
        assert_eq!(hint(serde_json::to_vec(&doc).unwrap()), None);
    }

    #[test]
    fn another_key_does_not_verify_the_document() {
        let other = Key {
            id: "test-only:v2".into(),
            key: *SigningKey::from_slice(&[8; 48]).unwrap().verifying_key(),
        };
        let err = read(Ok(body(&full(9))), &other, URL, NOW).unwrap_err();
        assert!(err.to_string().contains("test-only:v2"), "{err}");
    }

    #[test]
    fn a_successor_keeps_everything_of_the_previous_document() {
        let previous = full(3);
        let mut next = full(4);
        next.genesis.insert("b".into(), G2.into());
        next.not_after = Some(1);
        check_successor(&previous, &next).unwrap();
        type Edit = fn(&mut Signed);
        let edits: [(&str, Edit); 5] = [
            ("seq 3 is not above", |s| s.seq = 3),
            ("genesis of series a", |s| {
                drop(s.genesis.insert("a".into(), G2.into()))
            }),
            ("genesis of series a", |s| drop(s.genesis.remove("a"))),
            ("min_generation of series a", |s| {
                _ = s.min_generation.insert("a".into(), 2)
            }),
            ("min_tcb of milan", |s| {
                _ = s.min_tcb.insert("milan".into(), min(199))
            }),
        ];
        for (want, edit) in edits {
            let mut bad = next.clone();
            edit(&mut bad);
            let err = check_successor(&previous, &bad).unwrap_err().to_string();
            assert!(err.contains(want), "{want}: {err}");
        }
    }
}
