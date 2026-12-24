//! The trust document: an unsigned series hint, and data that the offline approval key signs.
//! The signed data holds the only genesis pins, and minimums that only tighten a check.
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
/// The longest time from now to `not_after` that the tool writes: 90 days.
pub const MAX_VALIDITY: u64 = 90 * 86_400;
/// The clock difference that a reader allows on top of `MAX_VALIDITY`: one day.
pub const CLOCK_SLACK: u64 = 86_400;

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

/// A point in the handoff chain of a series. The key holder signed off the reports up to it, so
/// a later TCB minimum does not apply to them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    /// The hash of the handoff record of `generation`, or the genesis hash at 0. 128 hex characters.
    pub chain_head: String,
    pub generation: u64,
}

/// What the document says about one series.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Series {
    /// Without a checkpoint the TCB minimum applies to the whole history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<Checkpoint>,
    /// The genesis hash, 128 hex characters.
    pub genesis: String,
    /// The SHA-256 of `SHA256SUMS` of the genesis release, 64 hex characters.
    pub genesis_release_sums: String,
    /// The lowest generation that the KBS may present.
    pub min_generation: u64,
}

impl Series {
    fn validate(&self) -> anyhow::Result<()> {
        triton_attest::genesis::parse_pin(&self.genesis).context("genesis")?;
        let sums = &self.genesis_release_sums;
        ensure!(
            sums.len() == 64 && sums.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "genesis_release_sums is not 64 lowercase hex characters"
        );
        if let Some(checkpoint) = &self.checkpoint {
            let head = &checkpoint.chain_head;
            ensure!(
                triton_attest::genesis::parse_pin(head).is_ok(),
                "the checkpoint chain_head is not 128 lowercase hex characters"
            );
            ensure!(
                checkpoint.generation > 0 || *head == self.genesis,
                "the checkpoint at generation 0 is not the genesis hash"
            );
        }
        Ok(())
    }

    /// What a successor of this block must keep.
    fn check_successor(&self, next: &Series) -> anyhow::Result<()> {
        ensure!(
            next.genesis == self.genesis,
            "the genesis is changed: the previous document gives {}",
            self.genesis
        );
        ensure!(
            next.genesis_release_sums == self.genesis_release_sums,
            "genesis_release_sums is changed: the previous document gives {}",
            self.genesis_release_sums
        );
        ensure!(
            next.min_generation >= self.min_generation,
            "min_generation {} is below the previous {}",
            next.min_generation,
            self.min_generation
        );
        let Some(old) = &self.checkpoint else {
            return Ok(());
        };
        let new = next
            .checkpoint
            .as_ref()
            .context("the checkpoint is missing")?;
        ensure!(
            new.generation >= old.generation,
            "the checkpoint moves back from generation {} to {}",
            old.generation,
            new.generation
        );
        ensure!(
            new.generation > old.generation || new == old,
            "the checkpoint has another chain_head at generation {}",
            old.generation
        );
        Ok(())
    }
}

/// The signed part. The fields are in the order of the canonical JSON: sorted keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    /// The TCB minimum of each CPU product: milan, genoa or turin.
    #[serde(default)]
    pub min_tcb: BTreeMap<String, Min>,
    /// Unix seconds after which the document counts as unreadable. Each document has one.
    pub not_after: u64,
    /// The sequence number. A first document has 1, and each successor a higher one.
    pub seq: u64,
    /// The block of each series, under its label.
    pub series: BTreeMap<String, Series>,
    #[serde(default = "version")]
    pub v: u64,
}

/// The format version that this build writes and reads.
const VERSION: u64 = 2;

fn version() -> u64 {
    VERSION
}

/// Refuses JSON of another format version, before its other fields are read.
fn check_version(json: &[u8]) -> anyhow::Result<()> {
    #[derive(Deserialize)]
    struct Version {
        v: u64,
    }
    let Version { v } = serde_json::from_slice(json).context("read the format version")?;
    ensure!(
        v == VERSION,
        "it has format version {v}, and this triton build reads version {VERSION} only"
    );
    Ok(())
}

fn product_of(key: &str) -> anyhow::Result<Product> {
    Product::ALL
        .into_iter()
        .find(|p| product_key(*p) == key)
        .with_context(|| format!("min_tcb names the unknown product {key:?}"))
}

impl Signed {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.v == VERSION,
            "v is {}, and this triton build writes {VERSION}",
            self.v
        );
        ensure!(self.seq >= 1, "seq is 0");
        ensure!(
            self.not_after <= MAX_NOT_AFTER,
            "not_after is after the year 9999"
        );
        ensure!(!self.series.is_empty(), "it names no series");
        for (label, series) in &self.series {
            triton_attest::series::check_label(label).context("series")?;
            series
                .validate()
                .with_context(|| format!("series {label}"))?;
        }
        for (key, min) in &self.min_tcb {
            let product = product_of(key)?;
            ensure!(
                product.has_fmc() || min.fmc.is_none(),
                "min_tcb of {key} has fmc, and {key} reports none"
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

    /// The TCB minimum of each product.
    pub fn minimums(&self) -> anyhow::Result<Vec<(Product, Tcb)>> {
        self.min_tcb
            .iter()
            .map(|(key, min)| Ok((product_of(key)?, min.tcb())))
            .collect()
    }

    pub fn from_canonical_json(json: &[u8]) -> anyhow::Result<Self> {
        ensure!(json.len() <= MAX_SIGNED_LEN, "it is too long");
        check_version(json)?;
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
    let end = parsed.not_after;
    if now > end {
        return Err(cannot(format!("the document expired on {}", date(end))));
    }
    if end - now > MAX_VALIDITY + CLOCK_SLACK {
        return Err(cannot(format!(
            "the document is valid until {}, more than {} days after the clock of this \
             computer, {}. Check the clock",
            date(end),
            (MAX_VALIDITY + CLOCK_SLACK) / 86_400,
            date(now)
        )));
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
        .with_context(|| format!("cannot use the signed part of the trust document {url}"))?;
    Ok((canonical, parsed))
}

/// What a newer signed part must keep from `previous`. The offline tool checks it.
pub fn check_successor(previous: &Signed, next: &Signed) -> anyhow::Result<()> {
    ensure!(
        next.seq > previous.seq,
        "seq {} is not above the previous seq {}",
        next.seq,
        previous.seq
    );
    for (label, old) in &previous.series {
        next.series
            .get(label)
            .context("the block is missing: a successor keeps every series")
            .and_then(|new| old.check_successor(new))
            .with_context(|| format!("series {label}"))?;
    }
    for (product, min) in &previous.min_tcb {
        ensure!(
            next.min_tcb.get(product).is_some_and(|n| n.at_least(min)),
            "min_tcb of {product} is below the previous one, or missing"
        );
    }
    Ok(())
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

    /// The block of a series with the genesis hash `genesis` and nothing else of note.
    pub fn block(genesis: &str) -> Series {
        Series {
            checkpoint: None,
            genesis: genesis.into(),
            genesis_release_sums: "11".repeat(32),
            min_generation: 0,
        }
    }

    /// Signed data that pins `genesis` for the series `label` and ends one day after `NOW`.
    pub fn signed(seq: u64, label: &str, genesis: &str) -> Signed {
        Signed {
            min_tcb: BTreeMap::new(),
            not_after: NOW + DAY,
            seq,
            series: BTreeMap::from([(label.to_owned(), block(genesis))]),
            v: 2,
        }
    }

    impl Signed {
        /// The block of series a.
        pub fn a(&mut self) -> &mut Series {
            self.series.get_mut("a").unwrap()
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
        let mut s = signed(seq, "a", G1);
        s.a().min_generation = 3;
        s.min_tcb.insert("milan".into(), min(200));
        s
    }

    fn read_at(body: Option<Vec<u8>>, now: u64) -> anyhow::Result<Signed> {
        read(body.context("connection refused"), &key(), URL, now).map(|s| s.0)
    }

    const SUMS: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    /// The canonical signed part of `signed(1, "a", G1)`.
    fn plain() -> String {
        format!(
            r#"{{"min_tcb":{{}},"not_after":1800086400,"seq":1,"series":{{"a":{{"genesis":"{G1}","genesis_release_sums":"{SUMS}","min_generation":0}}}},"v":2}}"#
        )
    }

    #[test]
    fn the_signed_part_has_one_canonical_form() {
        let one = signed(1, "a", G1);
        assert_eq!(one.canonical_json().unwrap(), plain().as_bytes());
        assert_eq!(
            Signed::from_canonical_json(plain().as_bytes()).unwrap(),
            one
        );
        let mut s = full(7);
        s.series.insert("b".into(), block(G2));
        let fmc = Min {
            fmc: Some(1),
            ..min(70)
        };
        s.min_tcb.insert("turin".into(), fmc);
        s.a().checkpoint = Some(checkpoint(2, G2));
        let json = s.canonical_json().unwrap();
        assert_eq!(
            String::from_utf8(json.clone()).unwrap(),
            format!(
                r#"{{"min_tcb":{{"milan":{{"bl":4,"snp":20,"tee":0,"ucode":200}},"turin":{{"bl":4,"fmc":1,"snp":20,"tee":0,"ucode":70}}}},"not_after":1800086400,"seq":7,"series":{{"a":{{"checkpoint":{{"chain_head":"{G2}","generation":2}},"genesis":"{G1}","genesis_release_sums":"{SUMS}","min_generation":3}},"b":{{"genesis":"{G2}","genesis_release_sums":"{SUMS}","min_generation":0}}}},"v":2}}"#
            )
        );
        assert_eq!(Signed::from_canonical_json(&json).unwrap(), s);
        // The latest expiry still prints as a date.
        s.not_after = MAX_NOT_AFTER;
        s.validate().unwrap();
        assert_eq!(date(MAX_NOT_AFTER), "9999-12-31T23:59:59Z");
    }

    #[test]
    fn every_other_form_of_the_signed_part_is_refused() {
        let genesis = format!(r#""genesis":"{G1}","#);
        let sums = format!(r#""genesis_release_sums":"{SUMS}","#);
        let block = format!(r#"{{{genesis}{sums}"min_generation":0}}"#);
        let min_tcb = |json: &str| format!(r#""min_tcb":{{{json}}}"#);
        let label = |l: &str| format!(r#""series":{{"{l}":"#);
        for (from, to, want) in [
            // Other bytes of the same value.
            (r#","seq""#, r#", "seq""#.to_owned(), "canonical"),
            (
                r#""seq":1,"#,
                r#""seq":1,"seq":1,"#.into(),
                "duplicate field `seq`",
            ),
            (&genesis, genesis.repeat(2), "duplicate field `genesis`"),
            (&block, format!(r#"{block},"a":{block}"#), "canonical"),
            (r#""min_tcb":{},"#, String::new(), "canonical"),
            // An unknown field at each level.
            (r#""v":2"#, r#""v":2,"x":0"#.into(), "unknown field `x`"),
            (
                r#""seq""#,
                r#""revoked":[],"seq""#.into(),
                "unknown field `revoked`",
            ),
            (
                r#""min_generation":0"#,
                r#""min_generation":0,"x":0"#.into(),
                "unknown field `x`",
            ),
            // A missing required field, and no series.
            (
                r#""not_after":1800086400,"#,
                String::new(),
                "missing field `not_after`",
            ),
            (r#""seq":1,"#, String::new(), "missing field `seq`"),
            (r#","v":2"#, String::new(), "missing field `v`"),
            (&genesis, String::new(), "missing field `genesis`"),
            (&sums, String::new(), "missing field `genesis_release_sums`"),
            (
                r#","min_generation":0"#,
                String::new(),
                "missing field `min_generation`",
            ),
            (&block, "{}".into(), "missing field"),
            (&format!(r#""a":{block}"#), String::new(), "names no series"),
            (
                &format!(r#""series":{{"a":{block}}},"#),
                String::new(),
                "missing field `series`",
            ),
            // Bad values.
            (r#""seq":1"#, r#""seq":0"#.into(), "seq is 0"),
            ("1800086400", "253402300800".into(), "after the year 9999"),
            ("1800086400", "null".into(), "invalid type"),
            (G1, "00".into(), "series a: genesis"),
            (SUMS, "0A".repeat(32), "genesis_release_sums is not 64"),
            (SUMS, "0a".repeat(31), "genesis_release_sums is not 64"),
            (&label("a"), label("A"), "series"),
            (
                &min_tcb(""),
                min_tcb(r#""milan":{"bl":1,"fmc":1,"snp":1,"tee":0,"ucode":1}"#),
                "has fmc",
            ),
            (
                &min_tcb(""),
                min_tcb(r#""zen":{"bl":1,"snp":1,"tee":0,"ucode":1}"#),
                "unknown product",
            ),
        ] {
            assert_eq!(plain().matches(from).count(), 1, "{from}");
            let bad = plain().replace(from, &to);
            let err = Signed::from_canonical_json(bad.as_bytes()).unwrap_err();
            assert!(format!("{err:#}").contains(want), "{want}: {err:#}: {bad}");
        }
    }

    #[test]
    fn a_document_of_another_format_version_says_so() {
        let v1 = format!(
            r#"{{"genesis":{{"a":"{G1}"}},"genesis_release_sums":{{"a":"{SUMS}"}},"min_generation":{{"a":0}},"min_tcb":{{}},"not_after":1800086400,"seq":1,"v":1}}"#
        );
        for (json, v) in [(v1, 1), (plain().replace(r#""v":2"#, r#""v":3,"x":0"#), 3)] {
            let err = read_at(Some(body_of(json.as_bytes(), DOMAIN)), NOW).unwrap_err();
            assert_eq!(
                format!("{err:#}"),
                format!(
                    "cannot use the signed part of the trust document {URL}: it has format \
                     version {v}, and this triton build reads version 2 only"
                )
            );
        }
        // The input of the tool cannot ask for another version.
        let mut s = full(1);
        s.v = 1;
        let err = s.canonical_json().unwrap_err().to_string();
        assert_eq!(err, "v is 1, and this triton build writes 2");
    }

    #[test]
    fn a_verified_document_gives_its_own_data() {
        let got = read_at(Some(body(&full(1))), NOW).unwrap();
        assert_eq!(got, full(1));
        assert_eq!(got.minimums().unwrap(), [(Product::Milan, min(200).tcb())]);
        // Each read stands on its own document: a later one with less replaces the data.
        let next = signed(2, "b", G2);
        let read = read_at(Some(body(&next)), NOW).unwrap();
        assert_eq!(read, next);
        assert!(!read.series.contains_key("a") && read.minimums().unwrap().is_empty());
        // A lower sequence after a higher one is accepted: the client keeps no record of seq.
        assert_eq!(read_at(Some(body(&full(1))), NOW).unwrap(), full(1));
    }

    #[test]
    fn a_response_that_does_not_verify_is_refused() {
        let spaced = plain().replace(",\"seq\"", ", \"seq\"");
        let cases: [(&str, Vec<u8>); 4] = [
            // A valid signature of the approval key over a handoff approval message.
            (
                "is not signed by the approval key test-only:v1",
                body_of(
                    &full(9).canonical_json().unwrap(),
                    triton_attest::handoff::APPROVAL_DOMAIN,
                ),
            ),
            ("is not signed by the approval key", {
                let mut doc: Document = serde_json::from_slice(&body(&full(9))).unwrap();
                doc.signed = Some(URL_SAFE_NO_PAD.encode(full(10).canonical_json().unwrap()));
                serde_json::to_vec(&doc).unwrap()
            }),
            (
                "is not in canonical form",
                body_of(spaced.as_bytes(), DOMAIN),
            ),
            ("is malformed", {
                let mut doc: Document = serde_json::from_slice(&body(&full(9))).unwrap();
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
        let dated = full(2);
        // Up to its end the document is accepted.
        read_at(Some(body(&dated)), NOW + DAY).unwrap();
        let err = read_at(Some(body(&dated)), NOW + DAY + 1).unwrap_err();
        assert!(
            err.to_string()
                .contains("the document expired on 2027-01-16T08:00:00Z"),
            "{err}"
        );
    }

    #[test]
    fn a_document_needs_an_end_within_the_window() {
        let open = plain().replace("\"not_after\":1800086400,", "");
        let err = read_at(Some(body_of(open.as_bytes(), DOMAIN)), NOW).unwrap_err();
        assert!(
            format!("{err:#}").contains("missing field `not_after`"),
            "{err:#}"
        );
        let reach = MAX_VALIDITY + CLOCK_SLACK;
        let mut dated = full(2);
        dated.not_after = NOW + reach;
        read_at(Some(body(&dated)), NOW).unwrap();
        dated.not_after = NOW + reach + 1;
        let err = read_at(Some(body(&dated)), NOW).unwrap_err().to_string();
        let want = "the document is valid until 2027-04-16T08:00:01Z, more than 91 days after \
                    the clock of this computer, 2027-01-15T08:00:00Z";
        assert!(err.contains(want), "{err}");
        // The same document is accepted once the clock is within the window.
        read_at(Some(body(&dated)), NOW + 1).unwrap();
    }

    #[test]
    fn the_largest_signed_part_fits_the_document_that_a_client_reads() {
        let mut s = full(1);
        s.not_after = MAX_NOT_AFTER;
        let mut i = 0u32;
        while s.canonical_json().is_ok() {
            s.series
                .insert(format!("s{i}"), block(&format!("{i:0128x}")));
            i += 1;
        }
        // One series less is the largest signed part that the tool writes.
        s.series.remove(&format!("s{}", i - 1));
        let canonical = s.canonical_json().unwrap();
        assert!(
            canonical.len() > MAX_SIGNED_LEN - 400,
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
        read_at(Some(document), MAX_NOT_AFTER - DAY).unwrap();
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

    fn checkpoint(generation: u64, chain_head: &str) -> Checkpoint {
        Checkpoint {
            chain_head: chain_head.into(),
            generation,
        }
    }

    #[test]
    fn a_checkpoint_needs_a_hash_and_is_the_genesis_at_generation_0() {
        let mut s = full(1);
        s.a().checkpoint = Some(checkpoint(0, G1));
        s.canonical_json().unwrap();
        for (bad, want) in [
            (checkpoint(0, G2), "is not the genesis hash"),
            (checkpoint(1, &G2[1..]), "not 128 lowercase hex"),
            (checkpoint(1, &"AB".repeat(64)), "not 128 lowercase hex"),
        ] {
            s.a().checkpoint = Some(bad);
            let err = format!("{:#}", s.canonical_json().unwrap_err());
            assert!(err.starts_with("series a: ") && err.contains(want), "{err}");
        }
    }

    #[test]
    fn a_checkpoint_only_moves_forward() {
        let with = |seq, c: Option<Checkpoint>| {
            let mut s = full(seq);
            s.a().checkpoint = c;
            s
        };
        let previous = with(3, Some(checkpoint(2, G1)));
        for next in [checkpoint(2, G1), checkpoint(3, G2)] {
            check_successor(&previous, &with(4, Some(next))).unwrap();
        }
        check_successor(&with(3, None), &with(4, Some(checkpoint(0, G1)))).unwrap();
        for (next, want) in [
            (None, "series a: the checkpoint is missing"),
            (Some(checkpoint(1, G1)), "moves back from generation 2 to 1"),
            (
                Some(checkpoint(2, G2)),
                "has another chain_head at generation 2",
            ),
        ] {
            let err = check_successor(&previous, &with(4, next)).unwrap_err();
            assert!(format!("{err:#}").contains(want), "{want}: {err:#}");
        }
    }

    #[test]
    fn a_successor_keeps_everything_of_the_previous_document() {
        let previous = full(3);
        let mut next = full(4);
        next.series.insert("b".into(), block(G2));
        next.not_after = 1;
        next.a().min_generation = 4;
        next.min_tcb.insert("milan".into(), min(201));
        check_successor(&previous, &next).unwrap();
        type Edit = fn(&mut Signed);
        let edits: [(&str, Edit); 7] = [
            ("seq 3 is not above", |s| s.seq = 3),
            ("series a: the block is missing", |s| {
                drop(s.series.remove("a"))
            }),
            ("series a: the genesis is changed", |s| {
                s.a().genesis = G2.into()
            }),
            ("series a: genesis_release_sums is changed", |s| {
                s.a().genesis_release_sums = "22".repeat(32)
            }),
            ("series a: min_generation 2 is below the previous 3", |s| {
                s.a().min_generation = 2
            }),
            ("min_tcb of milan", |s| {
                _ = s.min_tcb.insert("milan".into(), min(199))
            }),
            ("min_tcb of milan", |s| s.min_tcb.clear()),
        ];
        for (want, edit) in edits {
            let mut bad = next.clone();
            edit(&mut bad);
            let err = format!("{:#}", check_successor(&previous, &bad).unwrap_err());
            assert!(err.contains(want), "{want}: {err}");
        }
    }
}
