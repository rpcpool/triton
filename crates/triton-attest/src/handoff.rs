//! The public documents of a handoff, which moves a KBS identity to another attested KBS VM:
//! the strict release tag and its order, the successor entry and its approval signature, the
//! receiver's offer and the handoff record. Every doc is canonical JSON whose values need no
//! escaping. This module has no I/O and holds no secret.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::ecdsa::signature::Verifier as _;
use p384::ecdsa::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest as _, Sha512};

use crate::{Error, GuestPolicy, Product, Result, Tcb};

/// Domain separator hashed before the canonical successor entry.
pub const ENTRY_DOMAIN: &[u8] = b"triton-kbs/v1 successor";
/// Prefix of the bytes that the approval key signs: this, then the canonical successor entry.
pub const APPROVAL_DOMAIN: &[u8] = b"triton-kbs/v1 handoff-approval";
/// Domain separator hashed before the canonical offer: the REPORT_DATA of the receiver.
pub const OFFER_DOMAIN: &[u8] = b"triton-kbs/v1 handoff-offer";
/// Domain separator hashed before the canonical record: the REPORT_DATA of the sender's grant.
pub const GRANT_DOMAIN: &[u8] = b"triton-kbs/v1 handoff-grant";
/// Domain separator hashed before the canonical record: the record hash.
pub const RECORD_DOMAIN: &[u8] = b"triton-kbs/v1 handoff-record";
/// Domain separator hashed before the record hash: the REPORT_DATA of the acceptance report.
pub const ACCEPT_DOMAIN: &[u8] = b"triton-kbs/v1 handoff-accept";
/// Prefix of the HPKE `info`: this, then the record hash.
pub const SEAL_INFO: &[u8] = b"triton-kbs/v1 handoff";

/// The format version of every doc in this module.
pub const VERSION: u32 = 1;
/// The largest canonical successor entry.
pub const MAX_ENTRY_LEN: usize = 16 * 1024;
/// The largest canonical offer.
pub const MAX_OFFER_LEN: usize = 1024;
/// The largest canonical record.
pub const MAX_RECORD_LEN: usize = 4 * 1024;
/// The length of an approval signature: raw `R || S` of ECDSA P-384.
pub const APPROVAL_LEN: usize = 96;
/// The longest release tag.
pub const MAX_TAG_LEN: usize = 64;
/// Each of major, minor and patch is below this bound, so `seq` orders stable releases.
pub const PART_BOUND: u64 = 1_000_000;

fn bad<T>(m: impl Into<String>) -> Result<T> {
    Err(Error::Handoff(m.into()))
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_b64url(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn sha512(domain: &[u8], doc: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new_with_prefix(domain);
    h.update(doc);
    h.finalize().into()
}

/// The key of a product in an entry: `genoa`, `milan` or `turin`.
pub fn product_key(product: Product) -> &'static str {
    match product {
        Product::Milan => "milan",
        Product::Genoa => "genoa",
        Product::Turin => "turin",
    }
}

pub(crate) fn key_product(key: &str) -> Result<Product> {
    Product::ALL
        .into_iter()
        .find(|p| product_key(*p) == key)
        .ok_or_else(|| Error::Handoff(format!("unknown product {key:?}")))
}

/// One pre-release identifier of a tag.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Identifier {
    Numeric(u64),
    Text(String),
}

impl Identifier {
    /// Semver 2.0.0 section 11: numbers order by value and before every text identifier.
    fn precedence(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::Text(_)) => Ordering::Less,
            (Self::Text(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::Text(a), Self::Text(b)) => a.as_bytes().cmp(b.as_bytes()),
        }
    }
}

/// A release tag `kbs-v<major>.<minor>.<patch>[-<pre-release>]`, parsed strictly. It accepts
/// a subset of the release workflow's tag pattern: a numeric pre-release identifier has no
/// leading zero, and each version part is below [`PART_BOUND`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseTag {
    text: String,
    parts: [u64; 3],
    pre: Vec<Identifier>,
}

fn number(s: &str, bound: u64) -> Option<u64> {
    let digits = !s.is_empty() && s.len() <= 18 && s.bytes().all(|b| b.is_ascii_digit());
    if !digits || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    s.parse().ok().filter(|n| *n < bound)
}

impl ReleaseTag {
    pub fn parse(tag: &str) -> Result<Self> {
        let no = || Error::Handoff(format!("{tag:?} is not a kbs-v<semver> release tag"));
        if tag.len() > MAX_TAG_LEN {
            return Err(no());
        }
        let version = tag.strip_prefix("kbs-v").ok_or_else(no)?;
        let (core, pre) = match version.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (version, None),
        };
        let mut numbers = core.split('.');
        let mut parts = [0u64; 3];
        for part in &mut parts {
            *part = numbers
                .next()
                .and_then(|n| number(n, PART_BOUND))
                .ok_or_else(no)?;
        }
        if numbers.next().is_some() {
            return Err(no());
        }
        let mut identifiers = Vec::new();
        for id in pre.into_iter().flat_map(|pre| pre.split('.')) {
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(no());
            }
            identifiers.push(if id.bytes().all(|b| b.is_ascii_digit()) {
                Identifier::Numeric(number(id, u64::MAX).ok_or_else(no)?)
            } else {
                Identifier::Text(id.to_owned())
            });
        }
        Ok(Self {
            text: tag.to_owned(),
            parts,
            pre: identifiers,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// True for a tag without a pre-release part.
    pub fn is_stable(&self) -> bool {
        self.pre.is_empty()
    }

    /// `major * 10^12 + minor * 10^6 + patch`. It ignores the pre-release part.
    pub fn seq(&self) -> u64 {
        self.parts[0] * PART_BOUND * PART_BOUND + self.parts[1] * PART_BOUND + self.parts[2]
    }

    /// Semver 2.0.0 precedence.
    pub fn precedence(&self, other: &Self) -> Ordering {
        let core = self.parts.cmp(&other.parts);
        if core != Ordering::Equal {
            return core;
        }
        match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Greater,
            (false, true) => return Ordering::Less,
            (false, false) => {}
        }
        for (a, b) in self.pre.iter().zip(&other.pre) {
            let order = a.precedence(b);
            if order != Ordering::Equal {
                return order;
            }
        }
        self.pre.len().cmp(&other.pre.len())
    }
}

impl std::fmt::Display for ReleaseTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// The order rule of a signed handoff. `own_build` says that the entry names the sender's own
/// MEASUREMENT for the sender's product.
///
/// The same tag passes only as the sender's own build. A stable sender accepts a stable tag
/// with a strictly greater `seq`, and no pre-release tag. A pre-release sender accepts a tag of
/// strictly higher precedence. The successor is never below `min_release`.
pub fn check_succession(
    sender: &ReleaseTag,
    successor: &ReleaseTag,
    own_build: bool,
    min_release: &ReleaseTag,
) -> Result<()> {
    if successor.precedence(min_release) == Ordering::Less {
        return bad(format!(
            "{successor} is below the lowest release {min_release} that may hold this identity"
        ));
    }
    if successor.as_str() == sender.as_str() {
        if own_build {
            return Ok(());
        }
        return bad(format!(
            "the entry names {successor}, this release, with another MEASUREMENT"
        ));
    }
    if own_build {
        return bad(format!(
            "the entry names the MEASUREMENT of {sender} under the tag {successor}"
        ));
    }
    if sender.is_stable() {
        if !successor.is_stable() {
            return bad(format!(
                "the pre-release {successor} never succeeds the stable {sender}"
            ));
        }
        if successor.seq() <= sender.seq() {
            return bad(format!("{successor} is not newer than {sender}"));
        }
        return Ok(());
    }
    if successor.precedence(sender) != Ordering::Greater {
        return bad(format!("{successor} is not newer than {sender}"));
    }
    Ok(())
}

/// The JSON form of a TCB in an entry. Turin alone has `fmc`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTcb {
    bootloader: u8,
    #[serde(default)]
    fmc: Option<u8>,
    microcode: u8,
    snp: u8,
    tee: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    chips: BTreeMap<String, Vec<String>>,
    genesis_id: String,
    measurements: BTreeMap<String, String>,
    min_tcb: BTreeMap<String, RawTcb>,
    policy: String,
    release: String,
    seq: u64,
    sums_sha256: String,
    v: u32,
}

/// What a successor entry says about one product.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductEntry {
    pub product: Product,
    pub measurement: [u8; 48],
    /// The chips of this product that may hold the identity, sorted. Empty when the entry
    /// names the MEASUREMENT and no chip.
    pub chips: Vec<[u8; 64]>,
    /// Raises the sender's floor for this product. Present exactly when `chips` is not empty.
    pub min_tcb: Option<Tcb>,
}

/// Successor entry v1: a release that may hold one identity on named chips.
/// `{chips, genesis_id, measurements, min_tcb, policy, release, seq, sums_sha256, v}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuccessorEntry {
    /// 32 lowercase hex characters: the identity that the entry is for.
    pub genesis_id: String,
    pub release: ReleaseTag,
    /// One per product, sorted by [`product_key`].
    pub products: Vec<ProductEntry>,
    pub policy: GuestPolicy,
    /// SHA-256 of the release's `SHA256SUMS`, the file that the release workflow signs.
    pub sums_sha256: [u8; 32],
}

fn tcb_json(tcb: &Tcb) -> String {
    let fmc = tcb
        .fmc
        .map(|f| format!(r#""fmc":{f},"#))
        .unwrap_or_default();
    format!(
        r#"{{"bootloader":{},{fmc}"microcode":{},"snp":{},"tee":{}}}"#,
        tcb.bootloader, tcb.microcode, tcb.snp, tcb.tee
    )
}

impl SuccessorEntry {
    /// Checks the rules that the type does not carry: a product at most once and in order,
    /// chips sorted without repeats, at least one chip, a floor in the layout of each product
    /// that has chips, and a confidential policy.
    pub fn validate(&self) -> Result<()> {
        if !is_lower_hex(&self.genesis_id, 32) {
            return bad("genesis_id must be 32 lowercase hex characters");
        }
        self.policy.check_confidential()?;
        if self.products.is_empty() {
            return bad("the entry names no MEASUREMENT");
        }
        let keys: Vec<&str> = self
            .products
            .iter()
            .map(|p| product_key(p.product))
            .collect();
        if !keys.windows(2).all(|w| w[0] < w[1]) {
            return bad("the products are not sorted or repeat");
        }
        for p in &self.products {
            if !p.chips.windows(2).all(|w| w[0] < w[1]) {
                return bad("the chips are not sorted or repeat");
            }
            match &p.min_tcb {
                Some(_) if p.chips.is_empty() => return bad("a min_tcb without chips"),
                None if !p.chips.is_empty() => return bad("chips without a min_tcb"),
                Some(tcb) if tcb.fmc.is_some() != p.product.has_fmc() => {
                    return bad("a min_tcb in the layout of another product");
                }
                _ => {}
            }
        }
        if self.products.iter().all(|p| p.chips.is_empty()) {
            return bad("the entry names no chip");
        }
        Ok(())
    }

    /// The RFC 8785 canonical JSON bytes: sorted keys, no whitespace.
    pub fn canonical_json(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let with_chips = || self.products.iter().filter(|p| !p.chips.is_empty());
        let chips: Vec<String> = with_chips()
            .map(|p| {
                let list: Vec<String> = p
                    .chips
                    .iter()
                    .map(|c| format!("\"{}\"", hex::encode(c)))
                    .collect();
                format!("\"{}\":[{}]", product_key(p.product), list.join(","))
            })
            .collect();
        let measurements: Vec<String> = self
            .products
            .iter()
            .map(|p| {
                format!(
                    "\"{}\":\"{}\"",
                    product_key(p.product),
                    hex::encode(p.measurement)
                )
            })
            .collect();
        let min_tcb: Vec<String> = with_chips()
            .filter_map(|p| {
                Some(format!(
                    "\"{}\":{}",
                    product_key(p.product),
                    tcb_json(p.min_tcb.as_ref()?)
                ))
            })
            .collect();
        let json = format!(
            r#"{{"chips":{{{}}},"genesis_id":"{}","measurements":{{{}}},"min_tcb":{{{}}},"policy":"{}","release":"{}","seq":{},"sums_sha256":"{}","v":{VERSION}}}"#,
            chips.join(","),
            self.genesis_id,
            measurements.join(","),
            min_tcb.join(","),
            self.policy,
            self.release,
            self.release.seq(),
            hex::encode(self.sums_sha256),
        )
        .into_bytes();
        if json.len() > MAX_ENTRY_LEN {
            return bad("the entry is too long");
        }
        Ok(json)
    }

    /// Parses an entry and requires the input to be exactly its canonical form. `seq` must be
    /// the value that the tag gives.
    pub fn from_canonical_json(json: &[u8]) -> Result<Self> {
        if json.len() > MAX_ENTRY_LEN {
            return bad("the entry is too long");
        }
        let raw: RawEntry =
            serde_json::from_slice(json).map_err(|e| Error::Handoff(format!("entry: {e}")))?;
        if raw.v != VERSION {
            return bad(format!("unknown entry version {}", raw.v));
        }
        let release = ReleaseTag::parse(&raw.release)?;
        if raw.seq != release.seq() {
            return bad(format!("seq {} is not the seq of {release}", raw.seq));
        }
        let mut sums_sha256 = [0u8; 32];
        if !is_lower_hex(&raw.sums_sha256, 64)
            || hex::decode_to_slice(&raw.sums_sha256, &mut sums_sha256).is_err()
        {
            return bad("sums_sha256 must be 64 lowercase hex characters");
        }
        for key in raw.chips.keys().chain(raw.min_tcb.keys()) {
            if !raw.measurements.contains_key(key) {
                return bad(format!("{key} has chips or a min_tcb and no MEASUREMENT"));
            }
        }
        let mut products = Vec::new();
        for (key, hex_m) in &raw.measurements {
            let product = key_product(key)?;
            let mut measurement = [0u8; 48];
            if !is_lower_hex(hex_m, 96) || hex::decode_to_slice(hex_m, &mut measurement).is_err() {
                return bad("a MEASUREMENT must be 96 lowercase hex characters");
            }
            let mut chips = Vec::new();
            for hex_c in raw.chips.get(key).into_iter().flatten() {
                let mut chip = [0u8; 64];
                if !is_lower_hex(hex_c, 128) || hex::decode_to_slice(hex_c, &mut chip).is_err() {
                    return bad("a chip must be 128 lowercase hex characters");
                }
                chips.push(chip);
            }
            let min_tcb = raw.min_tcb.get(key).map(|t| Tcb {
                bootloader: t.bootloader,
                tee: t.tee,
                snp: t.snp,
                microcode: t.microcode,
                fmc: t.fmc,
            });
            products.push(ProductEntry {
                product,
                measurement,
                chips,
                min_tcb,
            });
        }
        let entry = Self {
            genesis_id: raw.genesis_id,
            release,
            products,
            policy: raw.policy.parse()?,
            sums_sha256,
        };
        if entry.canonical_json()? != json {
            return bad("the entry is not in canonical form");
        }
        Ok(entry)
    }

    /// `SHA-512("triton-kbs/v1 successor" || canonical JSON)`: the value in the record doc.
    pub fn hash(&self) -> Result<[u8; 64]> {
        Ok(sha512(ENTRY_DOMAIN, &self.canonical_json()?))
    }

    /// The bytes that the approval key signs: the prefix, then the canonical entry.
    pub fn approval_message(&self) -> Result<Vec<u8>> {
        Ok([APPROVAL_DOMAIN, &self.canonical_json()?].concat())
    }

    /// Verifies the approval: a raw 96-byte `R || S` ECDSA P-384 signature with SHA-384 over
    /// [`SuccessorEntry::approval_message`].
    pub fn verify_approval(&self, key: &VerifyingKey, signature: &[u8]) -> Result<()> {
        if signature.len() != APPROVAL_LEN {
            return bad("the approval signature is not 96 bytes");
        }
        let signature = Signature::from_slice(signature)
            .map_err(|_| Error::Handoff("the approval signature is malformed".into()))?;
        // One approval has one encoding: the form with S above half the order is refused.
        if signature.normalize_s() != signature {
            return bad("the approval signature has a high S");
        }
        key.verify(&self.approval_message()?, &signature)
            .map_err(|_| Error::Handoff("the approval signature does not verify".into()))
    }

    /// What the entry says about `product`.
    pub fn product(&self, product: Product) -> Option<&ProductEntry> {
        self.products.iter().find(|p| p.product == product)
    }

    /// Checks that the entry names exactly the MEASUREMENTs and the policy of the release's
    /// `measurements.json`.
    pub fn check_measurements(&self, release: &crate::release::Measurements) -> Result<()> {
        let mut published = release.products.clone();
        published.sort_by_key(|(p, _)| product_key(*p));
        let named: Vec<(Product, [u8; 48])> = self
            .products
            .iter()
            .map(|p| (p.product, p.measurement))
            .collect();
        if named != published {
            return bad("the entry does not name the MEASUREMENTs of the release");
        }
        if self.policy != release.policy {
            return bad("the entry does not name the policy of the release");
        }
        Ok(())
    }
}

/// The offer of a receiver: `{genesis_id, handoff_authority, hpke_pub, nonce, release, v}`.
/// Its report binds it. `hpke_pub` is the key that the sender seals to, and `handoff_authority`
/// is the hash of the receiver build's authority descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub genesis_id: String,
    pub handoff_authority: String,
    /// Unpadded base64url of the DER SubjectPublicKeyInfo of a P-384 key.
    pub hpke_pub: String,
    /// 64 lowercase hex characters: the sender's nonce.
    pub nonce: String,
    pub release: String,
    pub v: u32,
}

impl Offer {
    pub fn validate(&self) -> Result<()> {
        if self.v != VERSION {
            return bad(format!("unknown offer version {}", self.v));
        }
        if !is_lower_hex(&self.genesis_id, 32) {
            return bad("genesis_id must be 32 lowercase hex characters");
        }
        if !is_lower_hex(&self.handoff_authority, 128) {
            return bad("handoff_authority must be 128 lowercase hex characters");
        }
        if !is_lower_hex(&self.nonce, 64) {
            return bad("nonce must be 64 lowercase hex characters");
        }
        if !is_b64url(&self.hpke_pub, 256) {
            return bad("hpke_pub must be unpadded base64url");
        }
        ReleaseTag::parse(&self.release).map(drop)
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>> {
        self.validate()?;
        Ok(format!(
            r#"{{"genesis_id":"{}","handoff_authority":"{}","hpke_pub":"{}","nonce":"{}","release":"{}","v":{}}}"#,
            self.genesis_id, self.handoff_authority, self.hpke_pub, self.nonce, self.release, self.v
        )
        .into_bytes())
    }

    pub fn from_canonical_json(json: &[u8]) -> Result<Self> {
        if json.len() > MAX_OFFER_LEN {
            return bad("the offer is too long");
        }
        let offer: Self =
            serde_json::from_slice(json).map_err(|e| Error::Handoff(format!("offer: {e}")))?;
        if offer.canonical_json()? != json {
            return bad("the offer is not in canonical form");
        }
        Ok(offer)
    }

    /// `SHA-512("triton-kbs/v1 handoff-offer" || canonical JSON)`: the receiver's REPORT_DATA.
    pub fn report_data(&self) -> Result<[u8; 64]> {
        Ok(sha512(OFFER_DOMAIN, &self.canonical_json()?))
    }

    /// The nonce bytes.
    pub fn nonce(&self) -> Result<[u8; 32]> {
        let mut nonce = [0u8; 32];
        hex::decode_to_slice(&self.nonce, &mut nonce)
            .map_err(|_| Error::Handoff("nonce must be 64 lowercase hex characters".into()))?;
        Ok(nonce)
    }

    /// The DER SubjectPublicKeyInfo of the HPKE key.
    pub fn hpke_spki(&self) -> Result<Vec<u8>> {
        URL_SAFE_NO_PAD
            .decode(&self.hpke_pub)
            .map_err(|_| Error::Handoff("hpke_pub must be unpadded base64url".into()))
    }
}

/// The sender in a record: `{chip_id, measurement, release}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordFrom {
    pub chip_id: String,
    pub measurement: String,
    pub release: String,
}

/// The receiver in a record: `{chip_id, handoff_authority, hpke_pub, measurement, release}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordTo {
    pub chip_id: String,
    /// The hash of the receiver build's authority descriptor, from its offer.
    pub handoff_authority: String,
    pub hpke_pub: String,
    pub measurement: String,
    pub release: String,
}

/// The public record of one handoff:
/// `{ca_epoch, entry, from, generation, genesis, grants, parent, to, v}`. `entry` is the hash
/// of the successor entry, or empty for a handoff to the sender's own build. `generation` and
/// `grants` are the values that the receiver continues from. `parent` is the sender's chain
/// head: the genesis hash at generation 0.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub ca_epoch: u32,
    pub entry: String,
    pub from: RecordFrom,
    pub generation: u64,
    pub genesis: String,
    pub grants: u64,
    pub parent: String,
    pub to: RecordTo,
    pub v: u32,
}

impl Record {
    pub fn validate(&self) -> Result<()> {
        if self.v != VERSION {
            return bad(format!("unknown record version {}", self.v));
        }
        if !self.entry.is_empty() && !is_lower_hex(&self.entry, 128) {
            return bad("entry must be empty or 128 lowercase hex characters");
        }
        for (name, value, len) in [
            ("genesis", &self.genesis, 128),
            ("parent", &self.parent, 128),
            ("from.chip_id", &self.from.chip_id, 128),
            ("from.measurement", &self.from.measurement, 96),
            ("to.chip_id", &self.to.chip_id, 128),
            ("to.measurement", &self.to.measurement, 96),
            ("to.handoff_authority", &self.to.handoff_authority, 128),
        ] {
            if !is_lower_hex(value, len) {
                return bad(format!("{name} must be {len} lowercase hex characters"));
            }
        }
        if !is_b64url(&self.to.hpke_pub, 256) {
            return bad("to.hpke_pub must be unpadded base64url");
        }
        if self.generation == 0 || self.grants == 0 {
            return bad("a record has a generation and a grant count above 0");
        }
        ReleaseTag::parse(&self.from.release)?;
        ReleaseTag::parse(&self.to.release).map(drop)
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let json = format!(
            r#"{{"ca_epoch":{},"entry":"{}","from":{{"chip_id":"{}","measurement":"{}","release":"{}"}},"generation":{},"genesis":"{}","grants":{},"parent":"{}","to":{{"chip_id":"{}","handoff_authority":"{}","hpke_pub":"{}","measurement":"{}","release":"{}"}},"v":{}}}"#,
            self.ca_epoch,
            self.entry,
            self.from.chip_id,
            self.from.measurement,
            self.from.release,
            self.generation,
            self.genesis,
            self.grants,
            self.parent,
            self.to.chip_id,
            self.to.handoff_authority,
            self.to.hpke_pub,
            self.to.measurement,
            self.to.release,
            self.v,
        )
        .into_bytes();
        if json.len() > MAX_RECORD_LEN {
            return bad("the record is too long");
        }
        Ok(json)
    }

    pub fn from_canonical_json(json: &[u8]) -> Result<Self> {
        if json.len() > MAX_RECORD_LEN {
            return bad("the record is too long");
        }
        let record: Self =
            serde_json::from_slice(json).map_err(|e| Error::Handoff(format!("record: {e}")))?;
        if record.canonical_json()? != json {
            return bad("the record is not in canonical form");
        }
        Ok(record)
    }

    /// `SHA-512("triton-kbs/v1 handoff-record" || canonical JSON)`: the next chain head.
    pub fn hash(&self) -> Result<[u8; 64]> {
        Ok(sha512(RECORD_DOMAIN, &self.canonical_json()?))
    }

    /// `SHA-512("triton-kbs/v1 handoff-grant" || canonical JSON)`: the REPORT_DATA of the
    /// sender's grant report.
    pub fn grant_report_data(&self) -> Result<[u8; 64]> {
        Ok(sha512(GRANT_DOMAIN, &self.canonical_json()?))
    }

    /// `SHA-512("triton-kbs/v1 handoff-accept" || record hash)`: the REPORT_DATA of the
    /// receiver's acceptance report.
    pub fn accept_report_data(&self) -> Result<[u8; 64]> {
        Ok(sha512(ACCEPT_DOMAIN, &self.hash()?))
    }
}

pub mod adopt;
pub mod chain;

#[cfg(test)]
mod tests;
