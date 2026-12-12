//! The trust document: an unsigned series hint, and data that the offline approval key signs.
//! The signed data adds genesis pins, revocations and minimums. It only tightens a check.
//! This client stores each verified sequence and never accepts an earlier one.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{Context as _, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::ecdsa::signature::Verifier as _;
use p384::ecdsa::{Signature, VerifyingKey};
use p384::pkcs8::EncodePublicKey as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha384, Sha512};
use triton_attest::handoff::{APPROVAL_LEN, product_key};
use triton_attest::{Product, Tcb};

use crate::machine::store;

/// The prefix of the signed bytes. No other message of the approval key starts with it.
pub const DOMAIN: &[u8] = b"triton-kbs/v1 trust-document";
/// The longest signed part. The document that carries it stays under the read limit.
pub const MAX_SIGNED_LEN: usize = 32 * 1024;
/// The latest `not_after`: the last second of the year 9999, which still prints as a date.
pub const MAX_NOT_AFTER: u64 = 253_402_300_799;
/// How long a verified copy on disk stands in for a document that cannot be read.
pub const MAX_CACHE_AGE: Duration = Duration::from_secs(7 * 24 * 3600);

const FILE: &str = "trust.json";
const LOCK: &str = "trust.lock";
/// The folders above the key folder that this client owns: trust, kbs, triton and their parent.
const OWN_DEPTH: usize = 4;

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
    /// The revoked KBS release tags, sorted.
    #[serde(default)]
    pub revoked: Vec<String>,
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
        for tag in &self.revoked {
            triton_attest::allowlist::check_release_tag(tag).context("revoked")?;
        }
        ensure!(
            self.revoked.windows(2).all(|w| w[0] < w[1]),
            "revoked is not sorted, or it names a tag twice"
        );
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

    /// The folder name of this trust root: 32 hex characters of the SHA-384 of the key.
    fn folder(&self) -> anyhow::Result<String> {
        let der = self.key.to_public_key_der().context("encode the key")?;
        Ok(hex::encode(&Sha384::digest(der.as_bytes())[..16]))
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

/// Everything signed that this client has verified, united. It only grows, except the pod
/// templates: they are the list of the newest document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    #[serde(default)]
    pub genesis: BTreeMap<String, String>,
    #[serde(default)]
    pub genesis_release_sums: BTreeMap<String, String>,
    #[serde(default)]
    pub min_generation: BTreeMap<String, u64>,
    #[serde(default)]
    pub min_tcb: BTreeMap<String, Min>,
    #[serde(default)]
    pub pod_templates: Vec<String>,
    #[serde(default)]
    pub revoked: BTreeSet<String>,
}

impl Held {
    /// Adds `signed`. A genesis that differs from a held one is an error.
    fn absorb(&mut self, signed: &Signed, path: &Path, url: &str) -> anyhow::Result<()> {
        for (label, hash) in &signed.genesis {
            match self.genesis.get(label) {
                Some(held) if held != hash => bail!(
                    "the trust document {url} gives genesis {hash} for KBS series {label}, \
                     and this client recorded {held} for it in {}: the genesis of a series never \
                     changes",
                    path.display()
                ),
                _ => drop(self.genesis.insert(label.clone(), hash.clone())),
            }
        }
        for (label, sums) in &signed.genesis_release_sums {
            match self.genesis_release_sums.get(label) {
                Some(held) if held != sums => bail!(
                    "the trust document {url} gives the SHA256SUMS hash {sums} for the genesis \
                     release of KBS series {label}, and this client recorded {held} for it in \
                     {}: the genesis release of a series never changes",
                    path.display()
                ),
                _ => drop(
                    self.genesis_release_sums
                        .insert(label.clone(), sums.clone()),
                ),
            }
        }
        for (label, min) in &signed.min_generation {
            let held = self.min_generation.entry(label.clone()).or_insert(0);
            *held = (*held).max(*min);
        }
        for (product, min) in &signed.min_tcb {
            let held = self.min_tcb.entry(product.clone()).or_insert(*min);
            *held = held.raised(*min);
        }
        self.pod_templates.clone_from(&signed.pod_templates);
        self.revoked.extend(signed.revoked.iter().cloned());
        Ok(())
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
}

/// The file of one trust root: the last verified document and everything held.
#[derive(Serialize, Deserialize)]
struct State {
    seq: u64,
    sha512: String,
    fetched_at: u64,
    signed: String,
    signature: String,
    held: Held,
    /// The last series hint that a document gave. It is unsigned and only selects a label.
    #[serde(default)]
    hint: Option<String>,
}

/// Why a run has no document to verify. The copy on disk may stand in.
struct Unreadable(String);

/// `$XDG_DATA_HOME/triton/kbs/trust`, beside the generation floors.
pub fn root() -> anyhow::Result<PathBuf> {
    Ok(super::floor::root()?.join("trust"))
}

fn sync_dir(dir: &Path) -> anyhow::Result<()> {
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("sync {}", dir.display()))
}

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

/// The signed data that this run stands on. `fetched` is the body of the document at `url`,
/// or why the read failed. It stores a verified document under `root` and never accepts an
/// earlier sequence. The second value is the series hint: of this body, or else the stored one.
pub fn settle(
    fetched: anyhow::Result<Vec<u8>>,
    key: &Key,
    url: &str,
    root: &Path,
    now: u64,
) -> anyhow::Result<(Held, Option<String>)> {
    let dir = root.join(key.folder()?);
    let created: Vec<&Path> = dir.ancestors().take_while(|p| !p.exists()).collect();
    store::create_private_dir(&dir)?;
    for parent in created.iter().filter_map(|p| p.parent()) {
        sync_dir(parent)?;
    }
    // Another run may have created the folders just now and not synced them yet.
    for parent in dir.ancestors().skip(1).take(OWN_DEPTH) {
        sync_dir(parent)?;
    }
    let lock = std::fs::File::create(dir.join(LOCK))
        .with_context(|| format!("create {}", dir.join(LOCK).display()))?;
    lock.lock()
        .with_context(|| format!("lock {}", dir.join(LOCK).display()))?;
    let path = dir.join(FILE);
    let state: Option<State> = match std::fs::read(&path) {
        Ok(b) => {
            Some(serde_json::from_slice(&b).with_context(|| format!("parse {}", path.display()))?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    let fresh = fetched
        .as_ref()
        .ok()
        .and_then(|body| super::series::hint_of(body).ok());
    let hint = fresh.or_else(|| state.as_ref().and_then(|s| s.hint.clone()));
    let read = match fetched {
        Ok(body) => parts(&body),
        Err(e) => Err(Unreadable(format!("{e:#}"))),
    };
    let read = match read {
        Ok((signed, signature)) => {
            let (canonical, parsed) = verified(key, &signed, &signature, url)?;
            match expired(&parsed, now) {
                Some(end) => Err(Unreadable(format!("the document expired on {}", date(end)))),
                None => Ok((signed, signature, canonical, parsed)),
            }
        }
        Err(e) => Err(e),
    };
    match read {
        Ok((signed, signature, canonical, parsed)) => {
            let sha512 = hex::encode(Sha512::digest(&canonical));
            let mut held = Held::default();
            if let Some(state) = &state {
                let (n, m) = (parsed.seq, state.seq);
                ensure!(
                    n >= m,
                    "the trust document {url} has sequence {n}, below sequence {m} that \
                     this client recorded in {}: the document is rolled back",
                    path.display()
                );
                ensure!(
                    n > m || sha512 == state.sha512,
                    "the trust document {url} has sequence {n} with other content than the \
                     copy of sequence {n} in {}: one sequence number has one document",
                    path.display()
                );
                held = state.held.clone();
            }
            held.absorb(&parsed, &path, url)?;
            let next = State {
                seq: parsed.seq,
                sha512,
                fetched_at: now,
                signed,
                signature,
                held: held.clone(),
                hint: hint.clone(),
            };
            let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
            serde_json::to_writer(&mut tmp, &next)?;
            tmp.as_file().sync_all()?;
            tmp.persist(&path)
                .with_context(|| format!("write {}", path.display()))?;
            // The rename is durable before this run trusts the document.
            sync_dir(&dir)?;
            Ok((held, hint))
        }
        Err(Unreadable(cause)) => {
            let Some(state) = state else {
                bail!(
                    "cannot read the trust document {url}: {cause}. This client holds no \
                     verified copy, so it knows no revocations and no genesis pins. Restore the \
                     connection to {url} and run the command again"
                );
            };
            let (_, copy) = verified(key, &state.signed, &state.signature, url)
                .with_context(|| format!("the copy in {}", path.display()))?;
            if let Some(end) = expired(&copy, now) {
                bail!(
                    "cannot read the trust document {url}: {cause}. The copy on this \
                     client expired on {}. Restore the connection to {url} and run the \
                     command again",
                    date(end)
                );
            }
            // A copy from the future has no known age, so it counts as too old.
            let age = now.checked_sub(state.fetched_at);
            let limit = MAX_CACHE_AGE.as_secs();
            match age {
                Some(age) if age <= limit => {
                    eprintln!(
                        "triton: cannot read the trust document {url}: {cause}. Using the \
                         copy of sequence {} that this client verified {} hours ago",
                        state.seq,
                        age / 3600
                    );
                    Ok((state.held, hint))
                }
                Some(age) => bail!(
                    "cannot read the trust document {url}: {cause}. The copy on this \
                     client is {} days old, and the limit is {} days. Restore the connection to \
                     {url} and run the command again",
                    age / 86400,
                    limit / 86400
                ),
                None => bail!(
                    "cannot read the trust document {url}: {cause}. The copy on this \
                     client has a time in the future, {}, so its age is unknown. Check the \
                     clock of this computer, restore the connection to {url} and run the \
                     command again",
                    date(state.fetched_at)
                ),
            }
        }
    }
}

/// Everything held now: the copy under `root` as another run may have left it, joined with
/// `held` of this run. A copy that is missing, unreadable or unverified stops the run.
pub fn reread(key: &Key, url: &str, root: &Path, held: &Held) -> anyhow::Result<Held> {
    let dir = root.join(key.folder()?);
    let path = dir.join(FILE);
    let gone = || {
        format!(
            "cannot read {} again, the verified copy of the trust document {url} that this \
             run stands on. Run the command again",
            path.display()
        )
    };
    let lock = std::fs::File::open(dir.join(LOCK)).with_context(gone)?;
    lock.lock().with_context(gone)?;
    let state: State =
        serde_json::from_slice(&std::fs::read(&path).with_context(gone)?).with_context(gone)?;
    let (_, copy) = verified(key, &state.signed, &state.signature, url).with_context(gone)?;
    let mut now = state.held;
    now.absorb(&copy, &path, url)?;
    let own = Signed {
        genesis: held.genesis.clone(),
        genesis_release_sums: held.genesis_release_sums.clone(),
        min_generation: held.min_generation.clone(),
        min_tcb: held.min_tcb.clone(),
        not_after: None,
        pod_templates: now.pod_templates.clone(),
        revoked: held.revoked.iter().cloned().collect(),
        seq: state.seq,
        v: 1,
    };
    now.absorb(&own, &path, url)?;
    Ok(now)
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
    check_templates(&previous.pod_templates, &next.pod_templates)?;
    for tag in &previous.revoked {
        ensure!(
            next.revoked.contains(tag),
            "the revocation of {tag} is missing: a revocation never disappears"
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

    pub fn signed(seq: u64) -> Signed {
        Signed {
            genesis: BTreeMap::new(),
            genesis_release_sums: BTreeMap::new(),
            min_generation: BTreeMap::new(),
            min_tcb: BTreeMap::new(),
            not_after: None,
            pod_templates: Vec::new(),
            revoked: Vec::new(),
            seq,
            v: 1,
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
        s.revoked = vec!["kbs-v0.1.0".into()];
        s
    }

    fn file(root: &Path) -> PathBuf {
        root.join(key().folder().unwrap()).join(FILE)
    }

    fn settle_at(root: &Path, body: Option<Vec<u8>>, now: u64) -> anyhow::Result<Held> {
        settle(body.context("connection refused"), &key(), URL, root, now).map(|s| s.0)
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
                r#"{{"genesis":{{"a":"{G1}"}},"min_generation":{{"a":3}},"min_tcb":{{"milan":{{"bl":4,"snp":20,"tee":0,"ucode":200}},"turin":{{"bl":4,"fmc":1,"snp":20,"tee":0,"ucode":70}}}},"not_after":1800000000,"revoked":["kbs-v0.1.0"],"seq":7,"v":1}}"#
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
                r#"{{"genesis":{{"a":"{G1}"}},"genesis_release_sums":{{"a":"{}"}},"min_generation":{{}},"min_tcb":{{}},"revoked":[],"seq":1,"v":1}}"#,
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
                r#"{{"genesis":{{}},"min_generation":{{}},"min_tcb":{{}},"pod_templates":["{}","{}"],"revoked":[],"seq":1,"v":1}}"#,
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
        let empty = empty.replace("\"revoked\"", "\"pod_templates\":[],\"revoked\"");
        assert!(Signed::from_canonical_json(empty.as_bytes()).is_err());
        // Without an expiry the key is absent.
        let plain = signed(1).canonical_json().unwrap();
        assert_eq!(
            plain,
            br#"{"genesis":{},"min_generation":{},"min_tcb":{},"revoked":[],"seq":1,"v":1}"#
        );
        // Other bytes of the same value, an unknown key and bad values are refused.
        let text = String::from_utf8(plain).unwrap();
        for bad in [
            text.replace(",\"seq\"", ", \"seq\""),
            text.replace("\"v\":1", "\"v\":1,\"x\":0"),
            text.replace("\"v\":1", "\"v\":2"),
            text.replace("\"seq\":1", "\"seq\":0"),
            text.replace("\"revoked\"", "\"not_after\":253402300800,\"revoked\""),
            text.replace(
                "\"revoked\"",
                "\"not_after\":18446744073709551615,\"revoked\"",
            ),
            text.replace("\"revoked\":[]", "\"revoked\":[\"v1\"]"),
            text.replace(
                "\"revoked\":[]",
                "\"revoked\":[\"kbs-v0.2.0\",\"kbs-v0.1.0\"]",
            ),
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
    fn a_verified_document_is_stored_and_its_data_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let held = settle_at(dir.path(), Some(body(&full(1))), NOW).unwrap();
        assert_eq!(held.pins(), [("a", G1)]);
        assert_eq!(held.min_generation["a"], 3);
        assert_eq!(held.minimums().unwrap(), [(Product::Milan, min(200).tcb())]);
        assert!(held.revoked.contains("kbs-v0.1.0"));
        let state: State =
            serde_json::from_slice(&std::fs::read(file(dir.path())).unwrap()).unwrap();
        assert_eq!((state.seq, state.fetched_at), (1, NOW));
        // The same document again is accepted, and it renews the time of the copy.
        settle_at(dir.path(), Some(body(&full(1))), NOW + 5).unwrap();
        let state: State =
            serde_json::from_slice(&std::fs::read(file(dir.path())).unwrap()).unwrap();
        assert_eq!((state.seq, state.fetched_at), (1, NOW + 5));
    }

    #[test]
    fn a_later_sequence_only_tightens() {
        let dir = tempfile::tempdir().unwrap();
        settle_at(dir.path(), Some(body(&full(1))), NOW).unwrap();
        // Sequence 2 drops the revocation and the minimums, and adds series b.
        let mut next = signed(2);
        next.genesis.insert("b".into(), G2.into());
        next.min_generation.insert("a".into(), 1);
        next.min_tcb
            .insert("milan".into(), Min { bl: 9, ..min(100) });
        next.revoked = vec!["kbs-v0.2.0".into()];
        let held = settle_at(dir.path(), Some(body(&next)), NOW).unwrap();
        assert_eq!(held.pins(), [("a", G1), ("b", G2)]);
        assert_eq!(held.min_generation["a"], 3);
        assert_eq!(held.min_tcb["milan"], Min { bl: 9, ..min(200) });
        let revoked: Vec<&str> = held.revoked.iter().map(String::as_str).collect();
        assert_eq!(revoked, ["kbs-v0.1.0", "kbs-v0.2.0"]);
        // A run without the network stands on the same united data.
        assert_eq!(settle_at(dir.path(), None, NOW).unwrap(), held);
    }

    #[test]
    fn the_hash_of_a_genesis_release_is_held_and_never_changes() {
        let dir = tempfile::tempdir().unwrap();
        let with = |seq: u64, sums: Option<&str>| {
            let mut s = full(seq);
            if let Some(sums) = sums {
                s.genesis_release_sums.insert("a".into(), sums.repeat(32));
            }
            body(&s)
        };
        // A later document may add the hash.
        settle_at(dir.path(), Some(with(1, None)), NOW).unwrap();
        let held = settle_at(dir.path(), Some(with(2, Some("0a"))), NOW).unwrap();
        assert_eq!(held.genesis_release_sums["a"], "0a".repeat(32));
        let before = std::fs::read(file(dir.path())).unwrap();
        // Another hash for the series stops, and the copy stays.
        let err = settle_at(dir.path(), Some(with(3, Some("0b"))), NOW).unwrap_err();
        assert!(
            err.to_string()
                .contains("the genesis release of a series never changes"),
            "{err}"
        );
        assert_eq!(std::fs::read(file(dir.path())).unwrap(), before);
        // A document without the hash does not remove it from what this client holds.
        let held = settle_at(dir.path(), Some(with(3, None)), NOW).unwrap();
        assert_eq!(held.genesis_release_sums["a"], "0a".repeat(32));
    }

    #[test]
    fn the_pod_templates_are_the_list_of_the_newest_document() {
        let dir = tempfile::tempdir().unwrap();
        let with = |seq: u64, list: &[&str]| {
            let mut s = full(seq);
            s.pod_templates = list.iter().map(|h| h.repeat(48)).collect();
            Some(body(&s))
        };
        let list = |held: Held| held.pod_templates;
        let (a, b) = ("0a".repeat(48), "0b".repeat(48));
        let held = settle_at(dir.path(), with(1, &["0a", "0b"]), NOW).unwrap();
        assert_eq!(list(held), [a, b.clone()]);
        // A removal takes effect: the list is not united with the earlier one.
        let held = settle_at(dir.path(), with(2, &["0b"]), NOW).unwrap();
        assert_eq!(list(held), std::slice::from_ref(&b));
        // Without the network the list of the stored document stands.
        assert_eq!(list(settle_at(dir.path(), None, NOW).unwrap()), [b]);
        // The earlier document is a rollback, so its list never returns.
        assert!(settle_at(dir.path(), with(1, &["0a", "0b"]), NOW).is_err());
        // The other signed data stays united.
        let held = settle_at(dir.path(), with(3, &[]), NOW).unwrap();
        assert!(held.pod_templates.is_empty() && held.revoked.contains("kbs-v0.1.0"));
    }

    #[test]
    fn a_response_that_does_not_verify_changes_nothing_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        settle_at(dir.path(), Some(body(&full(5))), NOW).unwrap();
        let before = std::fs::read(file(dir.path())).unwrap();
        let mut changed = full(6);
        changed.genesis.insert("a".into(), G2.into());
        let mut other = full(5);
        other.revoked.clear();
        let spaced =
            br#"{"genesis":{},"min_generation":{},"min_tcb":{},"revoked":[], "seq":9,"v":1}"#;
        let cases: [(&str, Vec<u8>); 7] = [
            ("below sequence 5", body(&signed(4))),
            ("one sequence number has one document", body(&other)),
            ("the genesis of a series never changes", body(&changed)),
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
            let err = settle_at(dir.path(), Some(response), NOW).unwrap_err();
            assert!(format!("{err:#}").contains(want), "{want}: {err:#}");
            assert_eq!(std::fs::read(file(dir.path())).unwrap(), before, "{want}");
        }
        // The same responses leave a client without a copy without one.
        let fresh = tempfile::tempdir().unwrap();
        assert!(settle_at(fresh.path(), Some(body_of(spaced, DOMAIN)), NOW).is_err());
        assert!(!file(fresh.path()).exists());
    }

    #[test]
    fn an_unreadable_document_falls_back_to_a_fresh_copy_only() {
        let dir = tempfile::tempdir().unwrap();
        let stripped = br#"{"series":"a"}"#.to_vec();
        let unreadable = [None, Some(stripped), Some(b"<html>".to_vec())];
        // With no copy every one of them stops the run, and nothing is stored.
        for response in unreadable.clone() {
            let err = settle_at(dir.path(), response, NOW)
                .unwrap_err()
                .to_string();
            assert!(
                err.starts_with(
                    "cannot read the trust document https://kbs.ontriton.io/.well-known/triton-kbs/v1.json: "
                ) && err.contains("This client holds no verified copy"),
                "{err}"
            );
            assert!(!file(dir.path()).exists());
        }
        let held = settle_at(dir.path(), Some(body(&full(1))), NOW).unwrap();
        let before = std::fs::read(file(dir.path())).unwrap();
        let limit = MAX_CACHE_AGE.as_secs();
        for response in unreadable {
            // Up to the limit the copy stands in, and the file stays as it is.
            assert_eq!(
                settle_at(dir.path(), response.clone(), NOW + limit).unwrap(),
                held
            );
            let err = settle_at(dir.path(), response.clone(), NOW + limit + DAY)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("is 8 days old, and the limit is 7 days"),
                "{err}"
            );
            // A copy from the future has no age: it is too old, not fresh.
            let err = settle_at(dir.path(), response, NOW - 1)
                .unwrap_err()
                .to_string();
            assert!(err.contains("has a time in the future"), "{err}");
            assert_eq!(std::fs::read(file(dir.path())).unwrap(), before);
        }
        // A damaged copy with a time that no date holds stops with a message.
        let text = std::fs::read_to_string(file(dir.path())).unwrap();
        for late in [MAX_NOT_AFTER + 1, u64::MAX] {
            let mut state: serde_json::Value = serde_json::from_str(&text).unwrap();
            state["fetched_at"] = late.into();
            std::fs::write(file(dir.path()), serde_json::to_vec(&state).unwrap()).unwrap();
            let err = settle_at(dir.path(), None, NOW).unwrap_err().to_string();
            let want = format!("has a time in the future, unix time {late}, so");
            assert!(err.contains(&want), "{err}");
        }
        std::fs::write(file(dir.path()), &before).unwrap();
        let err = settle_at(
            dir.path(),
            Some(br#"{"series":"a"}"#.to_vec()),
            NOW + 9 * DAY,
        );
        let err = err.unwrap_err().to_string();
        assert!(err.contains("the document carries no signed part"), "{err}");
    }

    #[test]
    fn an_expired_document_counts_as_unreadable_and_an_expired_copy_is_never_used() {
        let dir = tempfile::tempdir().unwrap();
        let mut dated = full(2);
        dated.not_after = Some(NOW + DAY);
        // Before its end the document is accepted. Without an end it never expires.
        settle_at(dir.path(), Some(body(&dated)), NOW + DAY).unwrap();
        let other = tempfile::tempdir().unwrap();
        settle_at(other.path(), Some(body(&full(2))), NOW + 1000 * DAY).unwrap();
        // After its end it is no document: a client without a copy stops.
        let fresh = tempfile::tempdir().unwrap();
        let err = settle_at(fresh.path(), Some(body(&dated)), NOW + DAY + 1);
        let err = err.unwrap_err().to_string();
        assert!(
            err.contains("the document expired on 2027-01-16T08:00:00Z")
                && err.contains("holds no verified copy"),
            "{err}"
        );
        assert!(!file(fresh.path()).exists());
        // The copy of the same document is young, and expired too, so it is not used.
        for response in [None, Some(body(&dated))] {
            let err = settle_at(dir.path(), response, NOW + DAY + 1);
            let err = err.unwrap_err().to_string();
            assert!(
                err.contains("The copy on this client expired on 2027-01-16"),
                "{err}"
            );
        }
        // An expired document of a higher sequence does not replace an unexpired copy.
        let mut late = full(3);
        late.not_after = Some(NOW + 2 * DAY);
        let mut expired = full(4);
        expired.not_after = Some(NOW);
        settle_at(dir.path(), Some(body(&late)), NOW + DAY + 1).unwrap();
        let before = std::fs::read(file(dir.path())).unwrap();
        settle_at(dir.path(), Some(body(&expired)), NOW + DAY + 2).unwrap();
        assert_eq!(std::fs::read(file(dir.path())).unwrap(), before);
    }

    #[test]
    fn the_largest_signed_part_fits_the_document_that_a_client_reads() {
        let mut s = full(1);
        s.not_after = Some(MAX_NOT_AFTER);
        let tag = |i: u32| format!("kbs-v9.{i:05}.0");
        let mut i = 10000;
        while s.canonical_json().is_ok() {
            s.revoked.push(tag(i));
            i += 1;
        }
        // One tag less is the largest signed part that the tool writes.
        s.revoked.pop();
        let canonical = s.canonical_json().unwrap();
        assert!(canonical.len() > MAX_SIGNED_LEN - 20, "{}", canonical.len());
        let mut doc: Document = serde_json::from_slice(&body(&s)).unwrap();
        doc.series = Some("abcdefgh".into());
        let document = serde_json::to_vec(&doc).unwrap();
        assert!(
            document.len() <= crate::kbs::series::MAX_TRUST_LEN,
            "{}",
            document.len()
        );
        let dir = tempfile::tempdir().unwrap();
        settle_at(dir.path(), Some(document), NOW).unwrap();
    }

    #[test]
    fn the_last_hint_stands_in_when_a_body_gives_none() {
        let dir = tempfile::tempdir().unwrap();
        let run = |body: Option<Vec<u8>>| {
            settle(body.context("down"), &key(), URL, dir.path(), NOW).map(|s| s.1)
        };
        assert_eq!(run(Some(body(&full(1)))).unwrap().as_deref(), Some("a"));
        // No body and a body that is no JSON give the stored hint.
        assert_eq!(run(None).unwrap().as_deref(), Some("a"));
        assert_eq!(run(Some(b"<html>".to_vec())).unwrap().as_deref(), Some("a"));
        // A body with a hint wins, also when it carries no signed part.
        let other = br#"{"series":"b"}"#.to_vec();
        assert_eq!(run(Some(other)).unwrap().as_deref(), Some("b"));
        assert_eq!(run(None).unwrap().as_deref(), Some("a"));
        // A verified document without a valid hint keeps the stored one.
        let mut doc: Document = serde_json::from_slice(&body(&full(2))).unwrap();
        doc.series = Some("NOT A LABEL".into());
        let unhinted = serde_json::to_vec(&doc).unwrap();
        assert_eq!(run(Some(unhinted)).unwrap().as_deref(), Some("a"));
    }

    #[test]
    fn each_key_has_its_own_sequence_space() {
        let dir = tempfile::tempdir().unwrap();
        settle_at(dir.path(), Some(body(&full(9))), NOW).unwrap();
        let other = Key {
            id: "test-only:v2".into(),
            key: *SigningKey::from_slice(&[8; 48]).unwrap().verifying_key(),
        };
        assert_ne!(other.folder().unwrap(), key().folder().unwrap());
        // The other key did not sign the document, and it holds no copy.
        let err = settle(Ok(body(&full(9))), &other, URL, dir.path(), NOW).unwrap_err();
        assert!(err.to_string().contains("test-only:v2"), "{err}");
        let err = settle(Err(anyhow::anyhow!("down")), &other, URL, dir.path(), NOW).unwrap_err();
        assert!(err.to_string().contains("holds no verified copy"), "{err}");
    }

    #[test]
    fn a_successor_keeps_everything_of_the_previous_document() {
        let previous = full(3);
        let mut next = full(4);
        next.genesis.insert("b".into(), G2.into());
        next.revoked.push("kbs-v0.2.0".into());
        next.not_after = Some(1);
        check_successor(&previous, &next).unwrap();
        type Edit = fn(&mut Signed);
        let edits: [(&str, Edit); 6] = [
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
            ("revocation of kbs-v0.1.0", |s| s.revoked.clear()),
        ];
        for (want, edit) in edits {
            let mut bad = next.clone();
            edit(&mut bad);
            let err = check_successor(&previous, &bad).unwrap_err().to_string();
            assert!(err.contains(want), "{want}: {err}");
        }
    }
}
