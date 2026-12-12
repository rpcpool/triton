//! The handoff authority: who may authorise a successor build to take over a KBS identity.
//! The descriptor lists the authorities that must all approve. The genesis doc carries its hash.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::ecdsa::VerifyingKey;
use p384::pkcs8::DecodePublicKey as _;
use serde::Deserialize;
use sha2::{Digest as _, Sha512};

use crate::{Error, Result};

mod approval_key;

pub use approval_key::APPROVAL_KEY;

/// Domain separator hashed before the canonical descriptor.
pub const DOMAIN: &[u8] = b"triton-kbs/v1 handoff-authority";
/// The descriptor format version.
pub const VERSION: u32 = 1;
/// The authority type of a Sigstore keyless signature by a GitHub Actions release workflow.
pub const TYPE_SIGSTORE_GITHUB_RELEASE: &str = "sigstore-github-release";
/// The authority type of a signature by one fixed public key.
pub const TYPE_STATIC_PUBLIC_KEY: &str = "static-public-key";
/// ECDSA with P-384 and SHA-384, the only algorithm of a static public key.
pub const ALG_ECDSA_P384_SHA384: &str = "ecdsa-p384-sha384";
/// The largest canonical descriptor.
pub const MAX_DESCRIPTOR_LEN: usize = 4 * 1024;
/// The most authorities a descriptor may require.
pub const MAX_AUTHORITIES: usize = 8;

/// The OIDC issuer of GitHub Actions workflow identities.
pub const GITHUB_ACTIONS_ISSUER: &str = "https://token.actions.githubusercontent.com";
/// The repository whose release workflow signs KBS releases.
pub const REPOSITORY: &str = "rpcpool/triton";
/// GitHub's numeric ID of [`REPOSITORY`].
pub const REPOSITORY_ID: &str = "1482033464";
/// The release workflow, as a path in [`REPOSITORY`].
pub const WORKFLOW: &str = ".github/workflows/kbs-release.yml";
/// The tags that the release workflow accepts, as its own regular expression.
pub const TAG_PATTERN: &str =
    r"^kbs-v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$";
/// SHA-256 of the pinned Sigstore trusted root, `trusted_root.json`.
pub const TRUSTED_ROOT_SHA256: &str =
    "6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66";

/// `{v:1, require:[..]}`: a successor needs the approval of every authority in `require`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    pub v: u32,
    pub require: Vec<Authority>,
}

/// One required authority. The `type` key of its canonical form selects the variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authority {
    SigstoreGithubRelease(SigstoreGithubRelease),
    StaticPublicKey(StaticPublicKey),
}

/// `{type:"sigstore-github-release", issuer, repository, repository_id, workflow, tag_pattern,
/// trusted_root_sha256}`: the signing certificate chains to the trusted root and names the
/// workflow of the repository on a tag that matches the pattern.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigstoreGithubRelease {
    pub issuer: String,
    /// `owner/name`.
    pub repository: String,
    pub repository_id: String,
    pub workflow: String,
    pub tag_pattern: String,
    /// 64 lowercase hex characters.
    pub trusted_root_sha256: String,
}

/// `{type:"static-public-key", alg, key_id, public_key}`: one fixed key signs the approval.
/// `key_id` names the key and its version. `public_key` is unpadded base64url of the DER
/// SubjectPublicKeyInfo.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticPublicKey {
    pub alg: String,
    pub key_id: String,
    pub public_key: String,
}

/// The JSON form of a descriptor before the entries are typed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDescriptor {
    require: Vec<serde_json::Map<String, serde_json::Value>>,
    v: u32,
}

/// The authority of this build: the KBS release workflow of [`REPOSITORY`] on a release tag.
pub fn pipeline() -> SigstoreGithubRelease {
    SigstoreGithubRelease {
        issuer: GITHUB_ACTIONS_ISSUER.into(),
        repository: REPOSITORY.into(),
        repository_id: REPOSITORY_ID.into(),
        workflow: WORKFLOW.into(),
        tag_pattern: TAG_PATTERN.into(),
        trusted_root_sha256: TRUSTED_ROOT_SHA256.into(),
    }
}

/// The descriptor of this build: [`pipeline`], then the approval key when [`APPROVAL_KEY`] sets one.
pub fn descriptor() -> Descriptor {
    descriptor_with(APPROVAL_KEY)
}

/// The descriptor that requires [`pipeline`] and, when given, the approval key
/// `(key_id, public_key)`.
pub fn descriptor_with(approval_key: Option<(&str, &str)>) -> Descriptor {
    let mut require = vec![Authority::SigstoreGithubRelease(pipeline())];
    if let Some((key_id, public_key)) = approval_key {
        require.push(Authority::StaticPublicKey(StaticPublicKey {
            alg: ALG_ECDSA_P384_SHA384.into(),
            key_id: key_id.into(),
            public_key: public_key.into(),
        }));
    }
    Descriptor {
        v: VERSION,
        require,
    }
}

/// The canonical JSON of each earlier descriptor that a verifier still knows. A series keeps
/// the authority of the build that ran its genesis until a handoff moves it to another build.
pub const EARLIER: &[&str] = &[];

/// The descriptors that a verifier of this build knows: its own, then each of [`EARLIER`].
pub fn known() -> Result<Vec<Descriptor>> {
    known_with(EARLIER)
}

/// [`known`] with the given earlier descriptors, each in canonical JSON.
pub fn known_with(earlier: &[&str]) -> Result<Vec<Descriptor>> {
    let mut known = vec![descriptor()];
    for json in earlier {
        let descriptor = Descriptor::from_canonical_json(json.as_bytes())?;
        if !known.contains(&descriptor) {
            known.push(descriptor);
        }
    }
    Ok(known)
}

fn bad<T>(m: impl Into<String>) -> Result<T> {
    Err(Error::Authority(m.into()))
}

/// A JSON string body. Values are printable ASCII, so only `"` and `\` need an escape.
fn escaped(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"")
}

impl SigstoreGithubRelease {
    fn validate(&self) -> Result<()> {
        for (name, value) in [
            ("issuer", &self.issuer),
            ("repository", &self.repository),
            ("repository_id", &self.repository_id),
            ("workflow", &self.workflow),
            ("tag_pattern", &self.tag_pattern),
        ] {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()) {
                return bad(format!("{name} must be printable ASCII without spaces"));
            }
        }
        if !self.repository_id.bytes().all(|b| b.is_ascii_digit()) {
            return bad("repository_id must be decimal digits");
        }
        let root = &self.trusted_root_sha256;
        if root.len() != 64 || !root.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return bad("trusted_root_sha256 must be 64 lowercase hex characters");
        }
        Ok(())
    }

    fn canonical_json(&self) -> String {
        format!(
            r#"{{"issuer":"{}","repository":"{}","repository_id":"{}","tag_pattern":"{}","trusted_root_sha256":"{}","type":"{TYPE_SIGSTORE_GITHUB_RELEASE}","workflow":"{}"}}"#,
            escaped(&self.issuer),
            escaped(&self.repository),
            escaped(&self.repository_id),
            escaped(&self.tag_pattern),
            escaped(&self.trusted_root_sha256),
            escaped(&self.workflow),
        )
    }

    /// The certificate identity of the workflow run for `tag`: the SAN URI that Fulcio issues.
    pub fn identity(&self, tag: &str) -> String {
        format!(
            "https://github.com/{}/{}@refs/tags/{tag}",
            self.repository, self.workflow
        )
    }
}

impl StaticPublicKey {
    fn validate(&self) -> Result<()> {
        if self.alg != ALG_ECDSA_P384_SHA384 {
            return bad(format!("unknown key algorithm {:?}", self.alg));
        }
        if self.key_id.is_empty() || !self.key_id.bytes().all(|b| b.is_ascii_graphic()) {
            return bad("key_id must be printable ASCII without spaces");
        }
        self.key().map(|_| ())
    }

    /// The P-384 key. `public_key` must be the canonical encoding of its DER.
    pub fn key(&self) -> Result<VerifyingKey> {
        let der = URL_SAFE_NO_PAD
            .decode(&self.public_key)
            .map_err(|_| Error::Authority("public_key is not unpadded base64url".into()))?;
        VerifyingKey::from_public_key_der(&der)
            .map_err(|e| Error::Authority(format!("public_key is not a P-384 key: {e}")))
    }

    fn canonical_json(&self) -> String {
        format!(
            r#"{{"alg":"{}","key_id":"{}","public_key":"{}","type":"{TYPE_STATIC_PUBLIC_KEY}"}}"#,
            escaped(&self.alg),
            escaped(&self.key_id),
            escaped(&self.public_key),
        )
    }
}

impl Authority {
    /// The `type` value of the canonical form.
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::SigstoreGithubRelease(_) => TYPE_SIGSTORE_GITHUB_RELEASE,
            Self::StaticPublicKey(_) => TYPE_STATIC_PUBLIC_KEY,
        }
    }

    fn validate(&self) -> Result<()> {
        match self {
            Self::SigstoreGithubRelease(a) => a.validate(),
            Self::StaticPublicKey(a) => a.validate(),
        }
    }

    fn canonical_json(&self) -> String {
        match self {
            Self::SigstoreGithubRelease(a) => a.canonical_json(),
            Self::StaticPublicKey(a) => a.canonical_json(),
        }
    }

    /// Types one entry. An entry of a type that this build does not know is an error.
    fn from_map(mut map: serde_json::Map<String, serde_json::Value>) -> Result<Self> {
        let kind = match map.remove("type") {
            Some(serde_json::Value::String(kind)) => kind,
            _ => return bad("an authority has no type"),
        };
        let value = serde_json::Value::Object(map);
        let parsed = match kind.as_str() {
            TYPE_SIGSTORE_GITHUB_RELEASE => {
                serde_json::from_value(value).map(Self::SigstoreGithubRelease)
            }
            TYPE_STATIC_PUBLIC_KEY => serde_json::from_value(value).map(Self::StaticPublicKey),
            _ => return bad(format!("unknown authority type {kind:?}")),
        };
        parsed.map_err(|e| Error::Authority(e.to_string()))
    }
}

impl Descriptor {
    /// The release pipeline of a sender descriptor: exactly one, and the first entry.
    pub fn release_pipeline(&self) -> Result<&SigstoreGithubRelease> {
        let mut pipelines = self.require.iter().filter_map(|a| match a {
            Authority::SigstoreGithubRelease(p) => Some(p),
            Authority::StaticPublicKey(_) => None,
        });
        match (pipelines.next(), pipelines.next(), self.require.first()) {
            (Some(p), None, Some(Authority::SigstoreGithubRelease(_))) => Ok(p),
            _ => bad("the descriptor does not start with exactly one release pipeline"),
        }
    }

    /// The approval key of a sender descriptor. `None` is a pipeline-only descriptor, which
    /// authorises no upgrade. More than one static key is an error.
    pub fn approval_key(&self) -> Result<Option<&StaticPublicKey>> {
        let mut keys = self.require.iter().filter_map(|a| match a {
            Authority::StaticPublicKey(k) => Some(k),
            Authority::SigstoreGithubRelease(_) => None,
        });
        match (keys.next(), keys.next()) {
            (key, None) => Ok(key),
            _ => bad("the descriptor names more than one approval key"),
        }
    }

    /// Checks the version, the entry count, every entry, and that no entry repeats.
    pub fn validate(&self) -> Result<()> {
        if self.v != VERSION {
            return bad(format!("unknown version {}", self.v));
        }
        if self.require.is_empty() || self.require.len() > MAX_AUTHORITIES {
            return bad(format!(
                "require must hold 1 to {MAX_AUTHORITIES} authorities"
            ));
        }
        for (i, authority) in self.require.iter().enumerate() {
            authority.validate()?;
            if self.require[..i].contains(authority) {
                return bad("require names an authority twice");
            }
        }
        Ok(())
    }

    /// The RFC 8785 canonical JSON bytes: sorted keys, no whitespace, entries in list order.
    /// At most [`MAX_DESCRIPTOR_LEN`] bytes, so the parser reads back every result.
    pub fn canonical_json(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let entries: Vec<String> = self.require.iter().map(Authority::canonical_json).collect();
        let json = format!(r#"{{"require":[{}],"v":{}}}"#, entries.join(","), self.v).into_bytes();
        if json.len() > MAX_DESCRIPTOR_LEN {
            return bad("the descriptor is too long");
        }
        Ok(json)
    }

    /// Parses a descriptor and requires the input to be exactly its canonical form.
    pub fn from_canonical_json(json: &[u8]) -> Result<Self> {
        if json.len() > MAX_DESCRIPTOR_LEN {
            return bad("the descriptor is too long");
        }
        let raw: RawDescriptor =
            serde_json::from_slice(json).map_err(|e| Error::Authority(e.to_string()))?;
        let require = raw
            .require
            .into_iter()
            .map(Authority::from_map)
            .collect::<Result<Vec<_>>>()?;
        let descriptor = Self { v: raw.v, require };
        if descriptor.canonical_json()? != json {
            return bad("the descriptor is not in canonical form");
        }
        Ok(descriptor)
    }

    /// `SHA-512("triton-kbs/v1 handoff-authority" || canonical JSON)`: the genesis doc value.
    pub fn hash(&self) -> Result<[u8; 64]> {
        let mut h = Sha512::new_with_prefix(DOMAIN);
        h.update(self.canonical_json()?);
        Ok(h.finalize().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CANONICAL: &str = concat!(
        r#"{"require":[{"issuer":"https://token.actions.githubusercontent.com","#,
        r#""repository":"rpcpool/triton","repository_id":"1482033464","#,
        r#""tag_pattern":"^kbs-v(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+(\\.[0-9A-Za-z]+)*)?$","#,
        r#""trusted_root_sha256":"6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66","#,
        r#""type":"sigstore-github-release","workflow":".github/workflows/kbs-release.yml"}],"v":1}"#
    );
    /// `printf 'triton-kbs/v1 handoff-authority%s' "$CANONICAL" | sha512sum`.
    const HASH: &str = "04186d1cff66a5557b9b22a02b77bb1dd1bf646df7fb22fed55ce343e2c21436ebf0cacfb19896bf52eca7839a3bbbcddca4f4f87dd017787340a7ecc329afed";

    /// The SPKI of [`test_key`], unpadded base64url.
    const TEST_KEY: &str = "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEsBv8Si1_4gleZifMXK-avRU9W1Uf5_baYV2p0b_RAejRkehZAsCjTqo6FuZmiAtzBZ9ljE1qblfAlZ3oAQmw-mtWvWPR1XAak9FTIvImehVSZkHGDNB8kSpt9Yqpk9ib";
    /// The hash of the pipeline entry followed by [`test_key`].
    const TWO_HASH: &str = "f3a7ae642f856cb4e5a0469461440f8e9b35e4b1f44bd8a79f04ec59019d31c39448d31a1bd2345ca980a06764f8bb2b2ae734cfb8592473517443eea4c5d024";

    /// A test-only approval key: the P-384 key of the scalar with 48 bytes of 7.
    fn test_key() -> StaticPublicKey {
        use p384::pkcs8::EncodePublicKey as _;
        let key = p384::ecdsa::SigningKey::from_slice(&[7; 48]).unwrap();
        let der = key.verifying_key().to_public_key_der().unwrap();
        StaticPublicKey {
            alg: ALG_ECDSA_P384_SHA384.into(),
            key_id: "test-only:v1".into(),
            public_key: URL_SAFE_NO_PAD.encode(der.as_bytes()),
        }
    }

    fn with_key(f: impl FnOnce(&mut StaticPublicKey)) -> Descriptor {
        let mut key = test_key();
        f(&mut key);
        let mut d = descriptor_with(None);
        d.require.push(Authority::StaticPublicKey(key));
        d
    }

    fn with(f: impl FnOnce(&mut SigstoreGithubRelease)) -> Descriptor {
        let mut p = pipeline();
        f(&mut p);
        Descriptor {
            v: VERSION,
            require: vec![Authority::SigstoreGithubRelease(p)],
        }
    }

    #[test]
    fn a_verifier_knows_its_own_descriptor_and_each_earlier_one() {
        assert_eq!(known().unwrap(), known_with(EARLIER).unwrap());
        assert_eq!(known_with(&[]).unwrap(), [descriptor()]);
        let earlier = with_key(|_| {});
        let json = String::from_utf8(earlier.canonical_json().unwrap()).unwrap();
        // The own descriptor comes first, and a repeat adds nothing.
        let own = String::from_utf8(descriptor().canonical_json().unwrap()).unwrap();
        let list = known_with(&[&json, &own, &json]).unwrap();
        assert_eq!(list, [descriptor(), earlier]);
        // An entry that is not a canonical descriptor is an error, not a skipped line.
        assert!(known_with(&[&json.replace("\"v\":1", "\"v\":2")]).is_err());
        assert!(known_with(&[&format!(" {json}")]).is_err());
    }

    #[test]
    fn canonical_json_is_sorted_and_round_trips() {
        let json = descriptor_with(None).canonical_json().unwrap();
        assert_eq!(String::from_utf8(json.clone()).unwrap(), CANONICAL);
        assert_eq!(
            Descriptor::from_canonical_json(&json).unwrap(),
            descriptor_with(None)
        );
        // A JSON serializer with sorted keys gives the same bytes.
        let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
        let sorted: std::collections::BTreeMap<String, serde_json::Value> =
            serde_json::from_value(value).unwrap();
        assert_eq!(sorted["require"][0]["type"], "sigstore-github-release");
        assert_eq!(
            descriptor_with(None).require[0].type_name(),
            "sigstore-github-release"
        );
    }

    /// The build's descriptor follows the one constant, in both states.
    #[test]
    fn the_approval_key_constant_selects_the_descriptor() {
        assert_eq!(descriptor(), descriptor_with(APPROVAL_KEY));
        descriptor().validate().unwrap();
        let none = descriptor_with(None);
        assert_eq!(hex::encode(none.hash().unwrap()), HASH);
        assert_eq!(none.approval_key().unwrap(), None);
        none.release_pipeline().unwrap();
        let key = test_key();
        let some = descriptor_with(Some((&key.key_id, &key.public_key)));
        assert_eq!(some, with_key(|_| ()));
        assert_eq!(hex::encode(some.hash().unwrap()), TWO_HASH);
        assert_eq!(some.approval_key().unwrap(), Some(&key));
        assert_eq!(some.release_pipeline().unwrap(), &pipeline());
        // A descriptor with two keys, or with the key first, is no sender descriptor.
        let mut two = some.clone();
        two.require
            .push(Authority::StaticPublicKey(StaticPublicKey {
                key_id: "test-only:v2".into(),
                ..key
            }));
        assert!(two.approval_key().is_err());
        let mut swapped = some;
        swapped.require.swap(0, 1);
        assert!(swapped.release_pipeline().is_err());
        match APPROVAL_KEY {
            None => assert_eq!(descriptor(), none),
            Some(_) => assert!(descriptor().approval_key().unwrap().is_some()),
        }
    }

    #[test]
    fn hash_known_answer() {
        assert_eq!(hex::encode(descriptor_with(None).hash().unwrap()), HASH);
        let mut h = Sha512::new_with_prefix(b"triton-kbs/v1 handoff-authority");
        h.update(CANONICAL);
        assert_eq!(
            descriptor_with(None).hash().unwrap(),
            <[u8; 64]>::from(h.finalize())
        );
    }

    #[test]
    fn every_field_changes_the_hash() {
        let base = descriptor_with(None).hash().unwrap();
        for changed in [
            with(|p| p.issuer = "https://accounts.google.com".into()),
            with(|p| p.repository = "rpcpool/other".into()),
            with(|p| p.repository_id = "1".into()),
            with(|p| p.workflow = ".github/workflows/other.yml".into()),
            with(|p| p.tag_pattern = "^kbs-v.*$".into()),
            with(|p| p.trusted_root_sha256 = "00".repeat(32)),
        ] {
            assert_ne!(changed.hash().unwrap(), base, "{changed:?}");
        }
    }

    #[test]
    fn a_second_required_authority_parses_and_changes_the_hash() {
        let two = with_key(|_| ());
        let json = String::from_utf8(two.canonical_json().unwrap()).unwrap();
        let key = test_key();
        let entry = format!(
            r#",{{"alg":"ecdsa-p384-sha384","key_id":"test-only:v1","public_key":"{}","type":"static-public-key"}}],"v":1}}"#,
            key.public_key
        );
        assert_eq!(json, CANONICAL.replace(r#"],"v":1}"#, &entry));
        assert_eq!(
            Descriptor::from_canonical_json(json.as_bytes()).unwrap(),
            two
        );
        assert_eq!(two.require[1].type_name(), "static-public-key");
        key.key().unwrap();
        let base = two.hash().unwrap();
        assert_ne!(base, descriptor_with(None).hash().unwrap());
        // The list order is part of the hash.
        let mut swapped = two.clone();
        swapped.require.swap(0, 1);
        assert_ne!(swapped.hash().unwrap(), base);
        assert_ne!(
            with_key(|k| k.key_id = "test-only:v2".into())
                .hash()
                .unwrap(),
            base
        );
        for bad in [
            with_key(|k| k.alg = "ed25519".into()),
            with_key(|k| k.key_id = String::new()),
            with_key(|k| k.key_id = "a b".into()),
            with_key(|k| k.public_key.push('=')),
            with_key(|k| k.public_key = "AAAA".into()),
            with_key(|k| k.public_key.truncate(40)),
        ] {
            assert!(bad.hash().is_err(), "{bad:?}");
        }
        let extra = json.replace(r#""alg":"#, r#""a":1,"alg":"#);
        assert!(Descriptor::from_canonical_json(extra.as_bytes()).is_err());
    }

    #[test]
    fn a_static_key_is_p384_only() {
        let key = test_key();
        assert_eq!(key.public_key, TEST_KEY);
        assert_eq!(hex::encode(with_key(|_| ()).hash().unwrap()), TWO_HASH);
        // The P-256 algorithm name is unknown, with either key.
        let p256_der = {
            use p256::pkcs8::EncodePublicKey as _;
            let key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
            let der = key.verifying_key().to_public_key_der().unwrap();
            URL_SAFE_NO_PAD.encode(der.as_bytes())
        };
        for public_key in [key.public_key.clone(), p256_der.clone()] {
            let old = with_key(|k| {
                k.alg = "ecdsa-p256-sha256".into();
                k.public_key = public_key;
            });
            let err = old.hash().unwrap_err().to_string();
            assert!(err.contains("unknown key algorithm"), "{err}");
            let json = String::from_utf8(with_key(|_| ()).canonical_json().unwrap()).unwrap();
            let json = json.replace("ecdsa-p384-sha384", "ecdsa-p256-sha256");
            assert!(Descriptor::from_canonical_json(json.as_bytes()).is_err());
        }
        // A P-256 key under the P-384 name does not parse.
        let err = with_key(|k| k.public_key = p256_der).hash().unwrap_err();
        assert!(err.to_string().contains("not a P-384 key"), "{err}");
    }

    #[test]
    fn a_descriptor_over_the_size_limit_never_serializes() {
        // The largest descriptor that serializes also parses back.
        let fixed =
            descriptor_with(None).canonical_json().unwrap().len() - pipeline().workflow.len();
        let fits = with(|p| p.workflow = "w".repeat(MAX_DESCRIPTOR_LEN - fixed));
        let json = fits.canonical_json().unwrap();
        assert_eq!(json.len(), MAX_DESCRIPTOR_LEN);
        assert_eq!(Descriptor::from_canonical_json(&json).unwrap(), fits);
        let long = with(|p| p.workflow = "w".repeat(MAX_DESCRIPTOR_LEN - fixed + 1));
        long.validate().unwrap();
        for err in [long.canonical_json().map(drop), long.hash().map(drop)] {
            assert!(err.unwrap_err().to_string().contains("too long"));
        }
    }

    #[test]
    fn invalid_descriptors_are_rejected() {
        let twice = Descriptor {
            v: VERSION,
            require: vec![descriptor_with(None).require[0].clone(); 2],
        };
        let many = Descriptor {
            v: VERSION,
            require: (0..=MAX_AUTHORITIES)
                .map(|i| with(|p| p.repository_id = i.to_string()).require.remove(0))
                .collect(),
        };
        for bad in [
            Descriptor {
                v: 2,
                ..descriptor_with(None)
            },
            Descriptor {
                v: VERSION,
                require: Vec::new(),
            },
            twice,
            many,
            with(|p| p.repository = "rpcpool/tri ton".into()),
            with(|p| p.repository_id = "12a".into()),
            with(|p| p.workflow = "kbs-release.yml\n".into()),
            with(|p| p.issuer = String::new()),
            with(|p| p.trusted_root_sha256 = "ab".into()),
            with(|p| p.trusted_root_sha256 = "AB".repeat(32)),
        ] {
            assert!(bad.hash().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn unknown_types_fields_and_forms_are_rejected() {
        let key = r#"{"key_id":"k1","threshold":2,"type":"threshold-keys"}"#;
        let entry = &CANONICAL[r#"{"require":["#.len()..CANONICAL.len() - r#"],"v":1}"#.len()];
        for bad in [
            // A type that this build does not know, alone or beside a known one.
            format!(r#"{{"require":[{key}],"v":1}}"#),
            format!(r#"{{"require":[{entry},{key}],"v":1}}"#),
            CANONICAL.replace("sigstore-github-release", "sigstore-github-releases"),
            CANONICAL.replace(r#""type":"sigstore-github-release","#, ""),
            CANONICAL.replace(r#""type":"sigstore-github-release""#, r#""type":1"#),
            CANONICAL.replace(r#""workflow""#, r#""x":1,"workflow""#),
            CANONICAL.replace(r#""repository_id":"1482033464","#, ""),
            CANONICAL.replace(r#""v":1"#, r#""v":2"#),
            CANONICAL.replace(r#","v":1"#, r#","v":1,"x":1"#),
            CANONICAL.replace(r#""require":["#, r#""require": ["#),
            CANONICAL.replace(r#"{"require":"#, r#"{"v":1,"require":"#),
            r#"{"require":[],"v":1}"#.into(),
            "a".repeat(MAX_DESCRIPTOR_LEN + 1),
        ] {
            let err = Descriptor::from_canonical_json(bad.as_bytes()).unwrap_err();
            assert!(matches!(err, Error::Authority(_)), "{bad}: {err}");
        }
        let err =
            Descriptor::from_canonical_json(format!(r#"{{"require":[{key}],"v":1}}"#).as_bytes());
        assert!(
            err.unwrap_err()
                .to_string()
                .contains("unknown authority type")
        );
    }

    #[test]
    fn the_identity_is_the_workflow_at_the_tag() {
        assert_eq!(
            pipeline().identity("kbs-v0.2.0"),
            "https://github.com/rpcpool/triton/.github/workflows/kbs-release.yml@refs/tags/kbs-v0.2.0"
        );
    }
}
