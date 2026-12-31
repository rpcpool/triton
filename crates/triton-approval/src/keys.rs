//! Customer public keys, and the groups in which any one key is enough.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use sha2::{Digest as _, Sha384};

use crate::{Error, Result, lower_hex};

/// The most keys in one group.
pub const MAX_KEYS: usize = 4;
/// The first line of the text whose hash names a key set.
const SET_DOMAIN: &str = "triton key set v1\n";

/// The device type of a key. It fixes the curve and the signed bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyType {
    /// Touch ID: a P-256 key in the Secure Enclave.
    EnclaveP256,
    /// A FIDO2 security key with an ES256 credential.
    Fido2P256,
    /// A PIV smart card with a P-384 key.
    PivP384,
}

impl KeyType {
    const ALL: [Self; 3] = [Self::EnclaveP256, Self::Fido2P256, Self::PivP384];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::EnclaveP256 => "enclave-p256",
            Self::Fido2P256 => "fido2-p256",
            Self::PivP384 => "piv-p384",
        }
    }
}

/// The public half of a hardware key. Its text is `<type>:<compressed SEC1 point>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    text: String,
    kind: KeyType,
}

impl Key {
    pub fn kind(&self) -> KeyType {
        self.kind
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub(crate) fn point(&self) -> Vec<u8> {
        let (_, point) = self.text.split_once(':').expect("checked by from_str");
        hex::decode(point).expect("checked by from_str")
    }
}

impl FromStr for Key {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let (name, point) = text.split_once(':').ok_or(Error::Key)?;
        let kind = KeyType::ALL.into_iter().find(|k| k.as_str() == name);
        let kind = kind.ok_or(Error::Key)?;
        let len = match kind {
            KeyType::PivP384 => 98,
            _ => 66,
        };
        if !lower_hex(point, len) {
            return Err(Error::Key);
        }
        let bytes = hex::decode(point).map_err(|_| Error::Key)?;
        let on_curve = match kind {
            KeyType::PivP384 => p384::ecdsa::VerifyingKey::from_sec1_bytes(&bytes).is_ok(),
            _ => p256::ecdsa::VerifyingKey::from_sec1_bytes(&bytes).is_ok(),
        };
        let text = text.to_owned();
        on_curve.then_some(Self { text, kind }).ok_or(Error::Key)
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// 1 to [`MAX_KEYS`] different keys, sorted by their text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySet(BTreeSet<Key>);

impl KeySet {
    pub fn parse<S: AsRef<str>>(keys: &[S]) -> Result<Self> {
        if !(1..=MAX_KEYS).contains(&keys.len()) {
            return Err(Error::KeySet);
        }
        let set: BTreeSet<Key> = keys
            .iter()
            .map(|k| k.as_ref().parse())
            .collect::<Result<_>>()?;
        (set.len() == keys.len())
            .then_some(Self(set))
            .ok_or(Error::KeySet)
    }

    /// The SHA-384 of the set in lowercase hex. The order of the input does not change it.
    pub fn hash(&self) -> String {
        let mut h = Sha384::new_with_prefix(SET_DOMAIN);
        for key in &self.0 {
            h.update(key.as_str());
            h.update("\n");
        }
        hex::encode(h.finalize())
    }

    /// The ID of the group that starts with this set.
    pub fn group_id(&self) -> GroupId {
        GroupId(self.hash()[..GroupId::LEN].to_owned())
    }

    pub fn contains(&self, key: &Key) -> bool {
        self.0.contains(key)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Key> {
        self.0.iter()
    }
}

/// The first 48 hex characters of the hash of the first key set. It stays when the keys change.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GroupId(String);

impl GroupId {
    pub const LEN: usize = 48;

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for GroupId {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        lower_hex(text, Self::LEN)
            .then(|| Self(text.to_owned()))
            .ok_or(Error::GroupId)
    }
}

impl fmt::Display for GroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
