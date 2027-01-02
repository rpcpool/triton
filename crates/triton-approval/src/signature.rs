//! Signatures of the three device types over a [`Statement`].

use p256::ecdsa::signature::Verifier as _;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{Error, GroupId, Key, KeySet, KeyType, Result, Scope, Statement, lower_hex};

/// The FIDO2 relying party ID. No domain has a colon, so no website can ask for this signature.
pub const RP_ID: &str = "triton:machine-approval";
/// User present and user verified, and no other flag: user verification (PIN or biometric) and
/// touch on a device-bound key.
const FLAGS: u8 = 0b0000_0101;
/// The RP ID hash, the flags and the counter. Extensions and attested data make it longer.
const AUTHENTICATOR_DATA_LEN: usize = 37;

/// One signature as the CLI sends it. The hex is lowercase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    /// The text of the key that signed.
    pub key: String,
    /// `r || s`, with `s` in the lower half of the group order.
    pub signature: String,
    /// The authenticator data of a FIDO2 key, and absent for the other types.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub authenticator_data: Option<String>,
}

/// A field that is there holds text. An explicit null is refused.
fn present<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

impl Signed {
    /// Converts the DER signature of a device. `authenticator_data` is for a FIDO2 key alone.
    pub fn from_der(key: &Key, der: &[u8], authenticator_data: Option<&[u8]>) -> Result<Self> {
        let bad = |_| Error::Signature("not a DER signature");
        let signature = match key.kind() {
            KeyType::PivP384 => {
                let s = p384::ecdsa::Signature::from_der(der).map_err(bad)?;
                hex::encode(s.normalize_s().to_bytes())
            }
            _ => {
                let s = p256::ecdsa::Signature::from_der(der).map_err(bad)?;
                hex::encode(s.normalize_s().to_bytes())
            }
        };
        Ok(Self {
            key: key.as_str().to_owned(),
            signature,
            authenticator_data: authenticator_data.map(hex::encode),
        })
    }

    fn check(&self, key: &Key, statement: &Statement) -> Result<()> {
        let message = match (key.kind(), &self.authenticator_data) {
            (KeyType::Fido2P256, Some(data)) => fido2_message(data, statement)?,
            (KeyType::Fido2P256, None) => {
                return Err(Error::Signature("no authenticator data"));
            }
            (_, Some(_)) => return Err(Error::Signature("authenticator data of another type")),
            (_, None) => statement.as_bytes().to_vec(),
        };
        let len = match key.kind() {
            KeyType::PivP384 => 192,
            _ => 128,
        };
        if !lower_hex(&self.signature, len) {
            return Err(Error::Signature("wrong length or not lowercase hex"));
        }
        let raw = hex::decode(&self.signature).map_err(|_| Error::Signature("not hex"))?;
        let range = |_| Error::Signature("r or s is out of range");
        let wrong = |_| Error::Signature("it does not match the statement and the key");
        let high = Error::Signature("s is in the upper half");
        // The verifier hashes with the hash of the curve: SHA-256 for P-256, SHA-384 for P-384.
        match key.kind() {
            KeyType::PivP384 => {
                let s = p384::ecdsa::Signature::from_slice(&raw).map_err(range)?;
                if s.normalize_s() != s {
                    return Err(high);
                }
                let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(&key.point());
                key.map_err(|_| Error::Key)?
                    .verify(&message, &s)
                    .map_err(wrong)
            }
            _ => {
                let s = p256::ecdsa::Signature::from_slice(&raw).map_err(range)?;
                if s.normalize_s() != s {
                    return Err(high);
                }
                let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&key.point());
                key.map_err(|_| Error::Key)?
                    .verify(&message, &s)
                    .map_err(wrong)
            }
        }
    }
}

/// Checks the authenticator data and returns what the device signed: the data and the SHA-256
/// of the statement. It does not check the counter, which only finds a cloned key.
fn fido2_message(data: &str, statement: &Statement) -> Result<Vec<u8>> {
    if !lower_hex(data, 2 * AUTHENTICATOR_DATA_LEN) {
        return Err(Error::Signature("the authenticator data is not 37 bytes"));
    }
    let mut message = hex::decode(data).map_err(|_| Error::Signature("not hex"))?;
    if message[..32] != Sha256::digest(RP_ID)[..] {
        return Err(Error::Signature("another relying party"));
    }
    if message[32] != FLAGS {
        return Err(Error::Signature(
            "the flags are not user verification (PIN or biometric) and touch",
        ));
    }
    message.extend_from_slice(&Sha256::digest(statement.as_bytes()));
    Ok(message)
}

/// Requires that a key of `members` signed `statement`. For a key change, use [`verify_change`].
pub fn verify(statement: &Statement, members: &KeySet, signed: &Signed) -> Result<()> {
    let key: Key = signed.key.parse()?;
    if !members.contains(&key) {
        return Err(Error::NotAMember);
    }
    signed.check(&key, statement)
}

/// Requires the signatures of the key change `change` of `group` from `old` to `new`: one of a
/// key in `old`, one of each key that `new` adds, and no other.
pub fn verify_change(
    scope: Scope<'_>,
    group: &GroupId,
    change: u32,
    old: &KeySet,
    new: &KeySet,
    signed: &[Signed],
) -> Result<()> {
    let statement = &Statement::key_change(scope, group, change, old, new)?;
    let added: Vec<&Key> = new.iter().filter(|k| !old.contains(k)).collect();
    // An added key is never in `old`, so this count leaves exactly one signature for a member.
    if signed.len() != added.len() + 1 {
        return Err(Error::ChangeSigners);
    }
    let by = |key: &Key| signed.iter().find(|s| s.key == key.as_str());
    let member = old.iter().find_map(|k| Some((k, by(k)?)));
    let (key, signature) = member.ok_or(Error::ChangeSigners)?;
    signature.check(key, statement)?;
    for key in added {
        by(key).ok_or(Error::ChangeSigners)?.check(key, statement)?;
    }
    Ok(())
}
