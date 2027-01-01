//! What a customer signs with a hardware key, and the check of that signature. The CLI and the
//! KBS both use this crate, so each format exists once. It has no I/O and no device code.

mod keys;
mod signature;
mod statement;

pub use keys::{GroupId, Key, KeySet, KeyType, MAX_KEYS};
pub use signature::{RP_ID, Signed, verify, verify_change};
pub use statement::{Handover, Scope, Space, Statement};

/// Why a key, a statement or a signature is refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error(
        "a key is fido2-p256, enclave-p256 or piv-p384, a colon and a compressed point in lowercase hex"
    )]
    Key,
    #[error("a key group has 1 to {MAX_KEYS} different keys")]
    KeySet,
    #[error("a key group ID is 48 lowercase hex characters")]
    GroupId,
    #[error("a secret space is 48 lowercase hex characters")]
    Space,
    #[error("the {0} of the statement is not valid")]
    Field(&'static str),
    #[error("the key is not in the key group")]
    NotAMember,
    #[error("the signature is not valid: {0}")]
    Signature(&'static str),
    #[error("a key change needs one signature of a member and one of each added key")]
    ChangeSigners,
}

pub type Result<T> = std::result::Result<T, Error>;

fn lower_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
