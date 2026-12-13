//! Machine image code shared by the triton CLI and the Triton Machines scheduler. The default
//! build has no I/O or platform code, so both sides compute identical digests.
//! The `encrypt` feature adds OCI layer encryption for the CLI.

use std::fmt;
use std::str::FromStr;

use sha2::{Digest as _, Sha256};

#[cfg(feature = "encrypt")]
pub mod encrypt;

/// A sha256 OCI content digest, written as `sha256:<64 lowercase hex>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Digest([u8; 32]);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DigestError {
    #[error("digest must look like sha256:<64 lowercase hex characters>")]
    Malformed,
    #[error("digest mismatch: expected {expected}, got {actual}")]
    Mismatch { expected: Digest, actual: Digest },
}

impl Digest {
    pub fn of(data: &[u8]) -> Self {
        Self(Sha256::digest(data).into())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl FromStr for Digest {
    type Err = DigestError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let hex_part = s.strip_prefix("sha256:").ok_or(DigestError::Malformed)?;
        if hex_part.len() != 64
            || !hex_part
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(DigestError::Malformed);
        }
        let mut out = [0u8; 32];
        hex::decode_to_slice(hex_part, &mut out).map_err(|_| DigestError::Malformed)?;
        Ok(Self(out))
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", hex::encode(self.0))
    }
}

/// Hashes a blob as it streams and checks it against the declared digest.
pub struct Verifier {
    hasher: Sha256,
    expected: Digest,
}

impl Verifier {
    pub fn new(expected: Digest) -> Self {
        Self {
            hasher: Sha256::new(),
            expected,
        }
    }

    pub fn update(&mut self, chunk: &[u8]) {
        self.hasher.update(chunk);
    }

    pub fn finish(self) -> Result<Digest, DigestError> {
        let actual = Digest(self.hasher.finalize().into());
        if actual == self.expected {
            Ok(actual)
        } else {
            Err(DigestError::Mismatch {
                expected: self.expected,
                actual,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELLO: &str = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

    #[test]
    fn digest_round_trips() {
        let d: Digest = HELLO.parse().unwrap();
        assert_eq!(d, Digest::of(b"hello"));
        assert_eq!(d.to_string(), HELLO);
    }

    #[test]
    fn digest_rejects_non_canonical_forms() {
        for bad in [
            "",
            "sha256:",
            "sha512:00",
            &HELLO.to_uppercase(),
            &HELLO[..70],
            &format!("{HELLO}0"),
        ] {
            assert_eq!(bad.parse::<Digest>(), Err(DigestError::Malformed), "{bad}");
        }
    }

    #[test]
    fn verifier_accepts_matching_chunks() {
        let mut v = Verifier::new(HELLO.parse().unwrap());
        v.update(b"hel");
        v.update(b"lo");
        assert_eq!(v.finish(), Ok(Digest::of(b"hello")));
    }

    #[test]
    fn verifier_rejects_changed_blob() {
        let mut v = Verifier::new(HELLO.parse().unwrap());
        v.update(b"hellO");
        assert!(matches!(v.finish(), Err(DigestError::Mismatch { .. })));
    }
}
