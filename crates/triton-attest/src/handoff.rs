//! What both sides of a handoff compute: the strict release tag with its order, and the
//! REPORT_DATA of the receiver's offer and of the sender's grant.

use std::cmp::Ordering;

use sha2::{Digest as _, Sha512};

use crate::{Error, Result};

/// Domain separator of [`offer_report_data`].
pub const OFFER_DOMAIN: &[u8] = b"triton-kbs/v1 handoff-offer";
/// Domain separator of [`grant_report_data`].
pub const GRANT_DOMAIN: &[u8] = b"triton-kbs/v1 handoff-grant";
/// Prefix of the HPKE `info`: this, then the digest of the encrypted data.
pub const SEAL_INFO: &[u8] = b"triton-kbs/v1 handoff";
/// The longest release tag.
pub const MAX_TAG_LEN: usize = 64;

fn sha512(domain: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new_with_prefix(domain);
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

/// The REPORT_DATA of a receiver. It binds the SHA-384 of the encrypted data that it holds and
/// its HPKE key, an uncompressed SEC1 P-384 point.
pub fn offer_report_data(data: &[u8; 48], key: &[u8; 97]) -> [u8; 64] {
    sha512(OFFER_DOMAIN, &[data, key])
}

/// The REPORT_DATA of a sender. It binds the sealed payload that only the receiver opens.
pub fn grant_report_data(sealed: &[u8]) -> [u8; 64] {
    sha512(GRANT_DOMAIN, &[sealed])
}

/// One pre-release identifier of a tag. The derived order is that of semver 2.0.0 section 11:
/// numbers order by value and before every text identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Identifier {
    Numeric(u64),
    Text(String),
}

/// A release tag `kbs-v<major>.<minor>.<patch>[-<pre-release>]`, parsed strictly. It accepts
/// a subset of the release workflow's tag pattern: a number has no leading zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseTag {
    parts: [u64; 3],
    pre: Vec<Identifier>,
}

fn number(s: &str) -> Option<u64> {
    let digits = !s.is_empty() && s.len() <= 18 && s.bytes().all(|b| b.is_ascii_digit());
    if !digits || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    s.parse().ok()
}

impl ReleaseTag {
    pub fn parse(tag: &str) -> Result<Self> {
        Self::read(tag)
            .ok_or_else(|| Error::Release(format!("{tag:?} is not a kbs-v<semver> release tag")))
    }

    fn read(tag: &str) -> Option<Self> {
        if tag.len() > MAX_TAG_LEN {
            return None;
        }
        let version = tag.strip_prefix("kbs-v")?;
        let (core, pre) = match version.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (version, None),
        };
        let parts: Vec<u64> = core.split('.').map(number).collect::<Option<_>>()?;
        let mut identifiers = Vec::new();
        for id in pre.into_iter().flat_map(|pre| pre.split('.')) {
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return None;
            }
            identifiers.push(if id.bytes().all(|b| b.is_ascii_digit()) {
                Identifier::Numeric(number(id)?)
            } else {
                Identifier::Text(id.to_owned())
            });
        }
        Some(Self {
            parts: parts.try_into().ok()?,
            pre: identifiers,
        })
    }

    /// True for a tag without a pre-release part.
    pub fn is_stable(&self) -> bool {
        self.pre.is_empty()
    }

    /// Semver 2.0.0 precedence.
    pub fn precedence(&self, other: &Self) -> Ordering {
        self.parts
            .cmp(&other.parts)
            .then_with(|| self.is_stable().cmp(&other.is_stable()))
            .then_with(|| self.pre.cmp(&other.pre))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(s: &str) -> ReleaseTag {
        ReleaseTag::parse(s).unwrap()
    }

    #[test]
    fn tags_parse_strictly() {
        for good in [
            "kbs-v0.0.0",
            "kbs-v999999.999999.999999",
            "kbs-v1.0.0-rc.1",
            "kbs-v0.0.0-dev",
            "kbs-v1.0.0-alpha.beta.3",
        ] {
            tag(good);
        }
        for bad in [
            "",
            "v1.2.3",
            "kbs-1.2.3",
            "kbs-v1.2",
            "kbs-v1.2.3.4",
            "kbs-v01.2.3",
            "kbs-v1.2.3-",
            "kbs-v1.2.3-rc..1",
            "kbs-v1.2.3-rc.01",
            "kbs-v1.2.3-rc_1",
            "kbs-v1.2.3-rc-1",
            "kbs-v1.2.3+build",
            "kbs-v1.2.3 ",
            " kbs-v1.2.3",
            "kbs-v1.2.3\n",
            "KBS-v1.2.3",
            "kbs-v1.2.x",
            "kbs-v-1.2.3",
        ] {
            assert!(ReleaseTag::parse(bad).is_err(), "{bad:?}");
        }
        let long = format!("kbs-v1.2.3-{}", "a".repeat(MAX_TAG_LEN));
        assert!(ReleaseTag::parse(&long).is_err());
    }

    #[test]
    fn precedence_is_that_of_semver() {
        let order = [
            "kbs-v1.0.0-alpha",
            "kbs-v1.0.0-alpha.1",
            "kbs-v1.0.0-alpha.beta",
            "kbs-v1.0.0-beta",
            "kbs-v1.0.0-beta.2",
            "kbs-v1.0.0-beta.11",
            "kbs-v1.0.0-rc.1",
            "kbs-v1.0.0",
            "kbs-v1.0.1",
            "kbs-v1.1.0",
            "kbs-v2.0.0",
        ];
        for (i, a) in order.iter().enumerate() {
            for (j, b) in order.iter().enumerate() {
                assert_eq!(tag(a).precedence(&tag(b)), i.cmp(&j), "{a} {b}");
            }
            assert_eq!(tag(a).is_stable(), i > 6, "{a}");
        }
    }

    #[test]
    fn report_data_covers_every_part_and_the_side() {
        let base = offer_report_data(&[1; 48], &[2; 97]);
        assert_ne!(base, offer_report_data(&[3; 48], &[2; 97]));
        assert_ne!(base, offer_report_data(&[1; 48], &[3; 97]));
        let same = [[1u8; 48].as_slice(), &[2; 97]].concat();
        assert_ne!(base, grant_report_data(&same));
    }
}
