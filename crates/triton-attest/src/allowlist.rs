//! The published KBS release allowlist and revocation list. Callers must check the cosign
//! signatures on `allowlist.json` and `revocations.json` before they parse them here.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::policy::GuestPolicy;
use crate::{Error, Result};

const FORMAT_VERSION: u32 = 1;

/// One KBS release: its tag, launch MEASUREMENT and guest policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistEntry {
    pub release: String,
    #[serde(with = "hex_48")]
    pub measurement: [u8; 48],
    pub policy: GuestPolicy,
}

/// `allowlist.json`: append-only, one entry per published release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allowlist {
    pub version: u32,
    pub releases: Vec<AllowlistEntry>,
}

/// `revocations.json`: release tags that must never receive keys again.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revocations {
    pub version: u32,
    pub revoked: Vec<String>,
}

impl Allowlist {
    /// Parses and validates: known format, `kbs-v` tags, confidential policies, no duplicates.
    pub fn from_json(json: &[u8]) -> Result<Self> {
        let list: Self =
            serde_json::from_slice(json).map_err(|e| Error::Allowlist(e.to_string()))?;
        if list.version != FORMAT_VERSION {
            return Err(Error::Allowlist(format!(
                "unknown version {}",
                list.version
            )));
        }
        let mut releases = HashSet::new();
        let mut measurements = HashSet::new();
        for entry in &list.releases {
            check_release_tag(&entry.release)?;
            entry.policy.check_confidential()?;
            if !releases.insert(&entry.release) {
                return Err(Error::Allowlist(format!(
                    "duplicate release {}",
                    entry.release
                )));
            }
            if !measurements.insert(entry.measurement) {
                return Err(Error::Allowlist(format!(
                    "duplicate measurement {}",
                    hex::encode(entry.measurement)
                )));
            }
        }
        Ok(list)
    }

    /// The entry for a MEASUREMENT, unless it is missing or revoked.
    pub fn lookup(
        &self,
        measurement: &[u8; 48],
        revocations: &Revocations,
    ) -> Result<&AllowlistEntry> {
        let entry = self
            .releases
            .iter()
            .find(|e| e.measurement == *measurement)
            .ok_or_else(|| Error::UnknownMeasurement(hex::encode(measurement)))?;
        if revocations.revoked.contains(&entry.release) {
            return Err(Error::Revoked(entry.release.clone()));
        }
        Ok(entry)
    }
}

/// The release tags that this build always revokes. A verifier adds tags and removes none.
pub const REVOKED: &[&str] = &[];

impl Revocations {
    /// The revocations of this build: [`REVOKED`].
    pub fn compiled() -> Result<Self> {
        Self::of(REVOKED)
    }

    /// The list that revokes `tags`. Each one must be a release tag.
    pub fn of(tags: &[&str]) -> Result<Self> {
        let mut list = Self {
            version: FORMAT_VERSION,
            revoked: Vec::new(),
        };
        for tag in tags {
            check_release_tag(tag)?;
            if !list.revoked.iter().any(|r| r == tag) {
                list.revoked.push((*tag).to_owned());
            }
        }
        Ok(list)
    }

    /// Adds every tag of `more` that this list does not hold. No tag leaves the list.
    pub fn add(&mut self, more: &Self) {
        for tag in &more.revoked {
            if !self.revoked.contains(tag) {
                self.revoked.push(tag.clone());
            }
        }
    }

    pub fn from_json(json: &[u8]) -> Result<Self> {
        let list: Self =
            serde_json::from_slice(json).map_err(|e| Error::Allowlist(e.to_string()))?;
        if list.version != FORMAT_VERSION {
            return Err(Error::Allowlist(format!(
                "unknown revocations version {}",
                list.version
            )));
        }
        for tag in &list.revoked {
            check_release_tag(tag)?;
        }
        Ok(list)
    }
}

/// A KBS release tag: `kbs-v` followed by `[0-9A-Za-z.+-]`.
pub fn check_release_tag(tag: &str) -> Result<()> {
    let ok = tag.strip_prefix("kbs-v").is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
    });
    if ok {
        Ok(())
    } else {
        Err(Error::Allowlist(format!(
            "{tag:?} is not a kbs-v release tag"
        )))
    }
}

mod hex_48 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 48], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 48], D::Error> {
        let s = String::deserialize(d)?;
        if s.len() != 96 || s.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(serde::de::Error::custom(
                "measurement must be 96 lowercase hex characters",
            ));
        }
        let mut out = [0u8; 48];
        hex::decode_to_slice(&s, &mut out).map_err(serde::de::Error::custom)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(byte: u8) -> String {
        hex::encode([byte; 48])
    }

    fn list(entries: &[(&str, String, &str)]) -> Vec<u8> {
        let releases: Vec<_> = entries
            .iter()
            .map(|(r, m, p)| serde_json::json!({"release": r, "measurement": m, "policy": p}))
            .collect();
        serde_json::to_vec(&serde_json::json!({"version": 1, "releases": releases})).unwrap()
    }

    #[test]
    fn lookup_finds_and_revokes() {
        let allow = Allowlist::from_json(&list(&[
            ("kbs-v0.1.0", m(1), "0x30000"),
            ("kbs-v0.2.0", m(2), "0x30000"),
        ]))
        .unwrap();
        let none = Revocations::default();
        assert_eq!(allow.lookup(&[2; 48], &none).unwrap().release, "kbs-v0.2.0");
        assert!(matches!(
            allow.lookup(&[3; 48], &none),
            Err(Error::UnknownMeasurement(_))
        ));
        let revoked = Revocations::from_json(br#"{"version":1,"revoked":["kbs-v0.1.0"]}"#).unwrap();
        assert!(matches!(
            allow.lookup(&[1; 48], &revoked),
            Err(Error::Revoked(_))
        ));
        assert!(allow.lookup(&[2; 48], &revoked).is_ok());
    }

    #[test]
    fn a_revocation_list_only_grows() {
        assert_eq!(Revocations::compiled().unwrap().revoked, REVOKED);
        let mut revoked = Revocations::of(&["kbs-v0.1.0", "kbs-v0.1.0"]).unwrap();
        assert_eq!((revoked.version, revoked.revoked.len()), (1, 1));
        assert!(Revocations::of(&["v0.1.0"]).is_err());
        // A second list adds its tags. An empty one, or a repeat, takes nothing away.
        revoked.add(&Revocations::default());
        revoked.add(&Revocations::of(&["kbs-v0.2.0", "kbs-v0.1.0"]).unwrap());
        assert_eq!(revoked.revoked, ["kbs-v0.1.0", "kbs-v0.2.0"]);
        let allow = Allowlist::from_json(&list(&[("kbs-v0.2.0", m(2), "0x30000")])).unwrap();
        assert!(matches!(
            allow.lookup(&[2; 48], &revoked),
            Err(Error::Revoked(_))
        ));
    }

    #[test]
    fn rejects_bad_entries() {
        let bad = [
            list(&[("v0.1.0", m(1), "0x30000")]),
            list(&[("kbs-v0.1.0", m(1), "0xb0000")]),
            list(&[
                ("kbs-v0.1.0", m(1), "0x30000"),
                ("kbs-v0.1.0", m(2), "0x30000"),
            ]),
            list(&[
                ("kbs-v0.1.0", m(1), "0x30000"),
                ("kbs-v0.2.0", m(1), "0x30000"),
            ]),
            list(&[("kbs-v0.1.0", "ab".into(), "0x30000")]),
            list(&[("kbs-v0.1.0", m(0xab).to_uppercase(), "0x30000")]),
            br#"{"version":2,"releases":[]}"#.to_vec(),
            br#"{"version":1,"releases":[],"extra":1}"#.to_vec(),
        ];
        for json in bad {
            assert!(
                Allowlist::from_json(&json).is_err(),
                "{}",
                String::from_utf8_lossy(&json)
            );
        }
    }

    #[test]
    fn release_tags() {
        for good in ["kbs-v1.0.0", "kbs-v1.0.0-rc.1"] {
            check_release_tag(good).unwrap();
        }
        for bad in ["v1.0.0", "kbs-v", "kbs-v1 0", "kbs-v1\"", "KBS-v1"] {
            assert!(check_release_tag(bad).is_err(), "{bad}");
        }
    }
}
