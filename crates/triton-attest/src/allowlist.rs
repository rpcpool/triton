//! The published KBS release allowlist. Callers must check the cosign signature on
//! `allowlist.json` before they parse it here.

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

    /// The entry for a MEASUREMENT, unless it is missing.
    pub fn lookup(&self, measurement: &[u8; 48]) -> Result<&AllowlistEntry> {
        self.releases
            .iter()
            .find(|e| e.measurement == *measurement)
            .ok_or_else(|| Error::UnknownMeasurement(hex::encode(measurement)))
    }
}

/// A KBS release tag: `kbs-v` followed by `[0-9A-Za-z._+-]`, at most 64 bytes.
pub fn check_release_tag(tag: &str) -> Result<()> {
    let ok = tag.len() <= crate::handoff::MAX_TAG_LEN
        && tag.strip_prefix("kbs-v").is_some_and(|rest| {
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

pub(crate) mod hex_48 {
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
    fn lookup_finds_a_listed_measurement() {
        let allow = Allowlist::from_json(&list(&[
            ("kbs-v0.1.0", m(1), "0x30000"),
            ("kbs-v0.2.0", m(2), "0x30000"),
        ]))
        .unwrap();
        assert_eq!(allow.lookup(&[2; 48]).unwrap().release, "kbs-v0.2.0");
        assert!(matches!(
            allow.lookup(&[3; 48]),
            Err(Error::UnknownMeasurement(_))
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
        let max_len = format!("kbs-v{}", "1".repeat(crate::handoff::MAX_TAG_LEN - 5));
        let too_long = format!("kbs-v{}", "1".repeat(crate::handoff::MAX_TAG_LEN - 4));
        for good in ["kbs-v1.0.0", "kbs-v1.0.0-rc.1", max_len.as_str()] {
            check_release_tag(good).unwrap();
        }
        for bad in [
            "v1.0.0",
            "kbs-v",
            "kbs-v1 0",
            "kbs-v1\"",
            "KBS-v1",
            too_long.as_str(),
        ] {
            assert!(check_release_tag(bad).is_err(), "{bad}");
        }
    }
}
