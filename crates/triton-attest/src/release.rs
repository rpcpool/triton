//! The release assets that bind a tag to its MEASUREMENTs: `SHA256SUMS` lists the hash of
//! `measurements.json`, and the release workflow signs `SHA256SUMS`. These checks have no I/O.

use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::{Error, GuestPolicy, Result};

/// The asset of a release that holds its MEASUREMENTs and launch policy.
pub const MEASUREMENTS_FILE: &str = "measurements.json";

fn bad<T>(m: impl Into<String>) -> Result<T> {
    Err(Error::Release(m.into()))
}

/// A release's `measurements.json`: the MEASUREMENT of each vCPU model and the launch policy.
#[derive(Deserialize)]
struct ImageMeasurements {
    measurements: std::collections::BTreeMap<String, String>,
    launch: Launch,
}

#[derive(Deserialize)]
struct Launch {
    policy: GuestPolicy,
}

/// What a release publishes: its MEASUREMENTs and its launch policy. A release that runs one
/// vCPU model on every host has one MEASUREMENT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Measurements {
    /// In the order of `measurements.json`, which sorts by vCPU model.
    pub measurements: Vec<[u8; 48]>,
    pub policy: GuestPolicy,
}

impl Measurements {
    /// Parses `measurements.json`. The policy must be confidential, and at least one vCPU
    /// model must have a MEASUREMENT.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let image: ImageMeasurements = serde_json::from_slice(raw)
            .map_err(|e| Error::Release(format!("parse {MEASUREMENTS_FILE}: {e}")))?;
        image.launch.policy.check_confidential()?;
        let mut measurements = Vec::new();
        for (cpu, m) in &image.measurements {
            let mut measurement = [0u8; 48];
            let lower = m.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            if m.len() != 96 || !lower || hex::decode_to_slice(m, &mut measurement).is_err() {
                return bad(format!(
                    "the {cpu} MEASUREMENT is not 96 lowercase hex characters"
                ));
            }
            measurements.push(measurement);
        }
        if measurements.is_empty() {
            return bad(format!("{MEASUREMENTS_FILE} holds no MEASUREMENT"));
        }
        Ok(Self {
            measurements,
            policy: image.launch.policy,
        })
    }

    /// The one MEASUREMENT of the release. A successor entry names no release with more.
    pub fn one(&self) -> Result<[u8; 48]> {
        match self.measurements[..] {
            [measurement] => Ok(measurement),
            _ => bad(format!(
                "the release has {} MEASUREMENTs, not one",
                self.measurements.len()
            )),
        }
    }
}

/// The hash that `SHA256SUMS` lists for `name`. It must list the name exactly once.
pub fn listed_sha256(sums: &[u8], name: &str) -> Result<String> {
    let Ok(text) = std::str::from_utf8(sums) else {
        return bad("SHA256SUMS is not text");
    };
    let mut found = None;
    for line in text.lines() {
        let Some((hash, file)) = line.split_once("  ").or_else(|| line.split_once(" *")) else {
            continue;
        };
        if file == name {
            if found.is_some() {
                return bad(format!("SHA256SUMS lists {name} twice"));
            }
            if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return bad(format!("SHA256SUMS has a bad hash for {name}"));
            }
            found = Some(hash.to_owned());
        }
    }
    found.ok_or_else(|| Error::Release(format!("SHA256SUMS does not list {name}")))
}

/// Checks that `SHA256SUMS` lists `measurements` exactly once under [`MEASUREMENTS_FILE`], and
/// parses it. The caller verifies the signature over `sums`.
pub fn listed_measurements(sums: &[u8], measurements: &[u8]) -> Result<Measurements> {
    let want = listed_sha256(sums, MEASUREMENTS_FILE)?;
    if hex::encode(Sha256::digest(measurements)) != want {
        return bad(format!(
            "{MEASUREMENTS_FILE} does not match its hash in SHA256SUMS"
        ));
    }
    Measurements::parse(measurements)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(policy: &str) -> String {
        format!(
            r#"{{"artifacts":{{}},"launch":{{"policy":"{policy}","vcpus":4}},"measurements":{{"EPYC-Milan":"{}","EPYC-Turin":"{}"}}}}"#,
            "11".repeat(48),
            "33".repeat(48)
        )
    }

    #[test]
    fn a_release_file_gives_its_measurements_and_policy() {
        let parsed = Measurements::parse(json("0x30000").as_bytes()).unwrap();
        assert_eq!(parsed.measurements, [[0x11; 48], [0x33; 48]]);
        assert_eq!(parsed.policy, GuestPolicy(0x30000));
        assert!(parsed.one().is_err());
        assert!(Measurements::parse(json("0xb0000").as_bytes()).is_err());
        let upper = json("0x30000").replace(&"11".repeat(48), &"AB".repeat(48));
        assert!(Measurements::parse(upper.as_bytes()).is_err());
        let one = |m: &str| {
            format!(r#"{{"launch":{{"policy":"0x30000"}},"measurements":{{"EPYC-v4":"{m}"}}}}"#)
        };
        let parsed = Measurements::parse(one(&"44".repeat(48)).as_bytes()).unwrap();
        assert_eq!(parsed.one().unwrap(), [0x44; 48]);
        assert!(Measurements::parse(one("00").as_bytes()).is_err());
        let none = r#"{"launch":{"policy":"0x30000"},"measurements":{}}"#;
        assert!(Measurements::parse(none.as_bytes()).is_err());
    }

    #[test]
    fn sha256sums_must_list_the_file_once() {
        let h = "ab".repeat(32);
        let sums = format!("{h}  OVMF.fd\n{h}  measurements.json\n");
        assert_eq!(
            listed_sha256(sums.as_bytes(), MEASUREMENTS_FILE).unwrap(),
            h
        );
        assert_eq!(listed_sha256(sums.as_bytes(), "OVMF.fd").unwrap(), h);
        assert!(listed_sha256(sums.as_bytes(), "bzImage").is_err());
        let twice = format!("{sums}{h}  measurements.json\n");
        assert!(listed_sha256(twice.as_bytes(), MEASUREMENTS_FILE).is_err());
        let short = "abcd  measurements.json\n";
        assert!(listed_sha256(short.as_bytes(), MEASUREMENTS_FILE).is_err());
        assert!(listed_sha256(&[0xff, 0xfe], MEASUREMENTS_FILE).is_err());
    }

    #[test]
    fn the_listed_file_must_be_the_given_file() {
        let raw = json("0x30000");
        let sums = format!(
            "{}  measurements.json\n",
            hex::encode(Sha256::digest(raw.as_bytes()))
        );
        listed_measurements(sums.as_bytes(), raw.as_bytes()).unwrap();
        let other = raw.replace("\"vcpus\":4", "\"vcpus\":8");
        assert!(listed_measurements(sums.as_bytes(), other.as_bytes()).is_err());
    }
}
