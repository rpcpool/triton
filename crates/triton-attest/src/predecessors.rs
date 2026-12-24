//! The predecessor list of a KBS build: the releases that may send the identity to it, with the
//! MEASUREMENTs that each one published. `kbs/handoff/predecessors.json` holds it:
//! `{"predecessors":{"<tag>":["<96 hex>",..],..},"v":1}`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::handoff::ReleaseTag;
use crate::release::Measurements;
use crate::{Error, Result};

/// The list format version.
pub const VERSION: u32 = 1;
/// The most releases in a list.
pub const MAX_RELEASES: usize = 8;
/// The last release that cannot send the identity to a later one.
const LAST_WITHOUT_HANDOFF: &str = "kbs-v0.2.3";

/// The MEASUREMENTs of each release, by tag.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Predecessors(BTreeMap<String, Vec<[u8; 48]>>);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Json {
    predecessors: BTreeMap<String, Vec<String>>,
    v: u32,
}

fn bad<T>(m: impl Into<String>) -> Result<T> {
    Err(Error::Release(format!("predecessor list: {}", m.into())))
}

impl Predecessors {
    /// Parses a list. Only the text that [`Self::to_json`] writes passes, so a tag that
    /// appears twice fails.
    pub fn parse(text: &str) -> Result<Self> {
        let json: Json = match serde_json::from_str(text) {
            Ok(json) => json,
            Err(e) => return bad(e.to_string()),
        };
        if json.v != VERSION {
            return bad("unknown version");
        }
        let mut list = Self::default();
        for (tag, listed) in &json.predecessors {
            let mut parsed = Vec::new();
            for hex_measurement in listed {
                let mut measurement = [0u8; 48];
                if hex::decode_to_slice(hex_measurement, &mut measurement).is_err() {
                    return bad(format!("a MEASUREMENT of {tag} is not 96 hex characters"));
                }
                parsed.push(measurement);
            }
            list.insert(&ReleaseTag::parse(tag)?, &parsed)?;
        }
        if list.to_json() != text {
            return bad("the text is not in canonical form");
        }
        Ok(list)
    }

    /// The list that a release publishes in its `measurements.json`, which the caller verified.
    /// A file without the list names no predecessor.
    pub fn listed(measurements: &[u8]) -> Result<Self> {
        #[derive(Deserialize)]
        struct Listed {
            #[serde(default)]
            predecessors: BTreeMap<String, Vec<String>>,
        }
        let Listed { predecessors } = match serde_json::from_slice(measurements) {
            Ok(listed) => listed,
            Err(e) => return bad(e.to_string()),
        };
        let json = Json {
            predecessors,
            v: VERSION,
        };
        let text = serde_json::to_string_pretty(&json).expect("a map of strings is JSON");
        Self::parse(&(text + "\n"))
    }

    /// Adds the MEASUREMENTs that `release` published. The caller verified its signed files.
    pub fn add(&mut self, release: &ReleaseTag, published: &Measurements) -> Result<()> {
        self.insert(release, &published.measurements)
    }

    fn insert(&mut self, release: &ReleaseTag, measurements: &[[u8; 48]]) -> Result<()> {
        if measurements.is_empty() || self.0.len() == MAX_RELEASES {
            return bad(format!(
                "{} has no MEASUREMENT, or the list has more than {MAX_RELEASES} releases",
                release.as_str()
            ));
        }
        let mut measurements = measurements.to_vec();
        measurements.sort();
        measurements.dedup();
        if self
            .0
            .insert(release.as_str().to_owned(), measurements)
            .is_some()
        {
            return bad(format!("{} appears twice", release.as_str()));
        }
        Ok(())
    }

    /// The canonical text: sorted tags and MEASUREMENTs, two-space indent and a final newline.
    pub fn to_json(&self) -> String {
        let json = Json {
            predecessors: self
                .0
                .iter()
                .map(|(tag, m)| (tag.clone(), m.iter().map(hex::encode).collect()))
                .collect(),
            v: VERSION,
        };
        let text = serde_json::to_string_pretty(&json).expect("a map of strings is JSON");
        text + "\n"
    }

    /// The listed release tags.
    pub fn releases(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// Every listed MEASUREMENT.
    pub fn measurements(&self) -> Vec<[u8; 48]> {
        self.0.values().flatten().copied().collect()
    }
}

/// The release that the list of `release` must name: the newest published stable release below
/// it that can send the identity.
pub fn required(release: &ReleaseTag, published: &[ReleaseTag]) -> Option<ReleaseTag> {
    let last = ReleaseTag::parse(LAST_WITHOUT_HANDOFF).expect("the constant is a tag");
    published
        .iter()
        .filter(|tag| tag.precedence(&last).is_gt())
        .filter(|tag| tag.is_stable() && tag.precedence(release).is_lt())
        .filter(|tag| tag.precedence(&last).is_gt())
        .max_by(|a, b| a.precedence(b))
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GuestPolicy;

    fn tag(text: &str) -> ReleaseTag {
        ReleaseTag::parse(text).unwrap()
    }

    fn published(byte: u8) -> Measurements {
        Measurements {
            measurements: vec![[byte + 1; 48], [byte; 48]],
            policy: GuestPolicy(0x30000),
        }
    }

    #[test]
    fn a_release_file_gives_the_list_that_it_repeats() {
        let list = r#"{"kbs-v0.2.2":["HEX"]}"#.replace("HEX", &"01".repeat(48));
        let file = format!(r#"{{"measurements":{{}},"predecessors":{list},"tool":"x"}}"#);
        let listed = Predecessors::listed(file.as_bytes()).unwrap();
        assert_eq!(listed.measurements(), [[1; 48]]);
        let none = Predecessors::listed(br#"{"measurements":{}}"#).unwrap();
        assert_eq!(none, Predecessors::default());
        let bad = file.replace("0101", "01zz");
        assert!(Predecessors::listed(bad.as_bytes()).is_err());
    }

    #[test]
    fn a_list_round_trips_with_every_measurement_of_each_release() {
        let mut list = Predecessors::default();
        list.add(&tag("kbs-v0.2.3"), &published(3)).unwrap();
        list.add(&tag("kbs-v0.2.2"), &published(1)).unwrap();
        let text = list.to_json();
        assert_eq!(Predecessors::parse(&text).unwrap(), list);
        assert_eq!(
            list.releases().collect::<Vec<_>>(),
            ["kbs-v0.2.2", "kbs-v0.2.3"]
        );
        assert_eq!(list.measurements(), [[1; 48], [2; 48], [3; 48], [4; 48]]);
        assert!(list.add(&tag("kbs-v0.2.3"), &published(5)).is_err());
    }

    #[test]
    fn a_list_is_parsed_strictly() {
        let mut list = Predecessors::default();
        list.add(&tag("kbs-v0.2.2"), &published(0xab)).unwrap();
        let good = list.to_json();
        let m = "ab".repeat(48);
        for bad in [
            good.replace(&"ac".repeat(48), &"aa".repeat(48)),
            good.replace(&"ac".repeat(48), &m),
            good.replace(&m, &m.to_uppercase()),
            good.replace(&m, &m[2..]),
            good.replace("kbs-v0.2.2", "v0.2.2"),
            good.replace("\"v\": 1", "\"v\": 2"),
            good.replace("\"v\": 1", "\"v\": 1,\n  \"x\": 1"),
            good.replace("  ", " "),
        ] {
            assert_ne!(bad, good);
            assert!(Predecessors::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_required_predecessor_is_the_newest_stable_release_below_the_tag() {
        let published = [
            "kbs-v0.2.2",
            "kbs-v0.10.0-rc.1",
            "kbs-v0.9.0",
            "kbs-v0.10.0",
        ]
        .map(tag);
        let name =
            |release: &str| required(&tag(release), &published).map(|t| t.as_str().to_owned());
        assert_eq!(name("kbs-v0.10.0").as_deref(), Some("kbs-v0.9.0"));
        assert_eq!(name("kbs-v0.10.1").as_deref(), Some("kbs-v0.10.0"));
        assert_eq!(name("kbs-v0.10.0-rc.2").as_deref(), Some("kbs-v0.9.0"));
        assert_eq!(name("kbs-v0.2.2"), None);
        // No release up to kbs-v0.2.3 is a predecessor.
        assert_eq!(name("kbs-v0.3.0"), None);
    }
}
