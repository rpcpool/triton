//! The predecessor list of a KBS build: the releases that may send the identity to it, with the
//! MEASUREMENTs that each one published. `kbs/handoff/predecessors.json` holds it:
//! `{"predecessors":{"<tag>":{"<product>":"<96 hex>",..},..},"v":1}`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::handoff::{ReleaseTag, key_product, product_key};
use crate::release::Measurements;
use crate::{Error, Product, Result};

/// The list format version.
pub const VERSION: u32 = 1;
/// The most releases in a list.
pub const MAX_RELEASES: usize = 8;

/// The MEASUREMENT of each product, by release tag.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Predecessors(BTreeMap<String, BTreeMap<&'static str, [u8; 48]>>);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Json {
    predecessors: BTreeMap<String, BTreeMap<String, String>>,
    v: u32,
}

fn bad<T>(m: impl Into<String>) -> Result<T> {
    Err(Error::Release(format!("predecessor list: {}", m.into())))
}

impl Predecessors {
    /// Parses a list. Only the text that [`Self::to_json`] writes passes, so a tag or a product
    /// that appears twice fails.
    pub fn parse(text: &str) -> Result<Self> {
        let json: Json = match serde_json::from_str(text) {
            Ok(json) => json,
            Err(e) => return bad(e.to_string()),
        };
        if json.v != VERSION {
            return bad("unknown version");
        }
        let mut list = Self::default();
        for (tag, products) in &json.predecessors {
            let mut parsed = Vec::new();
            for (key, hex_measurement) in products {
                let mut measurement = [0u8; 48];
                if hex::decode_to_slice(hex_measurement, &mut measurement).is_err() {
                    return bad(format!(
                        "the {key} MEASUREMENT of {tag} is not 96 hex characters"
                    ));
                }
                parsed.push((key_product(key)?, measurement));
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
            predecessors: BTreeMap<String, BTreeMap<String, String>>,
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
        self.insert(release, &published.products)
    }

    fn insert(&mut self, release: &ReleaseTag, products: &[(Product, [u8; 48])]) -> Result<()> {
        if products.is_empty() || self.0.len() == MAX_RELEASES {
            return bad(format!(
                "{} has no MEASUREMENT, or the list has more than {MAX_RELEASES} releases",
                release.as_str()
            ));
        }
        let products = products.iter().map(|(p, m)| (product_key(*p), *m));
        if self
            .0
            .insert(release.as_str().to_owned(), products.collect())
            .is_some()
        {
            return bad(format!("{} appears twice", release.as_str()));
        }
        Ok(())
    }

    /// The canonical text: sorted keys, two-space indent and a final newline.
    pub fn to_json(&self) -> String {
        let products = |m: &BTreeMap<&str, [u8; 48]>| {
            m.iter()
                .map(|(p, m)| ((*p).to_owned(), hex::encode(m)))
                .collect()
        };
        let json = Json {
            predecessors: self
                .0
                .iter()
                .map(|(tag, m)| (tag.clone(), products(m)))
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

    /// Every listed MEASUREMENT with its product.
    pub fn measurements(&self) -> Result<Vec<(Product, [u8; 48])>> {
        self.0
            .values()
            .flatten()
            .map(|(key, m)| Ok((key_product(key)?, *m)))
            .collect()
    }
}

/// The release that the list of `release` must name: the newest published stable release below it.
pub fn required(release: &ReleaseTag, published: &[ReleaseTag]) -> Option<ReleaseTag> {
    published
        .iter()
        .filter(|tag| tag.is_stable() && tag.precedence(release).is_lt())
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
            products: vec![
                (Product::Milan, [byte; 48]),
                (Product::Turin, [byte + 1; 48]),
            ],
            policy: GuestPolicy(0x30000),
        }
    }

    #[test]
    fn a_release_file_gives_the_list_that_it_repeats() {
        let list = r#"{"kbs-v0.2.2":{"milan":"HEX"}}"#.replace("HEX", &"01".repeat(48));
        let file = format!(r#"{{"measurements":{{}},"predecessors":{list},"tool":"x"}}"#);
        let listed = Predecessors::listed(file.as_bytes()).unwrap();
        assert_eq!(listed.measurements().unwrap(), [(Product::Milan, [1; 48])]);
        let none = Predecessors::listed(br#"{"measurements":{}}"#).unwrap();
        assert_eq!(none, Predecessors::default());
        let bad = file.replace("milan", "rome");
        assert!(Predecessors::listed(bad.as_bytes()).is_err());
    }

    #[test]
    fn a_list_round_trips_with_every_product_of_each_release() {
        let mut list = Predecessors::default();
        list.add(&tag("kbs-v0.2.3"), &published(3)).unwrap();
        list.add(&tag("kbs-v0.2.2"), &published(1)).unwrap();
        let text = list.to_json();
        assert_eq!(Predecessors::parse(&text).unwrap(), list);
        assert_eq!(
            list.releases().collect::<Vec<_>>(),
            ["kbs-v0.2.2", "kbs-v0.2.3"]
        );
        assert_eq!(
            list.measurements().unwrap(),
            [
                (Product::Milan, [1; 48]),
                (Product::Turin, [2; 48]),
                (Product::Milan, [3; 48]),
                (Product::Turin, [4; 48])
            ]
        );
        assert!(list.add(&tag("kbs-v0.2.3"), &published(5)).is_err());
    }

    #[test]
    fn a_list_is_parsed_strictly() {
        let mut list = Predecessors::default();
        list.add(&tag("kbs-v0.2.2"), &published(0xab)).unwrap();
        let good = list.to_json();
        let m = "ab".repeat(48);
        for bad in [
            good.replace("milan", "zen9"),
            good.replace("milan", "turin"),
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
    }
}
