//! The Kata versions that the KBS and the CLI accept, with the launch MEASUREMENTs of each.

use std::collections::BTreeMap;

use crate::{Error, Result};

/// The `[data]` key of the oldest Kata version that may run a machine.
pub const MIN_KEY: &str = "triton.min-kata";

/// One line for each version: SNP launch MEASUREMENTs by VM vCPU count. The oldest is the floor.
const VERSIONS: &[(&str, &str)] = &[(
    "4.5.0",
    include_str!("kata/snp-measurements-kata-4.5.0.json"),
)];

/// `major.minor.patch`. Arrays compare number by number.
pub type Version = [u32; 3];

/// Parses `major.minor.patch`, each of at most six digits without leading zeros, as the KBS
/// resource policy does. Any other form gives None.
pub fn version(text: &str) -> Option<Version> {
    let parts: Vec<u32> = text
        .split('.')
        .map(|n| n.parse().ok().filter(|n| *n <= 999_999))
        .collect::<Option<_>>()?;
    let [major, minor, patch] = parts[..] else {
        return None;
    };
    (format!("{major}.{minor}.{patch}") == text).then_some([major, minor, patch])
}

/// The MEASUREMENTs of every accepted version, by VM vCPU count.
pub fn measurements() -> Result<Vec<(Version, BTreeMap<u32, String>)>> {
    VERSIONS
        .iter()
        .map(|(name, table)| {
            let bad = |why: String| Error::Kata(format!("{name}: {why}"));
            let version = version(name).ok_or_else(|| bad("bad version".into()))?;
            let table = serde_json::from_str(table).map_err(|e| bad(e.to_string()))?;
            Ok((version, table))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_as_numbers() {
        assert!(version("4.10.0").unwrap() > version("4.5.0").unwrap());
        assert!(version("10.0.0").unwrap() > version("4.5.0").unwrap());
        for bad in [
            "",
            "4.5",
            "4.5.0.0",
            "4.05.0",
            "4.4.1000000",
            "+4.5.0",
            "4.5.0-rc0",
            "v4.5.0",
        ] {
            assert_eq!(version(bad), None, "{bad}");
        }
    }
}
