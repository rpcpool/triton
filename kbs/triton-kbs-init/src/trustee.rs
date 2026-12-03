//! Trustee's state on the data disk. Before each start the init writes the measured resource
//! policy into Trustee's policy storage, so a stored copy never outlives a restart.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::{Error, Result};

/// The KBS resource policy from the image. Trustee keeps a stored policy and never replaces it.
pub const RESOURCE_POLICY: &str = include_str!("../../trustee/resource-policy.rego");

/// Claims that the SNP signature check does not cover. No shipped policy may read them.
pub const UNSIGNED_CLAIMS: [&str; 4] =
    ["fmc", "launch_mit_vector", "current_mit_vector", "reserved"];

/// Trustee's LocalFs storage root, `dir_path` in `kbs.toml`.
pub fn storage_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("trustee")
}

/// The file that holds the KBS resource policy: namespace `kbs`, key `resource-policy.rego`.
pub fn resource_policy_path(state_dir: &Path) -> PathBuf {
    storage_dir(state_dir)
        .join("kbs")
        .join("resource-policy.rego")
}

/// Writes [`RESOURCE_POLICY`] over any stored copy, through a synced temporary file.
pub fn prepare(state_dir: &Path) -> Result<()> {
    let path = resource_policy_path(state_dir);
    let io = |e| Error::Io(path.display().to_string(), e);
    let dir = path
        .parent()
        .ok_or_else(|| Error::Config("policy path".into()))?;
    fs::create_dir_all(dir).map_err(io)?;
    let tmp = dir.join("resource-policy.rego.tmp");
    let mut file = fs::File::create(&tmp).map_err(io)?;
    file.write_all(RESOURCE_POLICY.as_bytes()).map_err(io)?;
    file.sync_all().map_err(io)?;
    fs::rename(&tmp, &path).map_err(io)?;
    fs::File::open(dir).and_then(|d| d.sync_all()).map_err(io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_replaces_a_modified_policy() {
        let dir = std::env::temp_dir().join(format!("trustee-prepare-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        prepare(&dir).unwrap();
        assert_eq!(
            fs::read_to_string(resource_policy_path(&dir)).unwrap(),
            RESOURCE_POLICY
        );
        fs::write(
            resource_policy_path(&dir),
            "package policy\ndefault allow := true\n",
        )
        .unwrap();
        prepare(&dir).unwrap();
        assert_eq!(
            fs::read_to_string(resource_policy_path(&dir)).unwrap(),
            RESOURCE_POLICY
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The shipped policies must not read claims that the SNP signature does not cover.
    #[test]
    fn shipped_policies_read_only_signed_claims() {
        for (name, text) in [("resource-policy.rego", RESOURCE_POLICY)] {
            for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
                for claim in UNSIGNED_CLAIMS {
                    assert!(!line.contains(claim), "{name} reads {claim}: {line}");
                }
            }
        }
    }
}
