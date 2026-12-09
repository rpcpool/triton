//! Trustee's state on the data disk. Before each start the init writes the measured resource
//! policy into Trustee's policy storage, so a stored copy never outlives a restart.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use triton_attest::{Roots, Vcek, guestvceks};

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

/// The VCEK file names in Trustee's offline store: `vcek/<hwid>/<tcb>_vcek.der` and the
/// flat `vcek/<hwid>/vcek.der` that Trustee tries next.
pub fn vcek_paths(store: &Path, vcek: &Vcek) -> [PathBuf; 2] {
    let tcb = vcek.tcb();
    let mut prefix = format!(
        "bl{:02}_tee{:02}_snp{:02}_ucode{:02}",
        tcb.bootloader, tcb.tee, tcb.snp, tcb.microcode
    );
    if let Some(fmc) = tcb.fmc {
        prefix.push_str(&format!("_fmc{fmc:02}"));
    }
    let dir = store.join("vcek").join(hex::encode(vcek.hw_id()));
    [dir.join(format!("{prefix}_vcek.der")), dir.join("vcek.der")]
}

/// Writes the verified VCEK into Trustee's offline store, so the AS verifies reports from
/// guests on this chip and TCB without AMD KDS.
pub fn stage_vcek(store: &Path, vcek: &Vcek, der: &[u8]) -> Result<()> {
    for path in vcek_paths(store, vcek) {
        let io = |e| Error::Io(path.display().to_string(), e);
        fs::create_dir_all(
            path.parent()
                .ok_or_else(|| Error::Config("vcek path".into()))?,
        )
        .map_err(io)?;
        fs::write(&path, der).map_err(io)?;
    }
    Ok(())
}

/// Verifies the guest VCEK list from fw_cfg against `roots`. No list gives no VCEKs.
pub fn guest_vceks(raw: Option<&[u8]>, roots: &Roots) -> Result<Vec<(Vcek, Vec<u8>)>> {
    match raw {
        None => Ok(Vec::new()),
        Some(raw) => Ok(guestvceks::parse_and_verify(raw, roots)?),
    }
}

/// Writes verified guest VCEKs under their TCB file names only. The flat `vcek.der` of each
/// chip stays the KBS's own, so a guest entry never replaces it.
pub fn stage_guest_vceks(store: &Path, vceks: &[(Vcek, Vec<u8>)]) -> Result<()> {
    for (vcek, der) in vceks {
        let [path, _] = vcek_paths(store, vcek);
        let io = |e| Error::Io(path.display().to_string(), e);
        fs::create_dir_all(
            path.parent()
                .ok_or_else(|| Error::Config("vcek path".into()))?,
        )
        .map_err(io)?;
        fs::write(&path, der).map_err(io)?;
    }
    Ok(())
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

    #[test]
    fn staged_vceks_use_trustee_file_names() {
        let milan = include_bytes!("../../../crates/triton-attest/tests/data/vcek_milan.der");
        let vcek = Vcek::from_der(milan).unwrap();
        let [tcb, flat] = vcek_paths(Path::new("/s"), &vcek);
        let dir = format!("/s/vcek/{}", hex::encode(vcek.hw_id()));
        assert_eq!(
            tcb,
            Path::new(&format!("{dir}/bl03_tee00_snp08_ucode115_vcek.der"))
        );
        assert_eq!(flat, Path::new(&format!("{dir}/vcek.der")));
        let turin = include_bytes!("../../../crates/triton-attest/tests/data/vcek_turin.der");
        let [tcb, _] = vcek_paths(Path::new("/s"), &Vcek::from_der(turin).unwrap());
        assert!(
            tcb.starts_with("/s/vcek/1e550a8ee5cf9f4d"),
            "{}",
            tcb.display()
        );
        assert!(tcb.to_str().unwrap().ends_with("_ucode09_fmc00_vcek.der"));

        let dir = std::env::temp_dir().join(format!("trustee-vcek-{}", std::process::id()));
        stage_vcek(&dir, &vcek, milan).unwrap();
        for path in vcek_paths(&dir, &vcek) {
            assert_eq!(fs::read(path).unwrap(), milan);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn guest_vceks_are_verified_and_staged_by_tcb_name() {
        let roots = Roots::pinned().unwrap();
        assert!(guest_vceks(None, &roots).unwrap().is_empty());
        let milan = include_bytes!("../../../crates/triton-attest/tests/data/vcek_milan.der");
        let turin = include_bytes!("../../../crates/triton-attest/tests/data/vcek_turin.der");
        let entry = |product, der: &[u8]| guestvceks::Entry {
            product,
            der: der.to_vec(),
        };
        let raw = guestvceks::encode(&[
            entry(triton_attest::Product::Milan, milan),
            entry(triton_attest::Product::Turin, turin),
        ])
        .unwrap();
        let vceks = guest_vceks(Some(&raw), &roots).unwrap();
        let dir = std::env::temp_dir().join(format!("trustee-guest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        stage_guest_vceks(&dir, &vceks).unwrap();
        for (vcek, der) in &vceks {
            let [tcb, flat] = vcek_paths(&dir, vcek);
            assert_eq!(&fs::read(tcb).unwrap(), der);
            assert!(!flat.exists());
        }
        fs::remove_dir_all(&dir).unwrap();

        // The test chain is not AMD's, and the host cannot relabel a VCEK.
        let golden =
            include_bytes!("../../../crates/triton-attest/tests/data/test-guest-vceks.bin");
        assert!(guest_vceks(Some(golden), &roots).is_err());
        let relabelled =
            guestvceks::encode(&[entry(triton_attest::Product::Genoa, milan)]).unwrap();
        assert!(guest_vceks(Some(&relabelled), &roots).is_err());
        assert!(guest_vceks(Some(&raw[..raw.len() - 1]), &roots).is_err());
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
