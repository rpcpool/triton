//! Local machine files that `triton machine verify` reads later.
//! Layout: `$XDG_DATA_HOME/triton/machines/<id>/{init-data.b64,host-data.hex,pod.yaml}`.
//! Outside [`UNMARKED_REGION`] the directory is `<id>-<region>`.

use std::path::{Path, PathBuf};

use anyhow::Context as _;

use super::config::{parse_region, xdg_dir};
use super::initdata::InitData;

/// The region whose directories carry no region label.
const UNMARKED_REGION: &str = "ams";
pub const INIT_DATA: &str = "init-data.b64";
pub const HOST_DATA: &str = "host-data.hex";
pub const POD: &str = "pod.yaml";

/// `$XDG_DATA_HOME/triton/machines`, or `~/.local/share/triton/machines`.
pub fn root() -> anyhow::Result<PathBuf> {
    Ok(xdg_dir("XDG_DATA_HOME", ".local/share")?
        .join("triton")
        .join("machines"))
}

/// The directory of one machine. Machines in two regions can have the same ID.
pub fn dir(root: &Path, id: &str, region: Option<&str>) -> anyhow::Result<PathBuf> {
    Ok(match region {
        None | Some(UNMARKED_REGION) => root.join(id),
        Some(r) => root.join(format!(
            "{id}-{}",
            parse_region(r).map_err(anyhow::Error::msg)?
        )),
    })
}

/// Writes the files for one machine in `dir`. `init-data.b64` holds the exact annotation string.
pub fn save(dir: &Path, init: &InitData, pod_yaml: &str) -> anyhow::Result<()> {
    create_private_dir(dir)?;
    for (name, data) in [
        (INIT_DATA, init.encoded.as_str()),
        (HOST_DATA, &init.host_data_hex()),
        (POD, pod_yaml),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, data).with_context(|| format!("write {}", path.display()))?;
    }
    Ok(())
}

pub(crate) fn create_private_dir(dir: &Path) -> anyhow::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir)
        .with_context(|| format!("create {}", dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::initdata::{check, tests};

    #[test]
    fn saves_the_three_files() {
        let tmp = tempfile::tempdir().unwrap();
        let init = check(&tests::encode(tests::TOML.as_bytes())).unwrap();
        let id = "0123456789abcdef";
        let dir = dir(tmp.path(), id, None).unwrap();
        assert_eq!(dir, tmp.path().join(id));
        save(&dir, &init, "kind: Pod\n").unwrap();
        let read = |n| std::fs::read_to_string(dir.join(n)).unwrap();
        assert_eq!(read(INIT_DATA), init.encoded);
        assert_eq!(read(HOST_DATA), init.host_data_hex());
        assert_eq!(read(POD), "kind: Pod\n");
    }

    #[test]
    fn equal_ids_in_two_regions_have_their_own_directory() {
        let of = |region| dir(Path::new("/m"), "0123456789abcdef", region);
        assert_eq!(of(Some("ams")).unwrap(), of(None).unwrap());
        assert_eq!(
            of(Some("abc")).unwrap(),
            Path::new("/m/0123456789abcdef-abc")
        );
        assert!(of(Some("../x")).is_err());
    }
}
