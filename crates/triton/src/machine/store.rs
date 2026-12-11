//! Local machine files that `triton machine verify` reads later.
//! Layout: `$XDG_DATA_HOME/triton/machines/<id>/{init-data.b64,host-data.hex,pod.yaml}`.

use std::path::{Path, PathBuf};

use anyhow::Context as _;

use super::config::xdg_dir;
use super::initdata::InitData;
use super::template::OWNER_STAND_IN;

const LABEL_OWNER: &str = "triton.one/owner";

pub const INIT_DATA: &str = "init-data.b64";
pub const HOST_DATA: &str = "host-data.hex";
pub const POD: &str = "pod.yaml";

/// `$XDG_DATA_HOME/triton/machines`, or `~/.local/share/triton/machines`.
pub fn root() -> anyhow::Result<PathBuf> {
    Ok(xdg_dir("XDG_DATA_HOME", ".local/share")?
        .join("triton")
        .join("machines"))
}

/// Writes the files for one machine. `init-data.b64` holds the exact annotation string.
pub fn save(root: &Path, id: &str, init: &InitData, pod_yaml: &str) -> anyhow::Result<PathBuf> {
    let dir = root.join(id);
    create_private_dir(&dir)?;
    for (name, data) in [
        (INIT_DATA, init.encoded.as_str()),
        (HOST_DATA, &init.host_data_hex()),
        (POD, pod_yaml),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, data).with_context(|| format!("write {}", path.display()))?;
    }
    Ok(dir)
}

/// Puts the real owner into the stored `pod.yaml` label. The policy does not cover labels.
pub fn set_owner(dir: &Path, owner: &str) -> anyhow::Result<()> {
    let valid = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.');
    if owner.is_empty() || !owner.bytes().all(valid) {
        anyhow::bail!("the scheduler answered an invalid owner {owner:?}");
    }
    let path = dir.join(POD);
    let pod = std::fs::read_to_string(&path)?;
    let from = format!("{LABEL_OWNER}: {OWNER_STAND_IN}\n");
    if pod.matches(&from).count() != 1 {
        anyhow::bail!("{} has no single owner label to fill", path.display());
    }
    std::fs::write(
        &path,
        pod.replace(&from, &format!("{LABEL_OWNER}: {owner}\n")),
    )?;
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
        let dir = save(tmp.path(), "0123456789abcdef", &init, "kind: Pod\n").unwrap();
        assert_eq!(dir, tmp.path().join("0123456789abcdef"));
        let read = |n| std::fs::read_to_string(dir.join(n)).unwrap();
        assert_eq!(read(INIT_DATA), init.encoded);
        assert_eq!(read(HOST_DATA), init.host_data_hex());
        assert_eq!(read(POD), "kind: Pod\n");
        assert!(set_owner(&dir, "acct-1").is_err());
    }

    #[test]
    fn fills_the_owner_label() {
        let tmp = tempfile::tempdir().unwrap();
        let pod = "metadata:\n  labels:\n    triton.one/machine: 0123456789abcdef\n    triton.one/owner: unknown\n";
        std::fs::write(tmp.path().join(POD), pod).unwrap();
        assert!(set_owner(tmp.path(), "a b").is_err());
        set_owner(tmp.path(), "acct-1").unwrap();
        let got = std::fs::read_to_string(tmp.path().join(POD)).unwrap();
        assert_eq!(got, pod.replace("owner: unknown", "owner: acct-1"));
    }
}
