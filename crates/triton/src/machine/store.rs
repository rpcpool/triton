//! Local machine files that `triton machine verify` reads later.
//! Layout: `$XDG_DATA_HOME/triton/machines/<id>/{init-data.b64,host-data.hex,pod.yaml}`.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;

use super::config::xdg_dir;
use super::initdata::InitData;
pub const INIT_DATA: &str = "init-data.b64";
pub const HOST_DATA: &str = "host-data.hex";
pub const POD: &str = "pod.yaml";

/// `$XDG_DATA_HOME/triton/machines`, or `~/.local/share/triton/machines`.
pub fn root() -> anyhow::Result<PathBuf> {
    Ok(xdg_dir("XDG_DATA_HOME", ".local/share")?
        .join("triton")
        .join("machines"))
}

/// Writes the files for one machine and syncs them. `init-data.b64` holds the exact annotation
/// string. It never changes a file that exists.
pub fn save(root: &Path, id: &str, init: &InitData, pod_yaml: &str) -> anyhow::Result<PathBuf> {
    let dir = root.join(id);
    create_private_dir(&dir)?;
    for (name, data) in [
        (INIT_DATA, init.encoded.as_str()),
        (HOST_DATA, &init.host_data_hex()),
        (POD, pod_yaml),
    ] {
        let path = dir.join(name);
        let write = || {
            let mut file = std::fs::File::create_new(&path)?;
            file.write_all(data.as_bytes())?;
            file.sync_all()
        };
        write().with_context(|| format!("write {}", path.display()))?;
    }
    #[cfg(unix)]
    for folder in [&dir, root] {
        std::fs::File::open(folder)
            .and_then(|f| f.sync_all())
            .with_context(|| format!("sync {}", folder.display()))?;
    }
    Ok(dir)
}

/// Removes the files of a machine that the API refused for its generated name.
pub fn discard(dir: &Path) -> anyhow::Result<()> {
    for name in [INIT_DATA, HOST_DATA, POD] {
        let path = dir.join(name);
        std::fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
    }
    Ok(())
}

/// The machine ID for each HOST_DATA that `create` saved on this computer.
pub fn hosts(root: &Path) -> anyhow::Result<BTreeMap<String, String>> {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(e).with_context(|| format!("read {}", root.display())),
    };
    let mut hosts = BTreeMap::new();
    for entry in entries {
        let entry = entry?;
        if let Ok(hash) = std::fs::read_to_string(entry.path().join(HOST_DATA)) {
            let id = entry.file_name().to_string_lossy().into_owned();
            hosts.insert(hash.trim().to_owned(), id);
        }
    }
    Ok(hosts)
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
    }
}
