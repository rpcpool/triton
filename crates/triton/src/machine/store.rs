//! Local machine files that `triton machine verify` reads later.
//! Layout: `$XDG_DATA_HOME/triton/machines/<id>/{init-data.b64,host-data.hex,pod.yaml}`.
//! Outside [`UNMARKED_REGION`] the directory is `<id>-<region>`.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;

use super::api::valid_id;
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

/// The ID and the region label in the name of a machine directory.
fn parse_dir(name: &str) -> Option<(&str, Option<&str>)> {
    let (id, region) = match name.split_once('-') {
        Some((id, region)) => (id, Some(region)),
        None => (name, None),
    };
    let ok = valid_id(id) && region.is_none_or(|r| parse_region(r).is_ok());
    ok.then_some((id, region))
}

/// The region label of the files of machine `id`, when one region only has files with this ID.
pub fn local_region(root: &Path, id: &str) -> anyhow::Result<Option<String>> {
    let mut found = Vec::new();
    for name in dirs(root)? {
        if let Some((_, region)) = parse_dir(&name).filter(|(i, _)| *i == id) {
            found.push(region.map(str::to_owned));
        }
    }
    if found.len() > 1 {
        anyhow::bail!("machine {id} has local files for several regions; name one with --region");
    }
    Ok(found.pop().flatten())
}

/// Writes the files for one machine in `dir` and syncs them. `init-data.b64` holds the exact
/// annotation string. It never changes a file that exists.
pub fn save(dir: &Path, init: &InitData, pod_yaml: &str) -> anyhow::Result<()> {
    create_private_dir(dir)?;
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
    for folder in [Some(dir), dir.parent()].into_iter().flatten() {
        std::fs::File::open(folder)
            .and_then(|f| f.sync_all())
            .with_context(|| format!("sync {}", folder.display()))?;
    }
    Ok(())
}

/// Removes the files of a machine that the API refused for its generated name.
pub fn discard(dir: &Path) -> anyhow::Result<()> {
    for name in [INIT_DATA, HOST_DATA, POD] {
        let path = dir.join(name);
        std::fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
    }
    Ok(())
}

/// The names of the machine directories. A missing `root` has none.
fn dirs(root: &Path) -> anyhow::Result<Vec<String>> {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("read {}", root.display())),
    };
    let names = entries.map(|e| Ok(e?.file_name().to_string_lossy().into_owned()));
    names.collect()
}

/// The machine for each HOST_DATA that `create` saved on this computer: its ID, and its region
/// when the directory names one.
pub fn hosts(root: &Path) -> anyhow::Result<BTreeMap<String, String>> {
    let mut hosts = BTreeMap::new();
    for name in dirs(root)? {
        let Some((id, region)) = parse_dir(&name) else {
            continue;
        };
        if let Ok(hash) = std::fs::read_to_string(root.join(&name).join(HOST_DATA)) {
            let machine = match region {
                Some(region) => format!("{id} (region {region})"),
                None => id.to_owned(),
            };
            hosts.insert(hash.trim().to_owned(), machine);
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
        .with_context(|| format!("create {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta =
            std::fs::symlink_metadata(dir).with_context(|| format!("stat {}", dir.display()))?;
        if !meta.file_type().is_dir() {
            anyhow::bail!("{} is not a directory", dir.display());
        }
        if meta.permissions().mode() & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("chmod 700 {}", dir.display()))?;
        }
    }
    Ok(())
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

    #[cfg(unix)]
    #[test]
    fn create_private_dir_tightens_existing_dir_and_rejects_symlink() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let loose = tmp.path().join("loose");
        std::fs::create_dir(&loose).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
        create_private_dir(&loose).unwrap();
        let mode = std::fs::symlink_metadata(&loose)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);

        let target = tmp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(create_private_dir(&link).is_err());
    }
}
