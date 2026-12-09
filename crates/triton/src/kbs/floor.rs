//! The highest binding-doc generation seen for each KBS identity, at
//! `<root>/<genesis>/generation.json`. A KBS that presents a lower generation runs old state.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::machine::{config, store};

const FILE: &str = "generation.json";
const LOCK: &str = "generation.lock";

/// `$XDG_DATA_HOME/triton/kbs`, or `~/.local/share/triton/kbs`.
pub fn root() -> anyhow::Result<PathBuf> {
    Ok(config::xdg_dir("XDG_DATA_HOME", ".local/share")?
        .join("triton")
        .join("kbs"))
}

#[derive(Serialize, Deserialize)]
struct Floor {
    generation: u64,
}

/// Fails when `generation` is below the stored one for `genesis`, and stores a higher one.
/// It holds an exclusive lock, so concurrent runs never lower the stored value.
pub fn advance(root: &Path, genesis: &str, generation: u64) -> anyhow::Result<()> {
    ensure!(
        !genesis.is_empty() && genesis.bytes().all(|b| b.is_ascii_hexdigit()),
        "the genesis hash {genesis:?} is not hex"
    );
    let dir = root.join(genesis);
    store::create_private_dir(&dir)?;
    let lock = std::fs::File::create(dir.join(LOCK))
        .with_context(|| format!("create {}", dir.join(LOCK).display()))?;
    lock.lock()
        .with_context(|| format!("lock {}", dir.join(LOCK).display()))?;
    let path = dir.join(FILE);
    let seen = match std::fs::read(&path) {
        Ok(b) => {
            let f: Floor =
                serde_json::from_slice(&b).with_context(|| format!("parse {}", path.display()))?;
            Some(f.generation)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    match seen {
        Some(seen) if generation < seen => bail!(
            "the KBS presents generation {generation}, below generation {seen} that this client \
             recorded for the same genesis in {}: the KBS runs rolled-back state",
            path.display()
        ),
        Some(seen) if generation == seen => Ok(()),
        _ => {
            let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
            serde_json::to_writer(&mut tmp, &Floor { generation })?;
            tmp.as_file().sync_all()?;
            tmp.persist(&path)
                .with_context(|| format!("write {}", path.display()))?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const G1: &str = "aa11";
    const G2: &str = "bb22";

    fn stored(root: &Path, genesis: &str) -> u64 {
        let raw = std::fs::read(root.join(genesis).join(FILE)).unwrap();
        serde_json::from_slice::<Floor>(&raw).unwrap().generation
    }

    #[test]
    fn the_generation_never_goes_down() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("kbs");
        advance(&root, G1, 0).unwrap();
        advance(&root, G1, 0).unwrap();
        advance(&root, G1, 2).unwrap();
        assert_eq!(stored(&root, G1), 2);
        advance(&root, G1, 2).unwrap();
        for lower in [0, 1] {
            let err = advance(&root, G1, lower).unwrap_err().to_string();
            assert!(err.contains("rolled-back"), "{err}");
            assert!(err.contains("below generation 2"), "{err}");
        }
        assert_eq!(stored(&root, G1), 2);
        advance(&root, G1, 3).unwrap();
        assert_eq!(stored(&root, G1), 3);
    }

    #[test]
    fn each_genesis_has_its_own_generation() {
        let dir = tempfile::tempdir().unwrap();
        advance(dir.path(), G1, 5).unwrap();
        advance(dir.path(), G2, 1).unwrap();
        assert_eq!((stored(dir.path(), G1), stored(dir.path(), G2)), (5, 1));
        assert!(advance(dir.path(), G1, 4).is_err());
        for bad in ["", "../x", "zz"] {
            assert!(advance(dir.path(), bad, 0).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_damaged_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        advance(dir.path(), G1, 1).unwrap();
        std::fs::write(dir.path().join(G1).join(FILE), b"{").unwrap();
        let err = advance(dir.path(), G1, 9).unwrap_err().to_string();
        assert!(err.contains("parse"), "{err}");
    }

    #[test]
    fn concurrent_runs_keep_the_highest_generation() {
        let dir = tempfile::tempdir().unwrap();
        std::thread::scope(|scope| {
            for g in 0..16u64 {
                let root = dir.path();
                scope.spawn(move || {
                    let _ = advance(root, G1, g);
                });
            }
        });
        assert_eq!(stored(dir.path(), G1), 15);
    }

    #[cfg(unix)]
    #[test]
    fn the_folder_is_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        advance(dir.path(), G1, 0).unwrap();
        let mode = std::fs::metadata(dir.path().join(G1)).unwrap();
        assert_eq!(mode.permissions().mode() & 0o077, 0);
    }
}
