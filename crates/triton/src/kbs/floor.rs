//! The highest binding-doc generation seen for each KBS identity and its chain head, at
//! `<root>/<genesis>/generation.json`. A KBS that presents a lower generation runs old state,
//! and a chain without the recorded head is another branch.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::machine::{config, store};

const FILE: &str = "generation.json";
const LOCK: &str = "generation.lock";
/// The folders above a genesis folder that this CLI creates: `kbs`, `triton` and the data home.
const OWN_DEPTH: usize = 3;

/// `$XDG_DATA_HOME/triton/kbs`, or `~/.local/share/triton/kbs`.
pub fn root() -> anyhow::Result<PathBuf> {
    Ok(config::xdg_dir("XDG_DATA_HOME", ".local/share")?
        .join("triton")
        .join("kbs"))
}

#[derive(Serialize, Deserialize)]
struct Floor {
    generation: u64,
    /// The chain head at that generation. A file from an earlier triton has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain_head: Option<String>,
}

/// The folder of `genesis` under `root` and its open lock file. It creates both.
fn open(root: &Path, genesis: &str) -> anyhow::Result<(PathBuf, std::fs::File)> {
    ensure!(
        !genesis.is_empty() && genesis.bytes().all(|b| b.is_ascii_hexdigit()),
        "the genesis hash {genesis:?} is not hex"
    );
    let dir = root.join(genesis);
    // Every folder that this run creates is durable in its parent before the floor counts.
    let created: Vec<&Path> = dir.ancestors().take_while(|p| !p.exists()).collect();
    store::create_private_dir(&dir)?;
    for parent in created.iter().filter_map(|p| p.parent()) {
        sync_dir(parent)?;
    }
    // Another run may have created the folders just now and not synced them yet.
    for parent in dir.ancestors().skip(1).take(OWN_DEPTH) {
        sync_dir(parent)?;
    }
    let lock = std::fs::File::create(dir.join(LOCK))
        .with_context(|| format!("create {}", dir.join(LOCK).display()))?;
    Ok((dir, lock))
}

/// The stored floor, read under the lock of its folder. None before the first run.
fn stored(path: &Path) -> anyhow::Result<Option<Floor>> {
    match std::fs::read(path) {
        Ok(b) => {
            let f: Floor =
                serde_json::from_slice(&b).with_context(|| format!("parse {}", path.display()))?;
            Ok(Some(f))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

/// Makes the entries of `dir` durable, so a rename in it survives a power loss.
fn sync_dir(dir: &Path) -> anyhow::Result<()> {
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("sync {}", dir.display()))
}

/// A shared hold on the floor of one genesis. [`advance`] waits until every hold drops.
pub struct Hold(#[allow(dead_code)] std::fs::File);

/// Holds the floor of `genesis` for a request to the KBS that this run verified at
/// `generation`. It fails when another run has recorded a higher generation since.
pub fn hold(root: &Path, genesis: &str, generation: u64) -> anyhow::Result<Hold> {
    let (dir, lock) = open(root, genesis)?;
    lock.lock_shared()
        .with_context(|| format!("lock {}", dir.join(LOCK).display()))?;
    let path = dir.join(FILE);
    match stored(&path)?.map(|f| f.generation) {
        Some(seen) if seen > generation => bail!(
            "this run verified the KBS at generation {generation}, and another run has recorded \
             generation {seen} for the same genesis in {} since: the verified KBS is no longer \
             the live one. Nothing was sent; run the command again",
            path.display()
        ),
        _ => Ok(Hold(lock)),
    }
}

/// Stores the generation and the chain head of a verified chain. `heads` holds the chain head
/// at each generation from 0. It fails when the chain is shorter than the stored generation
/// or lacks the stored head. The exclusive lock keeps concurrent runs from lowering the floor.
pub fn advance(root: &Path, genesis: &str, heads: &[String]) -> anyhow::Result<()> {
    let (Some(head), Some(generation)) = (heads.last(), heads.len().checked_sub(1)) else {
        bail!("the verified chain has no head");
    };
    let generation = generation as u64;
    let (dir, lock) = open(root, genesis)?;
    lock.lock()
        .with_context(|| format!("lock {}", dir.join(LOCK).display()))?;
    let path = dir.join(FILE);
    let seen = stored(&path)?;
    if let Some(seen) = &seen {
        ensure!(
            generation >= seen.generation,
            "the KBS presents generation {generation}, below generation {} that this client \
             recorded for the same genesis in {}: the KBS runs rolled-back state",
            seen.generation,
            path.display()
        );
        let at = usize::try_from(seen.generation)
            .ok()
            .and_then(|g| heads.get(g));
        if let Some(recorded) = &seen.chain_head {
            ensure!(
                at == Some(recorded),
                "the handoff chain of the KBS does not hold the chain head {recorded} that this \
                 client recorded at generation {} for the same genesis in {}: the KBS runs \
                 another branch of the state",
                seen.generation,
                path.display()
            );
        }
    }
    match seen {
        // An earlier run may have renamed the file and failed to sync the folder.
        Some(seen) if seen.generation == generation && seen.chain_head.is_some() => sync_dir(&dir),
        _ => {
            let floor = Floor {
                generation,
                chain_head: Some(head.clone()),
            };
            let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
            serde_json::to_writer(&mut tmp, &floor)?;
            tmp.as_file().sync_all()?;
            tmp.persist(&path)
                .with_context(|| format!("write {}", path.display()))?;
            // The rename is durable before this run trusts the floor.
            sync_dir(&dir)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const G1: &str = "aa11";
    const G2: &str = "bb22";

    #[test]
    fn a_hold_refuses_a_superseded_generation_and_blocks_an_advance() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        // No floor yet, the same generation and a higher verified one all hold.
        drop(hold(root, G1, 0).unwrap());
        advance(root, G1, &heads(2)).unwrap();
        drop(hold(root, G1, 2).unwrap());
        drop(hold(root, G1, 3).unwrap());
        let err = hold(root, G1, 1).err().unwrap().to_string();
        assert!(err.contains("recorded generation 2"), "{err}");
        assert!(hold(root, "../x", 0).is_err());
        // Two holds share the floor. An advance waits for both.
        let (first, second) = (hold(root, G1, 2).unwrap(), hold(root, G1, 2).unwrap());
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                advance(root, G1, &heads(3)).unwrap();
                done.store(true, std::sync::atomic::Ordering::SeqCst);
            });
            std::thread::sleep(std::time::Duration::from_millis(200));
            assert!(!done.load(std::sync::atomic::Ordering::SeqCst));
            drop(first);
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert!(!done.load(std::sync::atomic::Ordering::SeqCst));
            drop(second);
        });
        assert_eq!(stored(root, G1), 3);
        assert!(hold(root, G1, 2).is_err());
    }

    /// The chain heads of a chain at `generation`: one name for each generation from 0.
    fn heads(generation: u64) -> Vec<String> {
        (0..=generation).map(|g| format!("head-{g}")).collect()
    }

    fn stored(root: &Path, genesis: &str) -> u64 {
        let raw = std::fs::read(root.join(genesis).join(FILE)).unwrap();
        serde_json::from_slice::<Floor>(&raw).unwrap().generation
    }

    #[test]
    fn the_generation_never_goes_down() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("kbs");
        advance(&root, G1, &heads(0)).unwrap();
        advance(&root, G1, &heads(0)).unwrap();
        advance(&root, G1, &heads(2)).unwrap();
        assert_eq!(stored(&root, G1), 2);
        advance(&root, G1, &heads(2)).unwrap();
        for lower in [0, 1] {
            let err = advance(&root, G1, &heads(lower)).unwrap_err().to_string();
            assert!(err.contains("rolled-back"), "{err}");
            assert!(err.contains("below generation 2"), "{err}");
        }
        assert_eq!(stored(&root, G1), 2);
        advance(&root, G1, &heads(3)).unwrap();
        assert_eq!(stored(&root, G1), 3);
    }

    fn file(root: &Path) -> String {
        std::fs::read_to_string(root.join(G1).join(FILE)).unwrap()
    }

    #[test]
    fn a_chain_without_the_recorded_head_is_another_branch() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        advance(root, G1, &heads(2)).unwrap();
        assert_eq!(file(root), r#"{"generation":2,"chain_head":"head-2"}"#);
        // The same chain and a longer one that holds the head pass.
        advance(root, G1, &heads(2)).unwrap();
        let mut branch = heads(2);
        branch[2] = "other".into();
        let mut longer = heads(4);
        longer[2] = "other".into();
        for chain in [&branch, &longer] {
            let err = advance(root, G1, chain).unwrap_err().to_string();
            assert!(
                err.contains("does not hold the chain head head-2")
                    && err.contains("recorded at generation 2")
                    && err.contains("another branch of the state"),
                "{err}"
            );
            assert_eq!(file(root), r#"{"generation":2,"chain_head":"head-2"}"#);
        }
        advance(root, G1, &heads(4)).unwrap();
        assert_eq!(file(root), r#"{"generation":4,"chain_head":"head-4"}"#);
        // A head that differs before the recorded generation only is not seen: one head is kept.
        let mut early = heads(4);
        early[1] = "other".into();
        advance(root, G1, &early).unwrap();
        assert!(advance(root, G1, &[]).is_err());
    }

    #[test]
    fn a_floor_without_a_head_is_read_once_and_gains_the_head() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        advance(root, G1, &heads(2)).unwrap();
        let old = r#"{"generation":2}"#;
        std::fs::write(root.join(G1).join(FILE), old).unwrap();
        // The generation rule holds for the old form, and a failed run leaves the file.
        let err = advance(root, G1, &heads(1)).unwrap_err().to_string();
        assert!(err.contains("rolled-back"), "{err}");
        assert_eq!(file(root), old);
        drop(hold(root, G1, 2).unwrap());
        // Any chain at the generation passes once. The head of that chain then stands.
        let mut branch = heads(2);
        branch[2] = "other".into();
        advance(root, G1, &branch).unwrap();
        assert_eq!(file(root), r#"{"generation":2,"chain_head":"other"}"#);
        assert!(advance(root, G1, &heads(2)).is_err());
        // A head that is no text fails closed.
        std::fs::write(
            root.join(G1).join(FILE),
            r#"{"generation":2,"chain_head":7}"#,
        )
        .unwrap();
        let err = advance(root, G1, &branch).unwrap_err().to_string();
        assert!(err.contains("parse"), "{err}");
    }

    #[test]
    fn each_genesis_has_its_own_generation() {
        let dir = tempfile::tempdir().unwrap();
        advance(dir.path(), G1, &heads(5)).unwrap();
        advance(dir.path(), G2, &heads(1)).unwrap();
        assert_eq!((stored(dir.path(), G1), stored(dir.path(), G2)), (5, 1));
        assert!(advance(dir.path(), G1, &heads(4)).is_err());
        for bad in ["", "../x", "zz"] {
            assert!(advance(dir.path(), bad, &heads(0)).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_damaged_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        advance(dir.path(), G1, &heads(1)).unwrap();
        std::fs::write(dir.path().join(G1).join(FILE), b"{").unwrap();
        let err = advance(dir.path(), G1, &heads(9)).unwrap_err().to_string();
        assert!(err.contains("parse"), "{err}");
        // A request that needs the floor is refused too, and the lock is free afterwards.
        let err = hold(dir.path(), G1, 9).err().unwrap().to_string();
        assert!(err.contains("parse"), "{err}");
        std::fs::remove_file(dir.path().join(G1).join(FILE)).unwrap();
        advance(dir.path(), G1, &heads(9)).unwrap();
    }

    #[test]
    fn the_floor_works_in_a_root_that_does_not_exist_yet() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("share").join("triton").join("kbs");
        advance(&root, G1, &heads(4)).unwrap();
        assert_eq!(stored(&root, G1), 4);
        drop(hold(&root, G2, 0).unwrap());
        assert!(root.join(G2).is_dir());
    }

    #[test]
    fn concurrent_runs_keep_the_highest_generation() {
        let dir = tempfile::tempdir().unwrap();
        std::thread::scope(|scope| {
            for g in 0..16u64 {
                let root = dir.path();
                scope.spawn(move || {
                    let _ = advance(root, G1, &heads(g));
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
        advance(dir.path(), G1, &heads(0)).unwrap();
        let mode = std::fs::metadata(dir.path().join(G1)).unwrap();
        assert_eq!(mode.permissions().mode() & 0o077, 0);
    }
}
