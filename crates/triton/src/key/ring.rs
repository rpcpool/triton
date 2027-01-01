//! `keys.toml`: the name, the public key and the device handle of each customer key on this
//! computer. A handle works only in the device that made it. The file holds no private key.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail, ensure};
use serde::{Deserialize, Serialize};
use triton_approval::{Key, KeySet};

use crate::kbs::write::valid_name;
use crate::machine::{config, store};

/// The most keys on one computer. It bounds the search for the members of a group.
const MAX_ENTRIES: usize = 8;

/// One key. `handle` is absent for an imported public key, which this computer cannot sign with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub key: Key,
    pub handle: Option<Vec<u8>>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default, rename = "key")]
    keys: Vec<Line>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    name: String,
    key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handle: Option<String>,
}

/// The keys of this computer, sorted as they were added.
#[derive(Debug, Default)]
pub struct Ring {
    path: PathBuf,
    pub entries: Vec<Entry>,
}

/// `$XDG_CONFIG_HOME/triton/keys.toml`, or `~/.config/triton/keys.toml`.
pub fn path() -> anyhow::Result<PathBuf> {
    Ok(config::path()?.with_file_name("keys.toml"))
}

impl Ring {
    pub fn open() -> anyhow::Result<Self> {
        Self::open_at(&path()?)
    }

    /// Reads the keys. A missing file holds none.
    pub fn open_at(path: &Path) -> anyhow::Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
        };
        #[cfg(unix)]
        if !text.is_empty() {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(path)?.permissions().mode();
            ensure!(
                mode & 0o077 == 0,
                "{} must not be open to others; run chmod 600 on it",
                path.display()
            );
        }
        let bad = || format!("parse {}", path.display());
        let file: File = toml::from_str(&text).with_context(bad)?;
        let mut ring = Self {
            path: path.to_owned(),
            entries: Vec::new(),
        };
        for line in file.keys {
            let handle = line.handle.map(hex::decode).transpose();
            let entry = Entry {
                key: line.key.parse().with_context(bad)?,
                handle: handle.with_context(bad)?,
                name: line.name,
            };
            ring.insert(entry).with_context(bad)?;
        }
        Ok(ring)
    }

    /// Checks that a key with this name can be added, before the device makes one.
    pub fn check_new(&self, name: &str) -> anyhow::Result<()> {
        ensure!(
            valid_name(name),
            "the key name {name:?} must match [a-z0-9][a-z0-9._-]{{0,62}}"
        );
        ensure!(
            self.entries.iter().all(|e| e.name != name),
            "a key named {name} exists already"
        );
        ensure!(
            self.entries.len() < MAX_ENTRIES,
            "this computer has {MAX_ENTRIES} keys, which is the limit. Remove one with `triton key rm`"
        );
        Ok(())
    }

    /// Adds `entry`. An imported key gets its handle when the same key comes with one.
    pub fn insert(&mut self, entry: Entry) -> anyhow::Result<()> {
        self.check_new(&entry.name)?;
        if let Some(same) = self.entries.iter().find(|e| e.key == entry.key) {
            bail!("this key is already here with the name {}", same.name);
        }
        self.entries.push(entry);
        Ok(())
    }

    pub fn get(&self, name: &str) -> anyhow::Result<&Entry> {
        self.entries
            .iter()
            .find(|e| e.name == name)
            .with_context(|| format!("no key named {name}. `triton key ls` shows your keys"))
    }

    /// The name of `key`, or its text when this computer does not have it.
    pub fn name_of(&self, key: &Key) -> String {
        let entry = self.entries.iter().find(|e| e.key == *key);
        entry.map_or_else(|| key.to_string(), |e| e.name.clone())
    }

    /// The names of the keys in `set`.
    pub fn names(&self, set: &KeySet) -> String {
        let names: Vec<_> = set.iter().map(|k| self.name_of(k)).collect();
        names.join(", ")
    }

    /// Replaces the file with mode 0600.
    pub fn save(&self) -> anyhow::Result<()> {
        let dir = self.path.parent().context("keys.toml has no folder")?;
        store::create_private_dir(dir)?;
        let keys = self.entries.iter().map(|e| Line {
            name: e.name.clone(),
            key: e.key.to_string(),
            handle: e.handle.as_ref().map(hex::encode),
        });
        let text = toml::to_string(&File {
            keys: keys.collect(),
        })?;
        // A temporary file has mode 0600 from the start.
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(text.as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist(&self.path)
            .with_context(|| format!("write {}", self.path.display()))?;
        Ok(())
    }
}
