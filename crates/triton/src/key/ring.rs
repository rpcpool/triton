//! `keys.toml`: the name, the public key and the device handle of each customer key on this
//! computer. A handle works only in the device that made it. The file holds no private key.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail, ensure};
use serde::{Deserialize, Serialize};
use triton_approval::{Key, KeySet, KeyType};

use crate::kbs::write::valid_name;
use crate::machine::{config, store};

/// The most keys on one computer. It bounds the search for the members of a group.
const MAX_ENTRIES: usize = 8;
/// The most bytes of a credential ID in WebAuthn.
const MAX_HANDLE: usize = 1023;

/// One key. `handle` is absent for an imported public key, which this computer cannot sign with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub key: Key,
    pub handle: Option<Vec<u8>>,
}

impl Entry {
    /// The line that [`Entry::parse`] reads. For a security key it also has the handle, which is
    /// not secret and which the key needs for each signature. Nothing sends it to the KBS.
    pub fn line(&self) -> String {
        match &self.handle {
            Some(handle) if self.key.kind() == KeyType::Fido2P256 => {
                format!("{}:{}", self.key, hex::encode(handle))
            }
            _ => self.key.to_string(),
        }
    }

    /// Reads a public key, or a line with the handle of a security key.
    pub fn parse(name: String, line: &str) -> anyhow::Result<Self> {
        let line = line.trim();
        let (key, handle) = match line.match_indices(':').nth(1) {
            Some((at, _)) => (&line[..at], Some(&line[at + 1..])),
            None => (line, None),
        };
        let key: Key = key.parse()?;
        let handle = handle.map(hex::decode).transpose();
        let handle = handle.context("the handle in the line is not hex")?;
        ensure!(
            handle
                .as_ref()
                .is_none_or(|h| !h.is_empty() && key.kind() == KeyType::Fido2P256),
            "only the line of a security key has a handle"
        );
        ensure!(
            handle.as_ref().is_none_or(|h| h.len() <= MAX_HANDLE),
            "the handle in the line is longer than {MAX_HANDLE} bytes"
        );
        Ok(Self { name, key, handle })
    }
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
        let text = config::read_private(path)?.unwrap_or_default();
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
        let same = self.entries.iter_mut().find(|e| e.key == entry.key);
        if let Some(same) = same
            && same.handle.is_none()
            && entry.handle.is_some()
        {
            same.handle = entry.handle;
            return Ok(());
        }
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

    /// Whether this computer can sign with a key in `set`.
    pub fn can_sign(&self, set: &KeySet) -> bool {
        let mut usable = self.entries.iter().filter(|e| e.handle.is_some());
        usable.any(|e| set.contains(&e.key))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::device::software::entry;

    #[test]
    fn an_exported_security_key_signs_on_another_computer() {
        let tmp = tempfile::tempdir().unwrap();
        let open = |name: &str| Ring::open_at(&tmp.path().join(name).join("keys.toml")).unwrap();
        let mut first = open("first");
        first.insert(entry("k1", 1)).unwrap();
        first.save().unwrap();
        let made = open("first").entries.remove(0);

        let mut second = open("second");
        let public = Entry::parse("backup".into(), made.key.as_str()).unwrap();
        assert_eq!(public.handle, None);
        second.insert(public).unwrap();
        let full = Entry::parse("k1".into(), &made.line()).unwrap();
        assert_eq!(full, made);
        // The full line completes a key that is here with its public half only.
        second.insert(full).unwrap();
        second.save().unwrap();
        let [entry] = &open("second").entries[..] else {
            panic!("one key");
        };
        assert_eq!((&entry.key, &entry.handle), (&made.key, &made.handle));
    }
}
