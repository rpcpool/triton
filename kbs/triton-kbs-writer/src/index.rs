//! The writer's own list of stored names: one empty marker file per resource, at
//! `<owner>/<type>/<tag>` under the index directory on the data disk. The list, the missing
//! check and the owner limit read one owner's directory and never ask Trustee.
//!
//! A marker is made before the resource is written and removed after the resource is deleted.
//! So at every point a stored resource has a marker. A marker whose resource is missing is
//! harmless: the name is listed, its value reads as missing, and a delete removes it.
//! [`crate::api::reconcile`] sets both sides equal when the writer starts. Its first success
//! leaves the file `.complete`: from then on the index covers the store.

use std::collections::BTreeSet;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Mutex;

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, fstat, fsync, mkdirat, openat, unlinkat};
use rustix::io::Errno;

use crate::api::{Name, Resource, TYPES, tag_ok};
use crate::ticket::owner_ok;

pub struct Index {
    root: OwnedFd,
    /// Held by each change, so no change removes a directory that another one fills.
    changes: Mutex<()>,
}

/// The file in the index directory that says the index covers the store. No owner has this name.
const COMPLETE: &str = ".complete";

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, what.to_owned())
}

/// Opens the directory `name` in `parent`. A link fails. `None` when there is none.
fn subdir(parent: &impl AsFd, name: &str) -> io::Result<Option<OwnedFd>> {
    match openat(parent, name, dir_flags(), Mode::empty()) {
        Ok(dir) => Ok(Some(dir)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Opens the directory `name` in `parent` and makes it first when it is missing. A new
/// directory is on the disk before this returns.
fn subdir_or_new(parent: &impl AsFd, name: &str) -> io::Result<OwnedFd> {
    match mkdirat(parent, name, Mode::RWXU) {
        Ok(()) => fsync(parent)?,
        Err(Errno::EXIST) => {}
        Err(e) => return Err(e.into()),
    }
    Ok(openat(parent, name, dir_flags(), Mode::empty())?)
}

/// The names in `dir` that pass `keep` and are of type `kind`.
fn entries(dir: &impl AsFd, kind: FileType, keep: fn(&str) -> bool) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if !keep(name) {
            continue;
        }
        let found = match entry.file_type() {
            FileType::Unknown => {
                let stat = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
                FileType::from_raw_mode(stat.st_mode)
            }
            known => known,
        };
        if found == kind {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

/// Removes the empty directory `name` from `parent`. A directory with entries stays.
fn prune(parent: &impl AsFd, name: &str) -> io::Result<bool> {
    match unlinkat(parent, name, AtFlags::REMOVEDIR) {
        Ok(()) => {
            fsync(parent)?;
            Ok(true)
        }
        Err(Errno::NOTEMPTY | Errno::EXIST | Errno::NOENT) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

impl Index {
    /// Takes the index directory as an open descriptor. Every path below is opened from it.
    pub fn new(root: OwnedFd) -> io::Result<Self> {
        if FileType::from_raw_mode(fstat(&root)?.st_mode) != FileType::Directory {
            return Err(invalid("the index is not a directory"));
        }
        Ok(Self {
            root,
            changes: Mutex::new(()),
        })
    }

    /// Opens the index directory at `path`.
    pub fn open(path: &std::path::Path) -> io::Result<Self> {
        Self::new(rustix::fs::open(path, dir_flags(), Mode::empty())?)
    }

    /// The index directory, for the Landlock rule of the writer.
    pub fn root(&self) -> std::os::fd::BorrowedFd<'_> {
        self.root.as_fd()
    }

    fn checked(resource: &Resource) -> io::Result<()> {
        Resource::parse(&resource.owner, &resource.kind, &resource.tag)
            .map(drop)
            .ok_or_else(|| invalid("not a resource name"))
    }

    /// The names of `owner`, sorted.
    pub fn list(&self, owner: &str) -> io::Result<Vec<Name>> {
        if !owner_ok(owner) {
            return Err(invalid("not an owner"));
        }
        let mut names = Vec::new();
        let Some(owner) = subdir(&self.root, owner)? else {
            return Ok(names);
        };
        for kind in TYPES {
            let Some(dir) = subdir(&owner, kind)? else {
                continue;
            };
            for tag in entries(&dir, FileType::RegularFile, tag_ok)? {
                names.push(Name {
                    kind: kind.to_owned(),
                    tag,
                });
            }
        }
        names.sort();
        Ok(names)
    }

    /// True when `resource` has a marker.
    pub fn contains(&self, resource: &Resource) -> io::Result<bool> {
        Self::checked(resource)?;
        let Some(owner) = subdir(&self.root, &resource.owner)? else {
            return Ok(false);
        };
        let Some(kind) = subdir(&owner, &resource.kind)? else {
            return Ok(false);
        };
        match rustix::fs::statat(&kind, &*resource.tag, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile),
            Err(Errno::NOENT) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Makes the marker of `resource`. The marker is on the disk before this returns. True
    /// when the marker is new.
    pub fn mark(&self, resource: &Resource) -> io::Result<bool> {
        Self::checked(resource)?;
        let _changes = self.changes.lock().unwrap_or_else(|e| e.into_inner());
        let owner = subdir_or_new(&self.root, &resource.owner)?;
        let kind = subdir_or_new(&owner, &resource.kind)?;
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        match openat(&kind, &*resource.tag, flags, Mode::RUSR | Mode::WUSR) {
            Ok(_) => {
                fsync(&kind)?;
                Ok(true)
            }
            // A link or a directory in the place of the marker is no marker.
            Err(Errno::EXIST) => {
                let stat = rustix::fs::statat(&kind, &*resource.tag, AtFlags::SYMLINK_NOFOLLOW)?;
                if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile {
                    Ok(false)
                } else {
                    Err(invalid("the marker is no regular file"))
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Removes the marker of `resource`, and the directories that it leaves empty. True when
    /// there was a marker.
    pub fn unmark(&self, resource: &Resource) -> io::Result<bool> {
        Self::checked(resource)?;
        let _changes = self.changes.lock().unwrap_or_else(|e| e.into_inner());
        let Some(owner) = subdir(&self.root, &resource.owner)? else {
            return Ok(false);
        };
        let Some(kind) = subdir(&owner, &resource.kind)? else {
            return Ok(false);
        };
        let removed = match unlinkat(&kind, &*resource.tag, AtFlags::empty()) {
            Ok(()) => {
                fsync(&kind)?;
                true
            }
            Err(Errno::NOENT) => false,
            Err(e) => return Err(e.into()),
        };
        if prune(&owner, &resource.kind)? {
            prune(&self.root, &resource.owner)?;
        }
        Ok(removed)
    }

    /// True once [`Index::set_complete`] ran on this directory, in this run or an earlier one.
    pub fn complete(&self) -> io::Result<bool> {
        match rustix::fs::statat(&self.root, COMPLETE, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile),
            Err(Errno::NOENT) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Records that the index holds a marker for every stored resource.
    pub fn set_complete(&self) -> io::Result<()> {
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        openat(&self.root, COMPLETE, flags, Mode::RUSR | Mode::WUSR)?;
        Ok(fsync(&self.root)?)
    }

    /// Calls `each` with the names of one owner after another. It reads the index directory as
    /// a stream, so the memory it uses is that of one owner.
    pub fn each_owner(
        &self,
        mut each: impl FnMut(&str, Vec<Name>) -> io::Result<()>,
    ) -> io::Result<()> {
        for entry in Dir::read_from(&self.root)? {
            let entry = entry?;
            let Ok(owner) = entry.file_name().to_str() else {
                continue;
            };
            // A name that is no owner, and an owner entry that is no directory, hold no marker.
            if owner_ok(owner) && subdir(&self.root, owner).is_ok_and(|dir| dir.is_some()) {
                each(owner, self.list(owner)?)?;
            }
        }
        Ok(())
    }

    /// Every name in the index.
    pub fn all(&self) -> io::Result<BTreeSet<Resource>> {
        let mut all = BTreeSet::new();
        self.each_owner(|owner, names| {
            all.extend(names.into_iter().map(|name| Resource {
                owner: owner.to_owned(),
                kind: name.kind,
                tag: name.tag,
            }));
            Ok(())
        })?;
        Ok(all)
    }
}

#[cfg(test)]
mod tests;
