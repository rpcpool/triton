//! The writer's own list of stored names: one empty marker file per resource, at
//! `<owner>/<type>/<tag>` under the index directory on the data disk. The list, the missing
//! check and the owner limit read one owner's directory and never ask Trustee.
//!
//! A marker is made before the resource is written and removed after the resource is deleted.
//! So at every point a stored resource has a marker. A marker whose resource is missing is
//! harmless: the name is listed, its value reads as missing, and a delete removes it.
//! [`crate::api::reconcile`] sets both sides equal when the writer starts. Its first success
//! leaves the file `.complete`: from then on the index covers the store.
//!
//! A failed sync closes the index: every call fails until a sync of the whole file system
//! succeeds. A later sync of one directory does not prove that the failed change is on disk.

use std::collections::BTreeSet;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, fstat, fsync, mkdirat, openat, syncfs, unlinkat,
};
use rustix::io::Errno;

use crate::api::{Name, Resource, TYPES, Writes, tag_ok};
use crate::ticket::owner_ok;

pub struct Index {
    root: OwnedFd,
    /// One owner's change holds that owner's lock, so no change removes a directory that
    /// another one fills. The owners share the locks by hash, as [`Writes`] does.
    changes: [Mutex<()>; Writes::LOCKS],
    /// The failed syncs, and how many of them a later sync of the whole file system covers.
    /// The index is closed while the two differ. See the module header.
    failures: AtomicU64,
    recovered: AtomicU64,
    #[cfg(test)]
    test: TestHooks,
}

/// Counts the syncs. Fails the next `faults` syncs of the directory `target` (device and
/// inode), and every sync of the whole file system while faults remain.
#[cfg(test)]
#[derive(Default)]
struct TestHooks {
    syncs: std::sync::atomic::AtomicU64,
    faults: Mutex<(u32, Option<(u64, u64)>)>,
    delay: Mutex<std::time::Duration>,
    /// Counts one failed sync after the next successful sync of the whole file system.
    fail_after_recovery: std::sync::atomic::AtomicBool,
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

/// Opens the directory `name` in `parent` and makes it first when it is missing. The directory
/// is on the disk before this returns, also when an earlier call made it.
fn subdir_or_new(index: &Index, parent: &impl AsFd, name: &str) -> io::Result<OwnedFd> {
    match mkdirat(parent, name, Mode::RWXU) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => return Err(e.into()),
    }
    let dir = openat(parent, name, dir_flags(), Mode::empty())?;
    index.sync(parent)?;
    Ok(dir)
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
fn prune(index: &Index, parent: &impl AsFd, name: &str) -> io::Result<bool> {
    match unlinkat(parent, name, AtFlags::REMOVEDIR) {
        Ok(()) => {
            index.sync(parent)?;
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
            changes: std::array::from_fn(|_| Mutex::new(())),
            failures: AtomicU64::new(0),
            recovered: AtomicU64::new(0),
            #[cfg(test)]
            test: TestHooks::default(),
        })
    }

    /// Opens the index directory at `path`.
    pub fn open(path: &std::path::Path) -> io::Result<Self> {
        Self::new(rustix::fs::open(path, dir_flags(), Mode::empty())?)
    }

    /// Counts one sync for the tests, and fails it when they ask. `dir` is `None` for a sync
    /// of the whole file system.
    #[cfg_attr(not(test), allow(unused_variables))]
    fn test_sync(&self, dir: Option<std::os::fd::BorrowedFd<'_>>) -> io::Result<()> {
        #[cfg(test)]
        {
            self.test
                .syncs
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(*self.test.delay.lock().unwrap());
            let mut faults = self.test.faults.lock().unwrap();
            let (left, target) = *faults;
            let hit = match (dir, target) {
                (None, _) => true,
                (Some(dir), Some((dev, ino))) => {
                    let stat = fstat(dir)?;
                    (stat.st_dev as u64, stat.st_ino as u64) == (dev, ino)
                }
                (Some(_), None) => false,
            };
            if hit && left > 0 {
                faults.0 = left - 1;
                return Err(Errno::IO.into());
            }
        }
        Ok(())
    }

    /// Syncs one directory. A failure closes the index.
    fn sync(&self, dir: &impl AsFd) -> io::Result<()> {
        let synced = self
            .test_sync(Some(dir.as_fd()))
            .and_then(|()| Ok(fsync(dir)?));
        if synced.is_err() {
            self.failed();
        }
        synced
    }

    /// Records one failed sync.
    fn failed(&self) {
        self.failures.fetch_add(1, Ordering::SeqCst);
    }

    /// Fails while the index is closed. A closed index first tries a sync of the whole file
    /// system. A success covers the failures counted before it began, and no later one.
    fn usable(&self) -> io::Result<()> {
        let failures = self.failures.load(Ordering::SeqCst);
        if self.recovered.load(Ordering::SeqCst) == failures {
            return Ok(());
        }
        self.test_sync(None)
            .and_then(|()| Ok(syncfs(&self.root)?))?;
        #[cfg(test)]
        if self.test.fail_after_recovery.swap(false, Ordering::SeqCst) {
            self.failed();
        }
        self.recovered.fetch_max(failures, Ordering::SeqCst);
        Ok(())
    }

    /// The lock of `owner`'s changes.
    pub(crate) fn lock_owner(&self, owner: &str) -> MutexGuard<'_, ()> {
        self.changes[Writes::lock_of(owner)]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    pub(crate) fn syncs(&self) -> u64 {
        self.test.syncs.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Makes every sync take `delay`, as a slow disk does.
    #[cfg(test)]
    pub(crate) fn slow_syncs(&self, delay: std::time::Duration) {
        *self.test.delay.lock().unwrap() = delay;
    }

    /// Fails the next `n` syncs of the directory at `target` with `EIO`, and the syncs of the
    /// whole file system meanwhile.
    #[cfg(test)]
    pub(crate) fn fail_syncs(&self, target: &std::path::Path, n: u32) {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::metadata(target).unwrap();
        *self.test.faults.lock().unwrap() = (n, Some((meta.dev(), meta.ino())));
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
        self.usable()?;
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
        self.usable()?;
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

    /// Makes the marker of `resource`. The marker and its directories are on the disk before
    /// this returns, also when the marker was there already. True when the marker is new.
    pub fn mark(&self, resource: &Resource) -> io::Result<bool> {
        Self::checked(resource)?;
        let _changes = self.lock_owner(&resource.owner);
        self.usable()?;
        let owner = subdir_or_new(self, &self.root, &resource.owner)?;
        let kind = subdir_or_new(self, &owner, &resource.kind)?;
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        match openat(&kind, &*resource.tag, flags, Mode::RUSR | Mode::WUSR) {
            Ok(_) => {
                self.sync(&kind)?;
                Ok(true)
            }
            // A link or a directory in the place of the marker is no marker.
            Err(Errno::EXIST) => {
                let stat = rustix::fs::statat(&kind, &*resource.tag, AtFlags::SYMLINK_NOFOLLOW)?;
                if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile {
                    self.sync(&kind)?;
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
        let _changes = self.lock_owner(&resource.owner);
        self.usable()?;
        let Some(owner) = subdir(&self.root, &resource.owner)? else {
            return Ok(false);
        };
        let Some(kind) = subdir(&owner, &resource.kind)? else {
            return Ok(false);
        };
        let removed = match unlinkat(&kind, &*resource.tag, AtFlags::empty()) {
            Ok(()) => {
                self.sync(&kind)?;
                true
            }
            Err(Errno::NOENT) => false,
            Err(e) => return Err(e.into()),
        };
        if prune(self, &owner, &resource.kind)? {
            prune(self, &self.root, &resource.owner)?;
        }
        Ok(removed)
    }

    /// True once [`Index::set_complete`] ran on this directory, in this run or an earlier one.
    pub fn complete(&self) -> io::Result<bool> {
        self.usable()?;
        match rustix::fs::statat(&self.root, COMPLETE, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile),
            Err(Errno::NOENT) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Records that the index holds a marker for every stored resource.
    pub fn set_complete(&self) -> io::Result<()> {
        self.usable()?;
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        openat(&self.root, COMPLETE, flags, Mode::RUSR | Mode::WUSR)?;
        self.sync(&self.root)
    }

    /// Calls `each` with the names of one owner after another. It reads the index directory as
    /// a stream, so the memory it uses is that of one owner.
    pub fn each_owner(
        &self,
        mut each: impl FnMut(&str, Vec<Name>) -> io::Result<()>,
    ) -> io::Result<()> {
        self.usable()?;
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
