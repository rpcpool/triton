//! The writer's index of names: one marker file per resource under `<owner>/<type>/` on the
//! data disk, empty or with the fingerprint of an image key. A pending marker `.<tag>` is made
//! before the write of a new name. The listed marker `<tag>` replaces it after the write.
//! A failed sync closes the index until a sync of the whole file system succeeds.

use std::collections::BTreeSet;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, fstat, fsync, mkdirat, openat, syncfs, unlinkat,
};
use rustix::io::Errno;

use crate::api::{FINGERPRINT_LEN, Name, Resource, TYPES, Writes, fingerprint_ok, tag_ok};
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
    settles: std::sync::atomic::AtomicU64,
    faults: Mutex<(u32, Option<(u64, u64)>)>,
    delay: Mutex<std::time::Duration>,
    /// Counts one failed sync after the next successful sync of the whole file system.
    fail_after_recovery: std::sync::atomic::AtomicBool,
}

/// The file in the index directory that says the index covers the store. No owner has this name.
const COMPLETE: &str = ".complete";

/// The file name of the pending marker of `tag`. No tag starts with a dot.
fn pending(tag: &str) -> String {
    format!(".{tag}")
}

/// True for the file name of a marker, pending or listed.
fn marker_ok(name: &str) -> bool {
    tag_ok(name.strip_prefix('.').unwrap_or(name))
}

/// True when `name` in `dir` is a regular file. A link or a directory in its place is an error.
fn marker_at(dir: &impl AsFd, name: &str) -> io::Result<bool> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => Ok(true),
        Ok(_) => Err(invalid("the marker is no regular file")),
        Err(Errno::NOENT) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Makes the marker file `name` in `dir` with `note` in it. A name that is there already is
/// an error.
fn create(dir: &impl AsFd, name: &str, note: &str) -> io::Result<()> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    write_note(openat(dir, name, flags, Mode::RUSR | Mode::WUSR)?, note)
}

/// Writes `note` from the start of the marker `file` and syncs it. A marker whose write a
/// stop cut short holds no fingerprint.
fn write_note(file: OwnedFd, note: &str) -> io::Result<()> {
    if !note.is_empty() {
        let written = rustix::io::write(&file, note.as_bytes())?;
        if written != note.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        fsync(&file)?;
    }
    Ok(())
}

/// The fingerprint in the marker file `name` in `dir`. Empty for a marker without one.
fn note_at(dir: &impl AsFd, name: &str) -> io::Result<String> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let file = openat(dir, name, flags, Mode::empty())?;
    let mut bytes = [0u8; FINGERPRINT_LEN + 1];
    let n = rustix::io::read(&file, &mut bytes)?;
    let note = std::str::from_utf8(&bytes[..n]).unwrap_or_default();
    Ok(if fingerprint_ok(note) { note } else { "" }.to_owned())
}

/// The marker of a name: whether it is listed, and its fingerprint, empty when it has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    pub listed: bool,
    pub fingerprint: String,
}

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

    /// Syncs the whole file system of the index. Trustee's store is on it, so the values that
    /// Trustee wrote before this call are on the disk after it. A failure closes the index.
    pub fn settle(&self) -> io::Result<()> {
        #[cfg(test)]
        self.test.settles.fetch_add(1, Ordering::SeqCst);
        let synced = self.test_sync(None).and_then(|()| Ok(syncfs(&self.root)?));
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

    /// The calls of [`Index::settle`].
    #[cfg(test)]
    pub(crate) fn settles(&self) -> u64 {
        self.test.settles.load(Ordering::SeqCst)
    }

    /// Fails the next `n` syncs of the whole file system with `EIO`, and no directory sync.
    #[cfg(test)]
    pub(crate) fn fail_settles(&self, n: u32) {
        *self.test.faults.lock().unwrap() = (n, Some((u64::MAX, u64::MAX)));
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

    /// The type directory of `resource`. `None` when the owner has no name of that type.
    fn kind_dir(&self, resource: &Resource) -> io::Result<Option<OwnedFd>> {
        let Some(owner) = subdir(&self.root, &resource.owner)? else {
            return Ok(None);
        };
        subdir(&owner, &resource.kind)
    }

    /// The markers of `owner` whose file name passes `keep`, by the tag they name, sorted.
    fn markers(&self, owner: &str, keep: fn(&str) -> bool) -> io::Result<Vec<Name>> {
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
            for file in entries(&dir, FileType::RegularFile, keep)? {
                names.push(Name {
                    kind: kind.to_owned(),
                    tag: file.strip_prefix('.').unwrap_or(&file).to_owned(),
                });
            }
        }
        names.sort();
        names.dedup();
        Ok(names)
    }

    /// The names of `owner` whose values are stored, sorted. A pending name is left out.
    pub fn list(&self, owner: &str) -> io::Result<Vec<Name>> {
        self.markers(owner, tag_ok)
    }

    /// Every name of `owner` that has a marker, pending or listed. The owner limit counts these.
    pub fn held(&self, owner: &str) -> io::Result<Vec<Name>> {
        self.markers(owner, marker_ok)
    }

    /// True when `resource` has a marker, pending or listed.
    pub fn contains(&self, resource: &Resource) -> io::Result<bool> {
        Self::checked(resource)?;
        self.usable()?;
        let Some(kind) = self.kind_dir(resource)? else {
            return Ok(false);
        };
        let listed = match rustix::fs::statat(&kind, &*resource.tag, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile,
            Err(Errno::NOENT) => false,
            Err(e) => return Err(e.into()),
        };
        Ok(listed || marker_at(&kind, &pending(&resource.tag))?)
    }

    /// The marker of `resource`, the listed one before the pending one. `None` without a marker.
    pub fn marker(&self, resource: &Resource) -> io::Result<Option<Marker>> {
        Self::checked(resource)?;
        self.usable()?;
        let Some(kind) = self.kind_dir(resource)? else {
            return Ok(None);
        };
        // A stop in the middle of `confirm` leaves both markers. The fingerprint is in one.
        let mut found: Option<Marker> = None;
        for (listed, name) in [
            (true, resource.tag.clone()),
            (false, pending(&resource.tag)),
        ] {
            if marker_at(&kind, &name)? {
                let fingerprint = note_at(&kind, &name)?;
                match &mut found {
                    Some(marker) if marker.fingerprint.is_empty() => {
                        marker.fingerprint = fingerprint
                    }
                    Some(_) => {}
                    None => {
                        found = Some(Marker {
                            listed,
                            fingerprint,
                        })
                    }
                }
            }
        }
        Ok(found)
    }

    /// Makes a pending marker for `resource` unless it has a marker already. The marker and its
    /// directories are on the disk before this returns. True when the marker is new.
    pub fn mark(&self, resource: &Resource) -> io::Result<bool> {
        self.mark_noted(resource, "")
    }

    /// [`Index::mark`] with `fingerprint` in the marker. A pending marker without one takes
    /// it. A marker with one, and a listed marker, keep what they have.
    pub fn mark_noted(&self, resource: &Resource, fingerprint: &str) -> io::Result<bool> {
        if !fingerprint.is_empty() && !fingerprint_ok(fingerprint) {
            return Err(invalid("not a fingerprint"));
        }
        Self::checked(resource)?;
        let _changes = self.lock_owner(&resource.owner);
        self.usable()?;
        let owner = subdir_or_new(self, &self.root, &resource.owner)?;
        let kind = subdir_or_new(self, &owner, &resource.kind)?;
        let name = pending(&resource.tag);
        let new = !marker_at(&kind, &resource.tag)? && !marker_at(&kind, &name)?;
        if new {
            create(&kind, &name, fingerprint)?;
        } else if !fingerprint.is_empty()
            && !marker_at(&kind, &resource.tag)?
            && note_at(&kind, &name)?.is_empty()
        {
            let flags = OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            write_note(openat(&kind, &*name, flags, Mode::empty())?, fingerprint)?;
        }
        self.sync(&kind)?;
        Ok(new)
    }

    /// Lists `resource`: the listed marker replaces its pending one and takes its fingerprint.
    /// It is on the disk before the pending one goes. An error when the name has no marker.
    pub fn confirm(&self, resource: &Resource) -> io::Result<()> {
        Self::checked(resource)?;
        let _changes = self.lock_owner(&resource.owner);
        self.usable()?;
        let kind = self
            .kind_dir(resource)?
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let pending = pending(&resource.tag);
        let old = marker_at(&kind, &pending)?;
        if !marker_at(&kind, &resource.tag)? {
            if !old {
                return Err(io::ErrorKind::NotFound.into());
            }
            create(&kind, &resource.tag, &note_at(&kind, &pending)?)?;
        }
        if old {
            self.sync(&kind)?;
            unlinkat(&kind, &*pending, AtFlags::empty())?;
            self.sync(&kind)?;
        }
        Ok(())
    }

    /// Removes the marker of `resource`, pending or listed, and the directories that it leaves
    /// empty. True when there was a marker.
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
        let mut removed = false;
        for name in [pending(&resource.tag), resource.tag.clone()] {
            match unlinkat(&kind, &*name, AtFlags::empty()) {
                Ok(()) => removed = true,
                Err(Errno::NOENT) => {}
                Err(e) => return Err(e.into()),
            }
        }
        if removed {
            self.sync(&kind)?;
        }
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

    /// Calls `each` with the names of one owner after another, pending or listed. It reads the
    /// index directory as a stream, so the memory it uses is that of one owner.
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
                each(owner, self.held(owner)?)?;
            }
        }
        Ok(())
    }

    /// Every name in the index, pending or listed.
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
