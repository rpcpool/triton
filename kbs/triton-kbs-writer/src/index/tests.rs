use super::*;

const OWNER: &str = "00000000-0000-4000-8000-000000000001";
const OTHER: &str = "00000000-0000-4000-8000-000000000002";

struct Temp(std::path::PathBuf);

impl Temp {
    fn new(name: &str) -> (Self, Index) {
        let dir = std::env::temp_dir().join(format!("index-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let index = Index::open(&dir).unwrap();
        (Self(dir), index)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn resource(owner: &str, kind: &str, tag: &str) -> Resource {
    Resource::parse(owner, kind, tag).unwrap()
}

fn tags(index: &Index, owner: &str) -> Vec<String> {
    let names = index.list(owner).unwrap();
    names
        .iter()
        .map(|n| format!("{}/{}", n.kind, n.tag))
        .collect()
}

/// The names of `owner` that have a marker, pending or listed.
fn held(index: &Index, owner: &str) -> Vec<String> {
    let names = index.held(owner).unwrap();
    names
        .iter()
        .map(|n| format!("{}/{}", n.kind, n.tag))
        .collect()
}

/// Marks and lists `r`, as a put whose write succeeded. True when the marker is new.
fn store(index: &Index, r: &Resource) -> bool {
    let new = index.mark(r).unwrap();
    index.confirm(r).unwrap();
    new
}

#[test]
fn markers_are_empty_files_under_owner_and_type() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, index) = Temp::new("layout");
    let r = resource(OWNER, "secret", "db.password-1");
    assert!(!index.contains(&r).unwrap());
    assert!(index.mark(&r).unwrap());
    assert!(!index.mark(&r).unwrap());
    assert!(index.contains(&r).unwrap());
    let file = dir.0.join(OWNER).join("secret").join("db.password-1");
    let pending = file.with_file_name(".db.password-1");
    // The pending marker, and after the write the listed one: each alone, empty, mode 0600.
    for (now, other) in [(&pending, &file), (&file, &pending)] {
        let meta = std::fs::metadata(now).unwrap();
        assert!(meta.is_file() && meta.len() == 0);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert!(!other.exists());
        index.confirm(&r).unwrap();
    }
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir.0.join(OWNER)), 0o700);
    assert_eq!(mode(&dir.0.join(OWNER).join("secret")), 0o700);
    assert!(store(&index, &resource(OWNER, "registry", "auth")));
    assert!(store(&index, &resource(OWNER, "secret", "a")));
    assert!(store(&index, &resource(OWNER, "image-key", "default")));
    assert_eq!(
        tags(&index, OWNER),
        [
            "image-key/default",
            "registry/auth",
            "secret/a",
            "secret/db.password-1"
        ]
    );
    assert_eq!(index.all().unwrap().len(), 4);
    assert_eq!(index.held(OWNER).unwrap().len(), 4);
}

#[test]
fn removing_the_last_marker_removes_its_directories() {
    let (dir, index) = Temp::new("prune");
    let (a, b) = (
        resource(OWNER, "secret", "a"),
        resource(OWNER, "registry", "b"),
    );
    store(&index, &a);
    index.mark(&b).unwrap();
    assert!(index.unmark(&a).unwrap());
    assert!(!index.unmark(&a).unwrap());
    assert!(!dir.0.join(OWNER).join("secret").exists());
    assert!(dir.0.join(OWNER).join("registry").exists());
    assert!(index.unmark(&b).unwrap());
    assert!(!dir.0.join(OWNER).exists());
    assert!(index.all().unwrap().is_empty());
    assert!(tags(&index, OWNER).is_empty());
    assert!(!index.unmark(&resource(OTHER, "secret", "a")).unwrap());
    // The name can come back.
    assert!(store(&index, &a));
    assert_eq!(tags(&index, OWNER), ["secret/a"]);
}

#[test]
fn each_owner_has_its_own_directory() {
    let (_dir, index) = Temp::new("owners");
    for i in 0..5 {
        store(&index, &resource(OWNER, "secret", &format!("s{i}")));
    }
    store(&index, &resource(OTHER, "secret", "s0"));
    assert_eq!(index.list(OWNER).unwrap().len(), 5);
    assert_eq!(tags(&index, OTHER), ["secret/s0"]);
    assert!(index.unmark(&resource(OTHER, "secret", "s0")).unwrap());
    assert_eq!(index.list(OWNER).unwrap().len(), 5);
    assert!(!index.contains(&resource(OTHER, "secret", "s1")).unwrap());
    assert!(tags(&index, "00000000-0000-4000-8000-000000000003").is_empty());
}

#[test]
fn names_that_are_no_resource_names_never_reach_the_disk() {
    let (dir, index) = Temp::new("names");
    for (owner, kind, tag) in [
        ("..", "secret", "a"),
        (OWNER, "..", "a"),
        (OWNER, "secret", ".."),
        (OWNER, "secret", "a/b"),
        (OWNER, "secret", ""),
        (OWNER, "image-kek", "a"),
        ("", "secret", "a"),
        ("/etc", "secret", "a"),
    ] {
        let r = Resource {
            owner: owner.into(),
            kind: kind.into(),
            tag: tag.into(),
        };
        for result in [index.mark(&r), index.unmark(&r), index.contains(&r)] {
            let e = result.unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{r:?}");
        }
        let e = index.confirm(&r).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{r:?}");
    }
    assert!(index.list("..").is_err() && index.list("").is_err());
    assert!(index.held("..").is_err() && index.held("").is_err());
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
}

#[test]
fn links_and_foreign_entries_are_never_followed_or_listed() {
    use std::os::unix::fs::symlink;
    let (dir, index) = Temp::new("links");
    let outside = dir.0.with_extension("outside");
    let _ = std::fs::remove_dir_all(&outside);
    std::fs::create_dir_all(outside.join("secret")).unwrap();
    std::fs::write(outside.join("secret/planted"), "").unwrap();
    // An owner directory that is a link to another tree.
    symlink(&outside, dir.0.join(OTHER)).unwrap();
    let r = resource(OTHER, "secret", "a");
    assert!(index.mark(&r).is_err());
    assert!(index.contains(&r).is_err());
    assert!(index.list(OTHER).is_err());
    assert!(!outside.join("secret/a").exists());
    // The link is no owner directory, so the whole index does not name it.
    assert!(index.all().unwrap().is_empty());
    // A marker that is a link, a directory, or has a name that is no tag.
    store(&index, &resource(OWNER, "secret", "real"));
    let kind = dir.0.join(OWNER).join("secret");
    symlink(outside.join("secret/planted"), kind.join("linked")).unwrap();
    std::fs::create_dir(kind.join("dir")).unwrap();
    std::fs::write(kind.join("UPPER"), "").unwrap();
    std::fs::write(kind.join(".UPPER"), "").unwrap();
    std::fs::write(kind.join("..hidden"), "").unwrap();
    // The same in the place of a pending marker.
    symlink(outside.join("secret/planted"), kind.join(".plinked")).unwrap();
    std::fs::create_dir(kind.join(".pdir")).unwrap();
    std::fs::create_dir(dir.0.join(OWNER).join("image-kek")).unwrap();
    std::fs::write(dir.0.join("not-an-owner"), "").unwrap();
    assert_eq!(tags(&index, OWNER), ["secret/real"]);
    assert!(
        !index
            .contains(&resource(OWNER, "secret", "linked"))
            .unwrap()
    );
    assert!(!index.contains(&resource(OWNER, "secret", "dir")).unwrap());
    assert_eq!(held(&index, OWNER), ["secret/real"]);
    // A put over the link or the directory fails and writes nothing through it.
    for tag in ["linked", "dir", "plinked", "pdir"] {
        let r = resource(OWNER, "secret", tag);
        let e = index.mark(&r).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{tag}");
        assert!(index.confirm(&r).is_err());
    }
    assert_eq!(tags(&index, OWNER), ["secret/real"]);
    assert_eq!(std::fs::read(outside.join("secret/planted")).unwrap(), b"");
    assert_eq!(index.all().unwrap().len(), 1);
    std::fs::remove_dir_all(&outside).unwrap();
}

#[test]
fn the_complete_mark_stays_and_is_no_name() {
    let (dir, index) = Temp::new("complete");
    assert!(!index.complete().unwrap());
    index.set_complete().unwrap();
    index.set_complete().unwrap();
    assert!(index.complete().unwrap());
    assert!(index.all().unwrap().is_empty());
    let r = resource(OWNER, "secret", "a");
    index.mark(&r).unwrap();
    index.unmark(&r).unwrap();
    assert!(Index::open(&dir.0).unwrap().complete().unwrap());
    // A directory or a link in its place is no mark.
    std::fs::remove_file(dir.0.join(".complete")).unwrap();
    std::fs::create_dir(dir.0.join(".complete")).unwrap();
    assert!(!index.complete().unwrap());
}

#[test]
fn a_file_is_no_index() {
    let (dir, _index) = Temp::new("file");
    std::fs::write(dir.0.join("f"), "").unwrap();
    assert!(Index::open(&dir.0.join("f")).is_err());
    let file = std::fs::File::open(dir.0.join("f")).unwrap();
    assert!(Index::new(file.into()).is_err());
}

/// A marker whose sync failed is synced again before any call counts on it.
#[test]
fn a_marker_whose_sync_failed_is_synced_before_it_counts() {
    let (dir, index) = Temp::new("sync-again");
    let r = resource(OWNER, "secret", "a");
    index.mark(&resource(OWNER, "secret", "other")).unwrap();
    // The sync of the directory that holds the new marker fails.
    index.fail_syncs(&dir.0.join(OWNER).join("secret"), 1);
    assert!(index.mark(&r).is_err());
    let before = index.syncs();
    assert!(!index.mark(&r).unwrap());
    assert!(index.syncs() > before, "the marker counted without a sync");
    // The put path: a name that is there already is marked again before its write.
    let before = index.syncs();
    assert!(!index.mark(&r).unwrap());
    assert!(index.syncs() >= before + 2);
}

/// After a failed sync no call answers from the index until a sync of the whole file system
/// succeeds: a later sync of one directory does not prove that the earlier change is on disk.
#[test]
fn a_failed_sync_closes_the_index_until_the_file_system_syncs() {
    let (dir, index) = Temp::new("closed");
    let r = resource(OWNER, "secret", "a");
    index.mark(&resource(OWNER, "secret", "other")).unwrap();
    // The marker's sync fails, then four syncs of the whole file system.
    index.fail_syncs(&dir.0.join(OWNER).join("secret"), 5);
    assert!(index.mark(&r).is_err());
    assert!(index.contains(&r).is_err());
    assert!(index.list(OWNER).is_err());
    assert!(index.unmark(&r).is_err() && index.complete().is_err());
    // The faults are spent: the next call syncs the file system and answers again.
    assert!(index.contains(&r).unwrap());
    assert_eq!(held(&index, OWNER), ["secret/a", "secret/other"]);
    assert!(tags(&index, OWNER).is_empty());
}

/// A change for one owner holds up that owner alone.
#[test]
fn a_slow_change_for_one_owner_does_not_hold_up_another() {
    use std::sync::{Arc, mpsc};
    use std::time::Duration;
    let (_dir, index) = Temp::new("owners-lock");
    let index = Arc::new(index);
    let start = |owner: String| {
        let (tx, rx) = mpsc::channel();
        let index = index.clone();
        std::thread::spawn(move || {
            let _ = tx.send(index.mark(&resource(&owner, "secret", "a")).map(drop));
        });
        rx
    };
    let held = index.lock_owner(OWNER);
    let other = (0..99)
        .map(|i| format!("00000000-0000-4000-8000-0000000009{i:02}"))
        .find(|o| crate::api::Writes::lock_of(o) != crate::api::Writes::lock_of(OWNER))
        .unwrap();
    let wait = Duration::from_secs(5);
    assert!(start(other).recv_timeout(wait).unwrap().is_ok());
    let same = start(OWNER.to_owned());
    assert!(same.recv_timeout(Duration::from_millis(300)).is_err());
    drop(held);
    assert!(same.recv_timeout(wait).unwrap().is_ok());
}

/// A sync that fails while another call recovers stays counted: the index is still closed
/// after that recovery, and opens with the next sync of the whole file system.
#[test]
fn a_recovery_does_not_clear_a_later_failed_sync() {
    let (dir, index) = Temp::new("recovery-race");
    let r = resource(OWNER, "secret", "a");
    index.mark(&resource(OWNER, "secret", "other")).unwrap();
    index.fail_syncs(&dir.0.join(OWNER).join("secret"), 1);
    assert!(index.mark(&r).is_err());
    // Another call's sync fails after this recovery's sync of the file system.
    index.test.fail_after_recovery.store(true, Ordering::SeqCst);
    let _ = index.contains(&r);
    let before = index.syncs();
    assert!(index.contains(&r).unwrap());
    assert!(
        index.syncs() > before,
        "the index opened with no sync after the later failure"
    );
    let before = index.syncs();
    assert!(index.contains(&r).unwrap());
    assert_eq!(index.syncs(), before);
}

/// A list that opened a directory which a delete then removed reads it as empty.
#[test]
fn a_directory_removed_under_a_list_is_empty() {
    let (_dir, index) = Temp::new("removed-dir");
    let r = resource(OWNER, "secret", "a");
    index.mark(&r).unwrap();
    let owner = subdir(&index.root, OWNER).unwrap().unwrap();
    let kind = subdir(&owner, "secret").unwrap().unwrap();
    assert!(index.unmark(&r).unwrap());
    assert!(
        entries(&kind, FileType::RegularFile, tag_ok)
            .unwrap()
            .is_empty()
    );
    assert!(
        entries(&owner, FileType::Directory, |_| true)
            .unwrap()
            .is_empty()
    );
}

/// A pending name has a marker and a place, and the list leaves it out. The listed marker
/// comes with `confirm` and stays until the marker is removed.
#[test]
fn a_pending_name_is_held_and_not_listed() {
    let (dir, index) = Temp::new("pending");
    let r = resource(OWNER, "secret", "a");
    let missing = |result: io::Result<()>| result.unwrap_err().kind() == io::ErrorKind::NotFound;
    // A name with no marker gets none from a state change.
    assert!(missing(index.confirm(&r)));
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
    store(&index, &resource(OWNER, "secret", "other"));
    assert!(missing(index.confirm(&r)));
    assert!(!index.contains(&r).unwrap());

    assert!(index.mark(&r).unwrap());
    assert!(index.contains(&r).unwrap());
    assert_eq!(tags(&index, OWNER), ["secret/other"]);
    assert_eq!(held(&index, OWNER), ["secret/a", "secret/other"]);
    assert_eq!(index.all().unwrap().len(), 2);
    for _ in 0..2 {
        index.confirm(&r).unwrap();
        assert_eq!(tags(&index, OWNER), ["secret/a", "secret/other"]);
        assert_eq!(held(&index, OWNER), ["secret/a", "secret/other"]);
    }
    // A mark of a listed name leaves it listed, as a put over a stored value does.
    assert!(!index.mark(&r).unwrap());
    assert_eq!(tags(&index, OWNER), ["secret/a", "secret/other"]);
    assert!(index.unmark(&r).unwrap());
    assert!(!index.contains(&r).unwrap());
    assert_eq!(held(&index, OWNER), ["secret/other"]);
}

/// A stop between the two steps of `confirm` leaves both markers. The name is one name:
/// listed once, held once, and gone with one delete.
#[test]
fn a_name_with_both_markers_is_one_listed_name() {
    let (dir, index) = Temp::new("both");
    let r = resource(OWNER, "secret", "a");
    store(&index, &r);
    let kind = dir.0.join(OWNER).join("secret");
    std::fs::write(kind.join(".a"), "").unwrap();
    assert!(index.contains(&r).unwrap());
    assert!(!index.mark(&r).unwrap());
    assert_eq!(tags(&index, OWNER), ["secret/a"]);
    assert_eq!(held(&index, OWNER), ["secret/a"]);
    assert_eq!(index.all().unwrap().len(), 1);
    index.confirm(&r).unwrap();
    assert!(kind.join("a").is_file() && !kind.join(".a").exists());
    std::fs::write(kind.join(".a"), "").unwrap();
    assert!(index.unmark(&r).unwrap());
    assert!(!dir.0.join(OWNER).exists());
}

/// A `confirm` whose sync fails reports the failure, and the name keeps a marker.
#[test]
fn a_confirm_whose_sync_fails_keeps_a_marker() {
    let (dir, index) = Temp::new("confirm-sync");
    let r = resource(OWNER, "secret", "a");
    let kind = dir.0.join(OWNER).join("secret");
    index.mark(&r).unwrap();
    // The sync of the listed marker fails: the pending marker is still there.
    index.fail_syncs(&kind, 1);
    assert!(index.confirm(&r).is_err());
    assert!(kind.join(".a").is_file());
    assert!(index.contains(&r).unwrap());
    index.confirm(&r).unwrap();
    assert!(kind.join("a").is_file() && !kind.join(".a").exists());
}

/// A name with both markers may have a listed marker that is not on the disk yet. `confirm`
/// syncs it before the pending marker goes.
#[test]
fn a_confirm_with_both_markers_syncs_before_the_pending_one_goes() {
    let (dir, index) = Temp::new("both-sync");
    let r = resource(OWNER, "secret", "a");
    let kind = dir.0.join(OWNER).join("secret");
    index.mark(&r).unwrap();
    std::fs::write(kind.join("a"), "").unwrap();
    index.fail_syncs(&kind, 1);
    assert!(index.confirm(&r).is_err());
    assert!(kind.join(".a").is_file() && kind.join("a").is_file());
    let before = index.syncs();
    index.confirm(&r).unwrap();
    assert!(index.syncs() >= before + 2);
    assert!(kind.join("a").is_file() && !kind.join(".a").exists());
    // A listed name with no pending marker needs no sync.
    let before = index.syncs();
    index.confirm(&r).unwrap();
    assert_eq!(index.syncs(), before);
}

/// A marker keeps the fingerprint that it was made with: the pending one, then the listed one.
/// A marker made without one reads as empty, and so does a file with other text.
#[test]
fn a_marker_carries_its_fingerprint_from_pending_to_listed() {
    let (temp, index) = Temp::new("fingerprint");
    let key = resource(OWNER, "image-key", "default");
    assert_eq!(index.marker(&key).unwrap(), None);
    assert!(index.mark_noted(&key, "0123456789abcdef").unwrap());
    let marker = |listed| {
        Some(Marker {
            listed,
            fingerprint: "0123456789abcdef".into(),
        })
    };
    assert_eq!(index.marker(&key).unwrap(), marker(false));
    // A second mark changes no fingerprint that is there.
    assert!(!index.mark_noted(&key, "fedcba9876543210").unwrap());
    assert_eq!(index.marker(&key).unwrap(), marker(false));
    index.confirm(&key).unwrap();
    assert_eq!(index.marker(&key).unwrap(), marker(true));
    assert!(!index.mark_noted(&key, "fedcba9876543210").unwrap());
    assert_eq!(index.marker(&key).unwrap(), marker(true));
    let dir = temp.0.join(OWNER).join("image-key");
    assert_eq!(
        std::fs::read(dir.join("default")).unwrap(),
        b"0123456789abcdef"
    );
    assert!(!dir.join(".default").exists());

    let plain = resource(OWNER, "image-key", "plain");
    index.mark(&plain).unwrap();
    index.confirm(&plain).unwrap();
    assert_eq!(std::fs::read(dir.join("plain")).unwrap(), b"");
    let empty = Some(Marker {
        listed: true,
        fingerprint: String::new(),
    });
    assert_eq!(index.marker(&plain).unwrap(), empty);
    // A listed marker without a fingerprint takes none later.
    assert!(!index.mark_noted(&plain, "0123456789abcdef").unwrap());
    assert_eq!(index.marker(&plain).unwrap(), empty);
    for text in [
        "0123456789abcde",
        "0123456789abcdef0",
        "0123456789ABCDEF",
        "\u{0}",
    ] {
        std::fs::write(dir.join("plain"), text).unwrap();
        assert_eq!(index.marker(&plain).unwrap(), empty, "{text:?}");
    }
    for bad in ["0123", "0123456789abcdeg", "0123456789abcdef0"] {
        let other = resource(OWNER, "image-key", "other");
        assert!(index.mark_noted(&other, bad).is_err(), "{bad}");
        assert_eq!(index.marker(&other).unwrap(), None);
    }
}
