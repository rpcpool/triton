//! The stream of a snapshot into an inbox: its bounds, its order and its paths.

use super::*;

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn dir() -> Dir {
    let name = hex::encode(&generate_secret().unwrap()[..8]);
    let dir = std::env::temp_dir().join(format!("triton-kbs-stream-{name}"));
    fs::create_dir(&dir).unwrap();
    Dir(dir)
}

fn put(dir: &Dir, path: &str, content: &[u8]) {
    let path = dir.0.join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn send(from: &mut Snapshot, to: &mut Inbox) {
    for index in 0..from.pieces() {
        let piece = from.piece(index).unwrap();
        to.take(&from.id, index, &piece).unwrap();
    }
    assert_eq!(Some(to.digest()), from.digest());
}

#[test]
fn files_of_every_size_near_a_piece_arrive_whole() {
    // The stream starts with one byte, and `genesis.json` with a head of 22.
    let edge = CHUNK - 1 - 22;
    for size in [0, 1, edge - 1, edge, edge + 1, edge + CHUNK, 3 * CHUNK] {
        let (a, b) = (dir(), dir());
        let content: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        put(&a, GENESIS_FILE, &content);
        put(&a, "trustee/x/one", b"");
        put(&a, "trustee/x/two", &content);
        let mut from = Snapshot::new(&a.0).unwrap();
        assert_eq!(size as u64 * 2 + 1 + 22 + 23 + 23, from.length);
        assert_eq!(super::room(&a.0).unwrap(), from.room);
        let mut to = Inbox::open(&b.0).unwrap();
        send(&mut from, &mut to);
        to.unpack(from.key()).unwrap();
        for name in [GENESIS_FILE, "trustee/x/two"] {
            assert_eq!(fs::read(b.0.join(name)).unwrap(), content, "{name} {size}");
        }
        assert_eq!(fs::read(b.0.join("trustee/x/one")).unwrap(), b"");
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |name| fs::metadata(b.0.join(name)).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode("trustee/x/two"), mode("trustee/x")), (0o600, 0o700));
    }
}

#[test]
fn an_inbox_takes_the_pieces_in_order_alone() {
    let (a, b) = (dir(), dir());
    put(&a, GENESIS_FILE, &[7; 3 * CHUNK]);
    let mut from = Snapshot::new(&a.0).unwrap();
    // The sender gives the first read of each piece in order too.
    assert!(from.piece(1).is_err());
    let pieces: Vec<_> = (0..from.pieces()).map(|i| from.piece(i).unwrap()).collect();
    assert!(from.piece(from.pieces()).is_err());
    let mut to = Inbox::open(&b.0).unwrap();
    assert!(to.take(&from.id, 1, &pieces[1]).is_err());
    to.take(&from.id, 0, &pieces[0]).unwrap();
    assert!(to.take(&from.id, 2, &pieces[2]).is_err());
    // A repeat is no error and changes nothing.
    to.take(&from.id, 0, &pieces[1]).unwrap();
    assert!(to.take(&from.id, 1, &[0; TAG]).is_err());
    assert!(to.take(&from.id, 1, &[0; PIECE + 1]).is_err());
    for (index, piece) in (1..).zip(&pieces[1..]) {
        to.take(&from.id, index, piece).unwrap();
    }
    assert_eq!(Some(to.digest()), from.digest());
    // The last piece is short, so nothing follows it.
    assert!(to.take(&from.id, from.pieces(), &pieces[0]).is_err());
    // A piece of another snapshot in the middle starts nothing. Its first piece starts over.
    assert!(to.take(&[1; 16], 1, &pieces[1]).is_err());
    assert_eq!(to.position(), (from.id, from.pieces()));
    to.take(&[1; 16], 0, &pieces[0]).unwrap();
    assert_eq!(to.position(), ([1; 16], 1));
}

#[test]
fn a_changed_or_swapped_piece_does_not_decrypt() {
    let a = dir();
    put(&a, GENESIS_FILE, &[7; 3 * CHUNK]);
    let mut from = Snapshot::new(&a.0).unwrap();
    let pieces: Vec<_> = (0..from.pieces()).map(|i| from.piece(i).unwrap()).collect();
    let refused = |pieces: &[Vec<u8>], key: &[u8; 32]| {
        let b = dir();
        let mut to = Inbox::open(&b.0).unwrap();
        for (index, piece) in (0..).zip(pieces) {
            to.take(&[2; 16], index, piece).unwrap();
        }
        assert!(to.unpack(key).is_err());
    };
    let mut changed = pieces.clone();
    changed[1][5] ^= 1;
    refused(&changed, from.key());
    let mut swapped = pieces.clone();
    swapped.swap(0, 1);
    refused(&swapped, from.key());
    // The stream ends early, on a whole piece.
    refused(&pieces[..2], from.key());
    refused(&pieces, &[0; 32]);
}

/// The room covers the peak of a move: the stream, its record and every unpacked file together.
#[test]
fn the_room_covers_the_blocks_and_the_inodes_of_every_file() {
    use std::os::unix::fs::MetadataExt as _;
    for (files, size) in [(300, 1), (300, 5000), (3, 3 * CHUNK + 1), (300, 0)] {
        let (a, b) = (dir(), dir());
        put(&a, GENESIS_FILE, b"{}");
        for n in 0..files {
            // The long names of one directory fill many blocks of it.
            let name = match size {
                0 => format!("trustee/all/{n:0200}"),
                _ => format!("trustee/{n}/{n}"),
            };
            put(&a, &name, &vec![7; size]);
        }
        let mut from = Snapshot::new(&a.0).unwrap();
        let mut to = Inbox::open(&b.0).unwrap();
        send(&mut from, &mut to);
        to.hold().unwrap();
        to.unpack(from.key()).unwrap();
        let (mut used, mut inodes, mut left) = (0, 0, vec![b.0.clone()]);
        while let Some(path) = left.pop() {
            for entry in fs::read_dir(path).unwrap() {
                let (path, meta) = entry.map(|e| (e.path(), e.metadata().unwrap())).unwrap();
                let blocks = (meta.blocks() * 512).max(meta.len().next_multiple_of(BLOCK));
                (used, inodes) = (used + blocks, inodes + 1);
                if meta.is_dir() {
                    left.push(path);
                }
            }
        }
        assert!(from.room >= used, "{files} {size}: {} {used}", from.room);
        assert!(from.room >= inodes * PER_INODE, "{files} {size}");
    }
}

#[test]
fn an_inbox_keeps_the_stream_that_an_offer_named() {
    let (a, b) = (dir(), dir());
    put(&a, GENESIS_FILE, &[7; 2 * CHUNK]);
    let mut from = Snapshot::new(&a.0).unwrap();
    let first = from.piece(0).unwrap();
    // No offer named this stream, so the next boot drops it.
    let mut to = Inbox::open(&b.0).unwrap();
    to.take(&from.id, 0, &first).unwrap();
    assert_eq!(Inbox::open(&b.0).unwrap().position().1, 0);
    assert!(!b.0.join(INCOMING).exists());
    let mut to = Inbox::open(&b.0).unwrap();
    send(&mut from, &mut to);
    let digest = to.hold().unwrap();
    let again = Inbox::open(&b.0).unwrap();
    assert_eq!(again.position(), (from.id, from.pieces()));
    assert_eq!(again.digest(), digest);
    again.unpack(from.key()).unwrap();
    // A file that lost its end is no such stream.
    let file = OpenOptions::new().write(true).open(b.0.join(INCOMING));
    file.unwrap().set_len(PIECE as u64).unwrap();
    assert_eq!(Inbox::open(&b.0).unwrap().position().1, 0);
}

/// After a failed write the inbox holds nothing, and the same snapshot starts over in it.
#[test]
fn a_failed_write_starts_the_stream_over() {
    let (a, b) = (dir(), dir());
    put(&a, GENESIS_FILE, &[7; 2 * CHUNK]);
    let mut from = Snapshot::new(&a.0).unwrap();
    let mut to = Inbox::open(&b.0).unwrap();
    let first = from.piece(0).unwrap();
    to.take(&from.id, 0, &first).unwrap();
    // A file that is open for reading alone fails each write.
    to.file = Some(File::open(b.0.join(INCOMING)).unwrap());
    let second = from.piece(1).unwrap();
    assert!(to.take(&from.id, 1, &second).is_err());
    assert_eq!(to.position().1, 0);
    assert_eq!(to.digest(), Inbox::open(&dir().0).unwrap().digest());
    assert!(!b.0.join(INCOMING).exists(), "a part keeps its room");
    send(&mut from, &mut to);
    to.unpack(from.key()).unwrap();
    // A new stream whose file cannot be made leaves nothing of the one before it.
    fs::remove_file(b.0.join(INCOMING)).unwrap();
    fs::create_dir(b.0.join(INCOMING)).unwrap();
    assert!(to.take(&[1; 16], 0, &second).is_err());
    assert_eq!(to.position().1, 0);
}

/// Files that an interrupted run unpacked take no room from the next one.
#[test]
fn a_boot_removes_the_files_of_an_interrupted_run() {
    let (a, b) = (dir(), dir());
    put(&a, GENESIS_FILE, b"{}");
    put(&a, "trustee/a/b", b"x");
    let mut from = Snapshot::new(&a.0).unwrap();
    let mut to = Inbox::open(&b.0).unwrap();
    send(&mut from, &mut to);
    to.hold().unwrap();
    to.unpack(from.key()).unwrap();
    let again = Inbox::open(&b.0).unwrap();
    assert!(!b.0.join(GENESIS_FILE).exists() && !b.0.join(TREE).exists());
    assert_eq!(again.position(), (from.id, from.pieces()));
    again.unpack(from.key()).unwrap();
    assert_eq!(fs::read(b.0.join("trustee/a/b")).unwrap(), b"x");
}

#[test]
fn a_stream_writes_the_files_of_an_identity_alone() {
    let unpack = |path: &str| {
        let b = dir();
        let mut plain = vec![VERSION];
        plain.extend_from_slice(&(path.len() as u16).to_le_bytes());
        plain.extend_from_slice(path.as_bytes());
        plain.extend_from_slice(&1u64.to_le_bytes());
        plain.push(b'x');
        let mut files = Unpacker::new(&b.0);
        // The head arrives one byte at a time.
        plain.chunks(1).try_for_each(|part| files.push(part))?;
        files.finish()?;
        fs::read(b.0.join(path)).map_err(at(&b.0))
    };
    for good in ["genesis.json", "trustee/a", "trustee/a/b/c"] {
        assert_eq!(unpack(good).unwrap(), b"x", "{good}");
    }
    for bad in [
        "",
        "/etc/passwd",
        "genesis.json.tmp",
        "incoming",
        "trustee",
        "trustee/",
        "trustee//a",
        "trustee/../genesis.json",
        "trustee/./a",
        "trustee/a\0",
        "other/a",
    ] {
        assert!(unpack(bad).is_err(), "{bad:?}");
    }
    assert!(unpack(&format!("trustee/{}", "a/".repeat(600))).is_err());
    let b = dir();
    assert!(Unpacker::new(&b.0).push(&[VERSION + 1]).is_err());
    assert!(Unpacker::new(&b.0).finish().is_err());
}

#[test]
fn a_snapshot_follows_no_link() {
    let a = dir();
    put(&a, GENESIS_FILE, b"{}");
    fs::create_dir(a.0.join(TREE)).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", a.0.join("trustee/link")).unwrap();
    assert!(Snapshot::new(&a.0).is_err());
    assert!(super::room(&a.0).is_err());
}

/// Truncating `INCOMING` at an exact file boundary after `genesis.json` before `unpack`
/// must be detected and rejected even though `Unpacker::finish` sees a complete file.
#[test]
fn truncation_at_file_boundary_before_unpack_is_rejected() {
    let (a, b) = (dir(), dir());
    // 1 byte version + 22 bytes genesis.json header + edge bytes = exactly CHUNK (piece 0).
    let edge = CHUNK - 1 - 22;
    put(&a, GENESIS_FILE, &vec![b'g'; edge]);
    put(
        &a,
        "trustee/repository/secret",
        b"must not be silently dropped",
    );
    let mut from = Snapshot::new(&a.0).unwrap();
    assert_eq!(from.pieces(), 2);
    let mut to = Inbox::open(&b.0).unwrap();
    send(&mut from, &mut to);
    // Truncate INCOMING on disk to piece 0 alone (an exact file boundary after genesis.json).
    let incoming = OpenOptions::new()
        .write(true)
        .open(b.0.join(INCOMING))
        .unwrap();
    incoming.set_len(PIECE as u64).unwrap();
    let err = to.unpack(from.key()).unwrap_err();
    assert!(
        err.to_string().contains("changed on disk"),
        "unexpected error: {err}"
    );
    assert!(!b.0.join(GENESIS_FILE).exists());
}
