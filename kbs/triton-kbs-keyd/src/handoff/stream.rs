//! The data of an identity as one encrypted stream. The sender makes a [`Snapshot`] of its frozen
//! data area and the receiver collects the pieces in an [`Inbox`]. A one-time key encrypts the
//! stream, and the grant hands it over. The plaintext is a version byte and then each file:
//! `path length u16 LE | path | length u64 LE | content`.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use aes_gcm_siv::aead::{Aead as _, KeyInit as _};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use sha2::{Digest as _, Sha384};
use zeroize::Zeroizing;

use crate::boot::{GENESIS_FILE, crash_point, exists, sync_dir, write_atomic};
use crate::keys::generate_secret;
use crate::{Error, Result};

const VERSION: u8 = 1;
/// The plaintext in one piece. Only the last piece is shorter.
pub const CHUNK: usize = 32 * 1024;
const TAG: usize = 16;
/// The longest piece as it travels.
pub const PIECE: usize = CHUNK + TAG;
const _: () = assert!(PIECE == triton_kbs_ipc::MAX_PIECE);
/// The least that a file or a directory counts for in [`room`]. An ext4 disk has at least one
/// inode for this many bytes.
pub const PER_INODE: u64 = 16 * 1024;
const BLOCK: u64 = 4096;
/// The room for the stream file, its state file and the temporary file of a write.
const OWN: u64 = 4 * PER_INODE;
/// Trustee's storage below the state directory.
const TREE: &str = "trustee";
const MAX_PATH: usize = 1024;

/// The pieces that arrived, and the record of a stream that an offer named.
const INCOMING: &str = "incoming";
const INCOMING_STATE: &str = "incoming.json";

fn bad<T>(m: impl Into<String>) -> Result<T> {
    Err(Error::Handoff(m.into()))
}

fn at(path: &Path) -> impl Fn(std::io::Error) -> Error {
    let name = path.display().to_string();
    move |e| Error::Io(name.clone(), e)
}

/// Whether the stream may hold `path`: the genesis doc, or a file below Trustee's storage.
fn allowed(path: &str) -> bool {
    if path == GENESIS_FILE {
        return true;
    }
    let plain =
        |part: &str| !part.is_empty() && part != "." && part != ".." && !part.contains('\0');
    path.len() <= MAX_PATH
        && path
            .strip_prefix(TREE)
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|rest| rest.split('/').all(plain))
}

fn cipher(key: &[u8; 32]) -> Aes256GcmSiv {
    Aes256GcmSiv::new(key.into())
}

/// The nonce of piece `index`. The key serves one snapshot. AES-GCM-SIV keeps its secrecy also
/// when a piece is read again and the host changed the disk below it.
fn nonce(index: u64) -> Nonce {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&index.to_be_bytes());
    nonce.into()
}

/// One file of a snapshot: its path, and the place of its head in the plaintext.
struct Entry {
    path: String,
    start: u64,
    len: u64,
}

impl Entry {
    fn head(&self) -> Vec<u8> {
        let mut head = Vec::with_capacity(2 + self.path.len() + 8);
        head.extend_from_slice(&(self.path.len() as u16).to_le_bytes());
        head.extend_from_slice(self.path.as_bytes());
        head.extend_from_slice(&self.len.to_le_bytes());
        head
    }

    fn content(&self) -> u64 {
        self.start + 2 + self.path.len() as u64 + 8
    }

    fn end(&self) -> u64 {
        self.content() + self.len
    }
}

/// The files of a data area with their place in the stream, and the length of the plaintext.
struct Listing {
    entries: Vec<Entry>,
    length: u64,
    /// See [`room`].
    room: u64,
}

/// The bytes of a stream with `length` bytes of plaintext as it travels.
fn encrypted(length: u64) -> u64 {
    length + length.div_ceil(CHUNK as u64) * TAG as u64
}

/// Lists the data area under `dir`. A link or a special file is an error.
fn list(dir: &Path) -> Result<Listing> {
    let mut paths = vec![GENESIS_FILE.to_owned()];
    let mut pending = VecDeque::from([TREE.to_owned()]);
    let mut unpacked = 0;
    while let Some(parent) = pending.pop_front() {
        unpacked += PER_INODE;
        let path = dir.join(&parent);
        let listed = match fs::read_dir(&path) {
            Err(e) if parent == TREE && e.kind() == ErrorKind::NotFound => continue,
            listed => listed.map_err(at(&path))?,
        };
        for entry in listed {
            let entry = entry.map_err(at(&path))?;
            let kind = entry.file_type().map_err(at(&path))?;
            let Some(name) = entry.file_name().to_str().map(|n| format!("{parent}/{n}")) else {
                return bad(format!("{} holds a name that is not UTF-8", path.display()));
            };
            if kind.is_dir() {
                pending.push_back(name);
            } else if kind.is_file() && allowed(&name) {
                paths.push(name);
            } else {
                return bad(format!("{name} is no file that a handoff moves"));
            }
        }
    }
    paths.sort();
    let mut end = 1;
    let mut entries = Vec::with_capacity(paths.len());
    for path in paths {
        let file = dir.join(&path);
        let len = fs::symlink_metadata(&file).map_err(at(&file))?.len();
        let entry = Entry {
            path,
            start: end,
            len,
        };
        end = entry.end();
        entries.push(entry);
        // The blocks of the content, and one for its place in the directory and its extents.
        unpacked += (len.next_multiple_of(BLOCK) + BLOCK).max(PER_INODE);
    }
    Ok(Listing {
        entries,
        length: end,
        room: encrypted(end).next_multiple_of(BLOCK) + unpacked + OWN,
    })
}

/// The free bytes that a receiver needs for the data under `dir`: the stream and its files.
pub fn room(dir: &Path) -> Result<u64> {
    Ok(list(dir)?.room)
}

/// The frozen data of a sender. It reads each piece from the disk and keeps no content.
pub struct Snapshot {
    pub id: [u8; 16],
    key: Zeroizing<[u8; 32]>,
    dir: PathBuf,
    entries: Vec<Entry>,
    length: u64,
    /// See [`room`].
    pub room: u64,
    /// The pieces that the running hash covers, in order.
    next: u64,
    hash: Sha384,
}

impl Snapshot {
    /// Lists the files under `dir`. Nothing may write them while the snapshot lives.
    pub fn new(dir: &Path) -> Result<Self> {
        let Listing {
            entries,
            length,
            room,
        } = list(dir)?;
        let id = generate_secret()?;
        Ok(Self {
            id: id.first_chunk().copied().unwrap_or_default(),
            key: generate_secret()?,
            dir: dir.to_owned(),
            entries,
            length,
            room,
            next: 0,
            hash: Sha384::new(),
        })
    }

    pub fn pieces(&self) -> u64 {
        self.length.div_ceil(CHUNK as u64)
    }

    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    fn plain(&self, index: u64) -> Result<Zeroizing<Vec<u8>>> {
        let start = index * CHUNK as u64;
        let end = (start + CHUNK as u64).min(self.length);
        let mut out = Zeroizing::new(Vec::with_capacity(CHUNK));
        if start == 0 {
            out.push(VERSION);
        }
        let first = self.entries.partition_point(|e| e.end() <= start);
        for entry in self
            .entries
            .iter()
            .skip(first)
            .take_while(|e| e.start < end)
        {
            let here = start + out.len() as u64;
            if here < entry.content() {
                let head = entry.head();
                let from = (here - entry.start) as usize;
                let to = head.len().min((end - entry.start) as usize);
                out.extend_from_slice(&head[from..to]);
            }
            let here = start + out.len() as u64;
            let stop = end.min(entry.end());
            if here < stop && here >= entry.content() {
                let path = self.dir.join(&entry.path);
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&path)
                    .map_err(at(&path))?;
                let filled = out.len();
                out.resize(filled + (stop - here) as usize, 0);
                file.read_exact_at(&mut out[filled..], here - entry.content())
                    .map_err(at(&path))?;
            }
        }
        if start + out.len() as u64 != end {
            return bad("the snapshot has a gap");
        }
        Ok(out)
    }

    /// Piece `index`. The first read of each piece must follow the order of the stream.
    pub fn piece(&mut self, index: u64) -> Result<Vec<u8>> {
        if index > self.next || index >= self.pieces() {
            return bad(format!("piece {index} is not the next piece"));
        }
        let piece = cipher(&self.key)
            .encrypt(&nonce(index), self.plain(index)?.as_slice())
            .map_err(|_| Error::Handoff("the piece does not encrypt".into()))?;
        if index == self.next {
            self.hash.update(&piece);
            self.next += 1;
        }
        Ok(piece)
    }

    /// The SHA-384 of the whole stream, once every piece was read.
    pub fn digest(&self) -> Option<[u8; 48]> {
        (self.next == self.pieces()).then(|| self.hash.clone().finalize().into())
    }
}

/// What a receiver keeps about a stream that an offer named.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    pieces: u64,
    snapshot: String,
    v: u32,
}

/// The encrypted stream as a receiver collects it.
pub struct Inbox {
    dir: PathBuf,
    file: Option<File>,
    snapshot: [u8; 16],
    next: u64,
    /// A piece shorter than [`PIECE`] ends the stream.
    ended: bool,
    hash: Sha384,
}

impl Inbox {
    fn empty(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
            file: None,
            snapshot: [0; 16],
            next: 0,
            ended: false,
            hash: Sha384::new(),
        }
    }

    /// The inbox after a boot. It takes up a stream that an offer named, and drops any other. It
    /// removes the files that an interrupted run unpacked, so they take no room.
    pub fn open(dir: &Path) -> Result<Self> {
        remove_files(dir)?;
        let mut inbox = Self::empty(dir);
        if !inbox.resume()? {
            clear(dir)?;
        }
        Ok(inbox)
    }

    fn resume(&mut self) -> Result<bool> {
        let (state, path) = (self.dir.join(INCOMING_STATE), self.dir.join(INCOMING));
        if !exists(&state)? || !exists(&path)? {
            return Ok(false);
        }
        let raw = fs::read(&state).map_err(at(&state))?;
        let Ok(kept) = serde_json::from_slice::<Kept>(&raw) else {
            return Ok(false);
        };
        let mut snapshot = [0; 16];
        if kept.v != 1 || hex::decode_to_slice(&kept.snapshot, &mut snapshot).is_err() {
            return Ok(false);
        }
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .open(&path)
            .map_err(at(&path))?;
        let mut piece = vec![0; PIECE];
        let (mut hash, mut pieces, mut last) = (Sha384::new(), 0, PIECE);
        loop {
            let n = read_piece(&mut file, &mut piece).map_err(at(&path))?;
            if n == 0 {
                break;
            }
            hash.update(&piece[..n]);
            (pieces, last) = (pieces + 1, n);
        }
        if pieces != kept.pieces {
            return Ok(false);
        }
        *self = Self {
            dir: self.dir.clone(),
            file: Some(file),
            snapshot,
            next: pieces,
            ended: last < PIECE,
            hash,
        };
        Ok(true)
    }

    /// The snapshot of the pieces here, and their count.
    pub fn position(&self) -> ([u8; 16], u64) {
        (self.snapshot, self.next)
    }

    /// Takes piece `index` of `snapshot`. A new snapshot starts over. A piece that is here
    /// already is ignored, and one that leaves a gap is an error.
    pub fn take(&mut self, snapshot: &[u8; 16], index: u64, piece: &[u8]) -> Result<()> {
        if self.file.is_none() || self.snapshot != *snapshot {
            if index != 0 {
                return bad("a new stream starts with its first piece");
            }
            *self = Self::empty(&self.dir);
            clear(&self.dir)?;
            let path = self.dir.join(INCOMING);
            let file = OpenOptions::new()
                .append(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(at(&path))?;
            self.file = Some(file);
            self.snapshot = *snapshot;
        }
        if index < self.next {
            return Ok(());
        }
        if index > self.next || self.ended || piece.len() <= TAG || piece.len() > PIECE {
            return bad(format!("piece {index} does not follow the stream"));
        }
        let Some(file) = &mut self.file else {
            return bad("no stream");
        };
        if let Err(e) = file.write_all(piece) {
            // A part of the piece may be there, so the stream starts over.
            *self = Self::empty(&self.dir);
            let _ = clear(&self.dir);
            return Err(at(&self.dir.join(INCOMING))(e));
        }
        self.hash.update(piece);
        self.next += 1;
        self.ended = piece.len() < PIECE;
        Ok(())
    }

    /// The SHA-384 of the pieces here. The next boot finds the same pieces. Without a piece it
    /// is the hash of nothing, which no sender has.
    pub fn hold(&self) -> Result<[u8; 48]> {
        let Some(file) = &self.file else {
            return Ok(self.digest());
        };
        file.sync_all().map_err(at(&self.dir.join(INCOMING)))?;
        let kept = Kept {
            pieces: self.next,
            snapshot: hex::encode(self.snapshot),
            v: 1,
        };
        let json = serde_json::to_vec(&kept).map_err(|e| Error::Disk(e.to_string()))?;
        write_atomic(&self.dir.join(INCOMING_STATE), &json, true)?;
        Ok(self.digest())
    }

    pub fn digest(&self) -> [u8; 48] {
        self.hash.clone().finalize().into()
    }

    /// Decrypts the stream with `key` into the files of the data area. It first removes what an
    /// interrupted run left there. The files are durable when it returns.
    pub fn unpack(&self, key: &[u8; 32]) -> Result<()> {
        remove_files(&self.dir)?;
        let path = self.dir.join(INCOMING);
        let mut file = File::open(&path).map_err(at(&path))?;
        let (mut piece, mut index, mut hash) = (vec![0; PIECE], 0u64, Sha384::new());
        let mut files = Unpacker::new(&self.dir);
        loop {
            let n = read_piece(&mut file, &mut piece).map_err(at(&path))?;
            if n == 0 {
                break;
            }
            hash.update(&piece[..n]);
            let plain = cipher(key)
                .decrypt(&nonce(index), &piece[..n])
                .map(Zeroizing::new)
                .map_err(|_| Error::Handoff(format!("piece {index} does not decrypt")))?;
            files.push(&plain)?;
            index += 1;
        }
        files.finish()?;
        if index != self.next || hash.finalize().as_slice() != self.digest().as_slice() {
            let _ = remove_files(&self.dir);
            return bad("the stream changed on disk before unpack");
        }
        sync_all(&self.dir)
    }
}

/// Removes the stream of a receiver. Without one it does nothing.
pub fn clear(dir: &Path) -> Result<()> {
    remove(&dir.join(INCOMING_STATE))?;
    remove(&dir.join(INCOMING))
}

/// Removes the unpacked files of a receiver.
fn remove_files(dir: &Path) -> Result<()> {
    remove(&dir.join(GENESIS_FILE))?;
    let tree = dir.join(TREE);
    match fs::remove_dir_all(&tree) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(at(&tree)(e)),
        _ => crash_point(),
    }
}

fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => crash_point(),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(at(path)(e)),
    }
}

/// Waits until everything on the filesystem of `dir` is on the disk.
fn sync_all(dir: &Path) -> Result<()> {
    let open = File::open(dir).map_err(at(dir))?;
    #[cfg(target_os = "linux")]
    rustix::fs::syncfs(&open).map_err(|e| at(dir)(e.into()))?;
    drop(open);
    sync_dir(dir).map_err(at(dir))
}

/// Reads up to one whole piece.
fn read_piece(file: &mut File, piece: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < piece.len() {
        match file.read(&mut piece[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Writes the files of a plaintext that arrives in parts.
struct Unpacker<'a> {
    dir: &'a Path,
    started: bool,
    /// The bytes of a file head that has not arrived in full.
    head: Zeroizing<Vec<u8>>,
    /// The open file and the bytes that it still gets.
    open: Option<(PathBuf, File, u64)>,
}

impl<'a> Unpacker<'a> {
    fn new(dir: &'a Path) -> Self {
        Self {
            dir,
            started: false,
            head: Zeroizing::new(Vec::with_capacity(2 + MAX_PATH + 8)),
            open: None,
        }
    }

    fn push(&mut self, mut part: &[u8]) -> Result<()> {
        if !self.started {
            let Some((&VERSION, rest)) = part.split_first() else {
                return bad("the data has an unknown version");
            };
            (self.started, part) = (true, rest);
        }
        while !part.is_empty() {
            if let Some((path, file, left)) = &mut self.open {
                let n = part.len().min(usize::try_from(*left).unwrap_or(usize::MAX));
                let (content, rest) = part.split_at(n);
                file.write_all(content).map_err(at(path))?;
                *left -= n as u64;
                part = rest;
                if *left == 0 {
                    self.open = None;
                    crash_point()?;
                }
                continue;
            }
            // One byte at a time: a head is short, and it may end anywhere in this part.
            self.head.push(part[0]);
            part = &part[1..];
            self.open_next()?;
        }
        Ok(())
    }

    /// Creates the next file once its head is whole.
    fn open_next(&mut self) -> Result<()> {
        let Some((len, rest)) = self.head.split_first_chunk::<2>() else {
            return Ok(());
        };
        let len = u16::from_le_bytes(*len) as usize;
        if len > MAX_PATH {
            return bad("a path in the data is too long");
        }
        let Some((name, size)) = rest.split_at_checked(len) else {
            return Ok(());
        };
        let Ok(size) = <[u8; 8]>::try_from(size) else {
            return Ok(());
        };
        let name = std::str::from_utf8(name).unwrap_or_default();
        if !allowed(name) {
            return bad("the data holds a path that a handoff does not move");
        }
        let path = self.dir.join(name);
        if let Some(parent) = path.parent() {
            use std::os::unix::fs::DirBuilderExt as _;
            let mut dirs = fs::DirBuilder::new();
            dirs.recursive(true).mode(0o700);
            dirs.create(parent).map_err(at(parent))?;
        }
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(at(&path))?;
        let size = u64::from_le_bytes(size);
        self.head.clear();
        self.open = (size > 0).then_some((path, file, size));
        Ok(())
    }

    fn finish(self) -> Result<()> {
        if !self.started || self.open.is_some() || !self.head.is_empty() {
            return bad("the data ends inside a file");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
