//! Where this computer keeps image keys: the OS credential store, or a 0600 file at
//! `image-keys/<owner>/<name>.key`. `image-keys/<owner>/index.json` names the keys in the
//! credential store, because not every credential store can list its entries.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use triton_machine_image::encrypt::Kek;
use zeroize::Zeroizing;

use super::{key_path, read_key};

/// The credential store service name. The account is `<owner>/<name>`.
pub const SERVICE: &str = "triton-image-key";
/// The longest wait for one credential store call, unlock prompt included.
const WAIT: Duration = Duration::from_secs(60);

/// A failed store call. `Unavailable` means this computer has no credential store.
#[derive(Debug)]
pub enum StoreError {
    Unavailable(String),
    Fatal(anyhow::Error),
}

impl From<anyhow::Error> for StoreError {
    fn from(e: anyhow::Error) -> Self {
        Self::Fatal(e)
    }
}

/// A lock that a store call keeps until the call really ends.
pub type Hold = Option<Arc<std::fs::File>>;

/// One place that holds image keys.
pub trait KeyStore: Send + Sync {
    fn name(&self) -> &'static str;
    fn get(&self, owner: &str, tag: &str) -> Result<Option<Kek>, StoreError>;
    fn put(&self, owner: &str, tag: &str, kek: &Kek, hold: Hold) -> Result<(), StoreError>;
}

/// Which store a command uses. `auto` uses the OS credential store, or a file without one.
#[derive(clap::ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Auto,
    Keyring,
    File,
}

/// Key files with mode 0600 under `root`.
pub struct FileStore {
    root: PathBuf,
}

impl FileStore {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn path(&self, owner: &str, tag: &str) -> anyhow::Result<PathBuf> {
        key_path(&self.root, owner, tag)
    }
}

impl KeyStore for FileStore {
    fn name(&self) -> &'static str {
        "file"
    }

    fn get(&self, owner: &str, tag: &str) -> Result<Option<Kek>, StoreError> {
        let path = self.path(owner, tag)?;
        match path.try_exists() {
            Ok(true) => Ok(Some(read_key(&path)?)),
            Ok(false) => Ok(None),
            Err(e) => Err(anyhow!(e)
                .context(format!("check {}", path.display()))
                .into()),
        }
    }

    fn put(&self, owner: &str, tag: &str, kek: &Kek, _hold: Hold) -> Result<(), StoreError> {
        let path = self.path(owner, tag)?;
        let kept = save_new(&path, kek)?;
        if kept.as_bytes() != kek.as_bytes() {
            return Err(anyhow!("{} already holds another image key", path.display()).into());
        }
        Ok(())
    }
}

/// Saves `kek` at `path` with mode 0600 and syncs it to disk. An existing file wins: its key
/// comes back instead.
pub(super) fn save_new(path: &Path, kek: &Kek) -> anyhow::Result<Kek> {
    let dir = path.parent().context("the key path has no folder")?;
    create_synced_dirs(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)
        .with_context(|| format!("create a file in {}", dir.display()))?;
    tmp.write_all(kek.as_bytes())?;
    tmp.as_file().sync_all()?;
    match tmp.persist_noclobber(path) {
        Ok(_) => {}
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => return read_key(path),
        Err(e) => return Err(e.error).with_context(|| format!("write {}", path.display())),
    }
    sync_dirs(dir, &[])?;
    Ok(Kek::from_slice(kek.as_bytes())?)
}

/// Creates `dir` and its missing parents with mode 0700, and syncs the parent of each folder
/// it created. Returns those folders. Every folder of the key tree comes from here.
pub(super) fn create_synced_dirs(dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let created = create_dirs(dir)?;
    if !created.is_empty() {
        sync_dirs(dir, &created)?;
    }
    Ok(created)
}

/// Creates `dir` and its missing parents with mode 0700. Returns the folders it created.
fn create_dirs(dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let missing = dir.ancestors().take_while(|d| !d.exists());
    let missing: Vec<PathBuf> = missing.map(Path::to_owned).collect();
    crate::machine::store::create_private_dir(dir)?;
    Ok(missing)
}

/// Syncs `dir`, which holds the new file, and the parent of each folder in `created`.
#[cfg(unix)]
fn sync_dirs(dir: &Path, created: &[PathBuf]) -> anyhow::Result<()> {
    let parents = created.iter().filter_map(|c| c.parent());
    for d in std::iter::once(dir).chain(parents) {
        #[cfg(test)]
        tests::SYNCED.with(|s| s.borrow_mut().push(d.to_owned()));
        std::fs::File::open(d)
            .and_then(|f| f.sync_all())
            .with_context(|| format!("sync {}", d.display()))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn sync_dirs(_dir: &Path, _created: &[PathBuf]) -> anyhow::Result<()> {
    Ok(())
}

type Open = dyn Fn(&str, &str) -> keyring_core::Result<keyring_core::Entry> + Send + Sync;
/// The result of the one setup of the platform store.
type Status = fn() -> &'static keyring_core::Result<()>;

/// The OS credential store through the `keyring` crate. The key is stored as padded base64.
pub struct KeyringStore {
    open: Arc<Open>,
    wait: Duration,
    /// Set after a call got no answer. Later calls fail at once.
    stalled: AtomicBool,
    status: Status,
}

impl KeyringStore {
    /// Keychain on macOS, Credential Manager on Windows, Secret Service elsewhere.
    pub fn os() -> Self {
        Self {
            status: keyring::Entry::store_status,
            ..Self::with(
                Arc::new(|s, a| keyring::Entry::new(s, a).map(|e| e.inner)),
                WAIT,
            )
        }
    }

    fn with(open: Arc<Open>, wait: Duration) -> Self {
        static OPENED: keyring_core::Result<()> = Ok(());
        Self {
            open,
            wait,
            stalled: AtomicBool::new(false),
            status: || &OPENED,
        }
    }

    /// Runs `f` on its own thread: a Secret Service can block without end on an unlock prompt.
    /// A write keeps its `Hold` until `f` ends; process exit ends the thread and frees the lock.
    fn call<T: Send + 'static>(
        &self,
        owner: &str,
        tag: &str,
        write: Option<Hold>,
        f: impl FnOnce(&keyring_core::Entry) -> keyring_core::Result<T> + Send + 'static,
    ) -> Result<T, StoreError> {
        if self.stalled.load(Ordering::Relaxed) {
            return Err(StoreError::Fatal(anyhow!(
                "the OS credential store gave no answer to an earlier call, so this command asks \
                 it nothing more. Unlock it and run the command again"
            )));
        }
        let (write, hold) = (write.is_some(), write.flatten());
        let (open, account) = (self.open.clone(), format!("{owner}/{tag}"));
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(open(SERVICE, &account).and_then(|e| f(&e)));
            drop(hold);
        });
        let result = match rx.recv_timeout(self.wait) {
            Ok(r) => r,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.stalled.store(true, Ordering::Relaxed);
                let secs = self.wait.as_secs();
                return Err(StoreError::Fatal(if write {
                    anyhow!(
                        "the OS credential store gave no answer in {secs} seconds to the save of \
                         image key {owner}/{tag}, so the key may or may not be saved. Unlock the \
                         store and run the command again"
                    )
                } else {
                    anyhow!(
                        "the OS credential store gave no answer in {secs} seconds. Unlock it and \
                         run the command again, or pass --image-key-store file"
                    )
                }));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(StoreError::Fatal(anyhow!(
                    "the OS credential store call stopped"
                )));
            }
        };
        result.map_err(|e| match (e, (self.status)()) {
            (keyring_core::Error::NoDefaultStore, Err(init)) => not_opened(init),
            (e, _) => classify(e),
        })
    }
}

/// Why the platform store did not open. Only a store that is not there allows the file store:
/// no supported platform, no session bus, or no Secret Service on it.
fn not_opened(init: &keyring_core::Error) -> StoreError {
    use keyring_core::Error as E;
    let absent = match init {
        E::Invalid(what, _) => what == "platform",
        E::PlatformFailure(e) | E::NoStorageAccess(e) => no_secret_service(e.as_ref()),
        _ => false,
    };
    if absent {
        return StoreError::Unavailable(init.to_string());
    }
    StoreError::Fatal(anyhow!(
        "the OS credential store did not open: {init}. Unlock it or fix it and run the command \
         again, or pass --image-key-store file"
    ))
}

#[cfg(all(
    unix,
    not(any(target_os = "macos", target_os = "ios", target_os = "android"))
))]
fn no_secret_service(e: &(dyn std::error::Error + 'static)) -> bool {
    use secret_service::Error as Ss;
    use zbus::fdo::Error as Fdo;
    let no_owner = |name: &str| {
        let names = ["ServiceUnknown", "NameHasNoOwner"];
        names
            .map(|n| format!("org.freedesktop.DBus.Error.{n}"))
            .contains(&name.to_owned())
    };
    let fdo = |e: &Fdo| matches!(e, Fdo::ServiceUnknown(_) | Fdo::NameHasNoOwner(_));
    match e.downcast_ref::<Ss>() {
        Some(Ss::Unavailable) => true,
        Some(Ss::ZbusFdo(e)) => fdo(e),
        Some(Ss::Zbus(e)) => match e {
            zbus::Error::Connection(io, _) | zbus::Error::InputOutput(io) => {
                io.kind() == std::io::ErrorKind::NotFound
            }
            zbus::Error::MethodError(name, _, _) => no_owner(name.as_str()),
            zbus::Error::FDO(e) => fdo(e),
            _ => false,
        },
        _ => false,
    }
}

#[cfg(not(all(
    unix,
    not(any(target_os = "macos", target_os = "ios", target_os = "android"))
)))]
fn no_secret_service(_: &(dyn std::error::Error + 'static)) -> bool {
    false
}

/// A store that opened and then fails, locked or not, is fatal. The adapter reads the setup error
/// behind `NoDefaultStore` with [`not_opened`].
fn classify(e: keyring_core::Error) -> StoreError {
    use keyring_core::Error as E;
    match e {
        E::NoDefaultStore => StoreError::Unavailable(e.to_string()),
        // Display only: the Debug form of some variants holds the stored bytes.
        E::NoStorageAccess(_) | E::PlatformFailure(_) => StoreError::Fatal(anyhow!(
            "the OS credential store failed: {e}. Unlock it and run the command again, or pass \
             --image-key-store file"
        )),
        e => StoreError::Fatal(anyhow!("the OS credential store failed: {e}")),
    }
}

impl KeyStore for KeyringStore {
    fn name(&self) -> &'static str {
        "keyring"
    }

    fn get(&self, owner: &str, tag: &str) -> Result<Option<Kek>, StoreError> {
        let text = self.call(owner, tag, None, |e| match e.get_password() {
            Ok(s) => Ok(Some(Zeroizing::new(s))),
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(e) => Err(e),
        })?;
        let Some(text) = text else { return Ok(None) };
        let bytes = Zeroizing::new(STANDARD.decode(text.as_bytes()).unwrap_or_default());
        match Kek::from_slice(&bytes) {
            Ok(kek) => Ok(Some(kek)),
            Err(_) => Err(StoreError::Fatal(anyhow!(
                "the OS credential store entry {SERVICE} {owner}/{tag} is no base64 image key of \
                 {} bytes",
                Kek::LEN
            ))),
        }
    }

    fn put(&self, owner: &str, tag: &str, kek: &Kek, hold: Hold) -> Result<(), StoreError> {
        let text = Zeroizing::new(STANDARD.encode(kek.as_bytes()));
        self.call(owner, tag, Some(hold), move |e| e.set_password(&text))
    }
}

/// One local key for a listing: its store, and the key or why it cannot be read.
pub struct Entry {
    pub store: &'static str,
    pub key: Result<Kek, String>,
}

/// Where a key is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    Keyring,
    File(PathBuf),
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Place::Keyring => f.write_str("in the OS credential store"),
            Place::File(p) => write!(f, "at {}", p.display()),
        }
    }
}

type Warn = dyn Fn(&str) + Send + Sync;

/// `--image-key-store keyring` was selected, and the OS credential store is unavailable.
#[derive(Debug)]
pub struct KeyringUnavailable(String);

impl std::fmt::Display for KeyringUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let why = &self.0;
        write!(
            f,
            "the OS credential store is unavailable, and --image-key-store keyring needs it: {why}"
        )
    }
}

impl std::error::Error for KeyringUnavailable {}

/// The stores of one command, chosen by [`Mode`]. Callers hold the owner lock.
pub struct Keys {
    mode: Mode,
    root: PathBuf,
    keyring: Box<dyn KeyStore>,
    file: FileStore,
    warn: Box<Warn>,
    /// Set when the keyring was unavailable in `auto` mode.
    no_keyring: AtomicBool,
    /// The per-user lock file that serialises new keyring entries across configuration roots.
    keyring_lock: Option<PathBuf>,
}

impl Keys {
    /// The stores for a command, with warnings on stderr.
    pub fn os(root: PathBuf, mode: Mode) -> Self {
        let warn = Box::new(|w: &str| eprintln!("warning: {w}"));
        let keys = Self::new(root, mode, Box::new(KeyringStore::os()), warn);
        Self {
            keyring_lock: keyring_lock_path(),
            ..keys
        }
    }

    pub fn new(root: PathBuf, mode: Mode, keyring: Box<dyn KeyStore>, warn: Box<Warn>) -> Self {
        Self {
            mode,
            file: FileStore::new(root.clone()),
            root,
            keyring,
            warn,
            no_keyring: AtomicBool::new(false),
            keyring_lock: None,
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Prints a warning for the user.
    pub fn warn(&self, text: &str) {
        (self.warn)(text)
    }

    /// Asks the keyring. `None` means use the file store.
    fn keyring_get(&self, owner: &str, tag: &str) -> anyhow::Result<Option<Option<Kek>>> {
        if self.mode == Mode::File || self.no_keyring.load(Ordering::Relaxed) {
            return Ok(None);
        }
        match self.keyring.get(owner, tag) {
            Ok(k) => Ok(Some(k)),
            Err(StoreError::Unavailable(why)) => self.unavailable(why).map(|()| None),
            Err(StoreError::Fatal(e)) => Err(e),
        }
    }

    fn unavailable(&self, why: String) -> anyhow::Result<()> {
        if self.mode == Mode::Keyring {
            return Err(KeyringUnavailable(why).into());
        }
        self.no_keyring.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// The local key of `owner` and `tag`: from the keyring first, then from the key file.
    pub fn get(&self, owner: &str, tag: &str) -> anyhow::Result<Option<(Kek, Place)>> {
        match self.keyring_get(owner, tag)? {
            Some(Some(kek)) => {
                index::set(&self.root, owner, tag, Some(self.keyring.name()))?;
                return Ok(Some((kek, Place::Keyring)));
            }
            Some(None) => {
                index::set(&self.root, owner, tag, None)?;
                if self.mode == Mode::Keyring {
                    return Ok(None);
                }
            }
            None => {}
        }
        let path = self.file.path(owner, tag)?;
        Ok(self
            .file
            .get(owner, tag)
            .map_err(fatal)?
            .map(|k| (k, Place::File(path))))
    }

    /// Saves a new key: in the keyring, or in a file with a warning when no keyring works.
    pub fn put(&self, owner: &str, tag: &str, kek: &Kek) -> anyhow::Result<Place> {
        let use_keyring = self.mode != Mode::File && !self.no_keyring.load(Ordering::Relaxed);
        if use_keyring {
            match self.keyring_create(owner, tag, kek) {
                Ok(place) => return Ok(place),
                Err(StoreError::Unavailable(why)) => self.unavailable(why)?,
                Err(StoreError::Fatal(e)) => return Err(e),
            }
        }
        let path = self.file.path(owner, tag)?;
        if self.mode == Mode::Auto {
            (self.warn)(&format!(
                "no OS credential store is available, so the image key is stored unencrypted at {}",
                path.display()
            ));
        }
        self.file.put(owner, tag, kek, None).map_err(fatal)?;
        Ok(Place::File(path))
    }

    /// Saves a key from `--image-key-file` in the keyring only. None when no keyring is used.
    pub fn put_keyring(&self, owner: &str, tag: &str, kek: &Kek) -> anyhow::Result<Option<Place>> {
        if self.mode == Mode::File || self.no_keyring.load(Ordering::Relaxed) {
            return Ok(None);
        }
        match self.keyring_create(owner, tag, kek) {
            Ok(place) => Ok(Some(place)),
            Err(StoreError::Unavailable(why)) => self.unavailable(why).map(|()| None),
            Err(StoreError::Fatal(e)) => Err(e),
        }
    }

    /// Gets, puts and reads back a new keyring entry under the per-user lock. The entry of
    /// another key under the same name stays, and the call fails.
    fn keyring_create(&self, owner: &str, tag: &str, kek: &Kek) -> Result<Place, StoreError> {
        let lock = match &self.keyring_lock {
            Some(path) => Some(Arc::new(super::lock_file(path)?)),
            None => None,
        };
        match self.keyring.get(owner, tag)? {
            Some(k) if k.as_bytes() == kek.as_bytes() => {}
            Some(_) => {
                return Err(anyhow!(
                    "the OS credential store already holds another image key {owner}/{tag}. Run \
                     the command again to use it"
                )
                .into());
            }
            None => self.keyring.put(owner, tag, kek, lock.clone())?,
        }
        Ok(self.check_saved(owner, tag, kek)?)
    }

    /// Reads a new keyring entry back before anything relies on it.
    fn check_saved(&self, owner: &str, tag: &str, kek: &Kek) -> anyhow::Result<Place> {
        let back = self.keyring.get(owner, tag).map_err(fatal);
        let back = back.context("read the new image key back from the OS credential store")?;
        if back.is_none_or(|b| b.as_bytes() != kek.as_bytes()) {
            bail!(
                "the OS credential store returned another value for the new image key {owner}/{tag}"
            );
        }
        index::set(&self.root, owner, tag, Some(self.keyring.name()))?;
        Ok(Place::Keyring)
    }

    /// The local keys of `owner` by name and fingerprint, also the keyring keys named in `probe`.
    /// The keyring wins over a file only for the same key. An unreadable key carries the reason.
    pub fn entries(
        &self,
        owner: &str,
        probe: &BTreeSet<String>,
    ) -> anyhow::Result<Vec<(String, Entry)>> {
        let mut found = BTreeMap::new();
        let mut add = |tag: String, entry: Entry| {
            let fp = entry.key.as_ref().ok().map(super::fingerprint);
            found.insert((tag, fp), entry);
        };
        if self.mode != Mode::Keyring {
            for tag in super::local_tags(&self.root, owner)? {
                let key = match self.file.get(owner, &tag) {
                    Ok(Some(k)) => Ok(k),
                    Ok(None) => continue,
                    Err(e) => Err(format!("{:#}", fatal(e))),
                };
                let store = self.file.name();
                add(tag, Entry { store, key });
            }
        }
        let store = self.keyring.name();
        if self.mode == Mode::File {
            return Ok(listing(found));
        }
        let indexed: BTreeSet<String> = index::read(&self.root, owner)?
            .keys
            .into_iter()
            .filter(|(_, s)| s == store)
            .map(|(t, _)| t)
            .collect();
        let unindexed = probe.iter().filter(|t| !indexed.contains(*t)).cloned();
        let tags = indexed.iter().cloned().map(|t| (t, true));
        for (tag, in_index) in tags.chain(unindexed.map(|t| (t, false))) {
            let key = match self.keyring_get(owner, &tag) {
                Ok(Some(Some(k))) => {
                    // A probed key goes back in the index; a failed write only warns.
                    let set = || index::set(&self.root, owner, &tag, Some(store));
                    if let Err(e) = if in_index { Ok(()) } else { set() } {
                        (self.warn)(&format!(
                            "cannot record image key {tag:?} in the index ({e:#})"
                        ));
                    }
                    Ok(k)
                }
                Ok(Some(None)) => {
                    if in_index {
                        index::set(&self.root, owner, &tag, None)?;
                    }
                    continue;
                }
                Ok(None) => {
                    (self.warn)(
                        "the OS credential store is unavailable, so this list leaves out the keys in it",
                    );
                    break;
                }
                Err(e) if e.is::<KeyringUnavailable>() => return Err(e),
                Err(e) if in_index => Err(format!("{e:#}")),
                // One failed probe stops the rest, so a silent store costs one wait only.
                Err(e) => {
                    (self.warn)(&format!(
                        "cannot read image key {tag:?} from the OS credential store ({e:#}), so \
                         this list may show keys in it as not local"
                    ));
                    break;
                }
            };
            add(tag, Entry { store, key });
        }
        Ok(listing(found))
    }
}

fn listing(found: BTreeMap<(String, Option<String>), Entry>) -> Vec<(String, Entry)> {
    found.into_iter().map(|((tag, _), e)| (tag, e)).collect()
}

/// The per-user lock of new keyring entries. It depends only on the home folder, so every
/// configuration root and environment of one user shares it.
fn keyring_lock_path() -> Option<PathBuf> {
    let home = std::env::home_dir().filter(|h| !h.as_os_str().is_empty())?;
    Some(keyring_lock_in(&home))
}

/// `Library/Application Support` on macOS, `AppData\Local` on Windows, `.local/state` elsewhere.
fn keyring_lock_in(home: &Path) -> PathBuf {
    let dir = if cfg!(target_os = "macos") {
        home.join("Library").join("Application Support")
    } else if cfg!(windows) {
        home.join("AppData").join("Local")
    } else {
        home.join(".local").join("state")
    };
    dir.join("triton").join("image-key-store.lock")
}

fn fatal(e: StoreError) -> anyhow::Error {
    match e {
        StoreError::Fatal(e) => e,
        StoreError::Unavailable(why) => anyhow!("the key store is unavailable: {why}"),
    }
}

/// `image-keys/<owner>/index.json`: the tags whose key is in a store that cannot list them.
mod index {
    use super::*;

    #[derive(Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub struct Index {
        /// Tag to store name.
        pub keys: BTreeMap<String, String>,
    }

    fn path(root: &Path, owner: &str) -> anyhow::Result<PathBuf> {
        anyhow::ensure!(
            crate::kbs::write::valid_owner(owner),
            "owner {owner:?} is not a valid account ID"
        );
        Ok(root.join(owner).join("index.json"))
    }

    pub fn read(root: &Path, owner: &str) -> anyhow::Result<Index> {
        let path = path(root, owner)?;
        match std::fs::read(&path) {
            Ok(b) => {
                serde_json::from_slice(&b).with_context(|| format!("parse {}", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Index::default()),
            Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
        }
    }

    /// Records `tag` as held by `store`, or drops it. Writes only on a change.
    pub fn set(root: &Path, owner: &str, tag: &str, store: Option<&str>) -> anyhow::Result<()> {
        let mut index = read(root, owner)?;
        let changed = match store {
            Some(s) => index.keys.insert(tag.to_owned(), s.to_owned()).as_deref() != Some(s),
            None => index.keys.remove(tag).is_some(),
        };
        if !changed {
            return Ok(());
        }
        let path = path(root, owner)?;
        let dir = path.parent().context("the index path has no folder")?;
        create_synced_dirs(dir)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)
            .with_context(|| format!("create a file in {}", dir.display()))?;
        serde_json::to_writer_pretty(&mut tmp, &index)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&path)
            .with_context(|| format!("write {}", path.display()))?;
        sync_dirs(dir, &[])
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    pub const A: &str = "6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10";

    #[cfg(unix)]
    thread_local! {
        /// The folders that `sync_dirs` synced on this thread.
        pub static SYNCED: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    /// An in-memory keyring that can fail on demand.
    #[derive(Default)]
    pub struct Fake {
        pub keys: Mutex<BTreeMap<String, [u8; 32]>>,
        pub unavailable: bool,
        pub fail_get: Mutex<Option<StoreError>>,
        /// Read back this value instead of an entry that exists.
        pub read_back: Mutex<Option<[u8; 32]>>,
        /// Fail the next read of an entry that exists.
        pub fail_read_back: Mutex<Option<StoreError>>,
        /// Accounts whose entry is malformed: every read fails.
        pub malformed: Mutex<Vec<String>>,
    }

    impl KeyStore for Arc<Fake> {
        fn name(&self) -> &'static str {
            "keyring"
        }

        fn get(&self, owner: &str, tag: &str) -> Result<Option<Kek>, StoreError> {
            if self.unavailable {
                return Err(StoreError::Unavailable("no bus".into()));
            }
            if let Some(e) = self.fail_get.lock().unwrap().take() {
                return Err(e);
            }
            if self
                .malformed
                .lock()
                .unwrap()
                .contains(&format!("{owner}/{tag}"))
            {
                return Err(StoreError::Fatal(anyhow!("the entry is no image key")));
            }
            let keys = self.keys.lock().unwrap();
            let Some(stored) = keys.get(&format!("{owner}/{tag}")) else {
                return Ok(None);
            };
            if let Some(e) = self.fail_read_back.lock().unwrap().take() {
                return Err(e);
            }
            let b = self.read_back.lock().unwrap().take().unwrap_or(*stored);
            Ok(Some(Kek::from_slice(&b).unwrap()))
        }

        fn put(&self, owner: &str, tag: &str, kek: &Kek, _: Hold) -> Result<(), StoreError> {
            if self.unavailable {
                return Err(StoreError::Unavailable("no bus".into()));
            }
            let mut keys = self.keys.lock().unwrap();
            keys.insert(format!("{owner}/{tag}"), *kek.as_bytes());
            Ok(())
        }
    }

    pub type Warnings = Arc<Mutex<Vec<String>>>;

    pub fn keys(root: &Path, mode: Mode, fake: &Arc<Fake>) -> (Keys, Warnings) {
        let warnings = Warnings::default();
        let w = warnings.clone();
        let warn = Box::new(move |s: &str| w.lock().unwrap().push(s.to_owned()));
        let keys = Keys::new(root.to_owned(), mode, Box::new(fake.clone()), warn);
        (keys, warnings)
    }

    fn kek(b: u8) -> Kek {
        Kek::from_slice(&[b; 32]).unwrap()
    }

    fn stores(keys: &Keys) -> Vec<(String, &'static str)> {
        let entries = keys.entries(A, &BTreeSet::new()).unwrap().into_iter();
        entries.map(|(t, e)| (t, e.store)).collect()
    }

    #[test]
    fn a_malformed_keyring_entry_keeps_its_name_in_the_list() {
        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake::default());
        let (keys, _) = keys(root.path(), Mode::Auto, &fake);
        keys.put(A, "good", &kek(1)).unwrap();
        keys.put(A, "bad", &kek(2)).unwrap();
        fake.malformed.lock().unwrap().push(format!("{A}/bad"));
        let entries = keys.entries(A, &BTreeSet::new()).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(
            (entries[0].0.as_str(), entries[1].0.as_str()),
            ("bad", "good")
        );
        assert_eq!(entries[1].1.key.as_ref().unwrap().as_bytes(), &[1; 32]);
        let why = entries[0].1.key.as_ref().err().unwrap();
        assert!(why.contains("no image key"), "{why}");
        // A forced keyring that is unavailable still stops the list.
        let down = Arc::new(Fake {
            unavailable: true,
            ..Fake::default()
        });
        let (forced, _) = super::tests::keys(root.path(), Mode::Keyring, &down);
        assert!(forced.entries(A, &BTreeSet::new()).is_err());
    }

    #[test]
    fn a_key_file_in_new_folders_is_saved_and_synced() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("a").join("b");
        assert_eq!(
            create_dirs(&dir).unwrap(),
            [dir.clone(), root.path().join("a")]
        );
        assert!(create_dirs(&dir).unwrap().is_empty());
        let path = root.path().join("x").join("y").join("default.key");
        assert_eq!(save_new(&path, &kek(4)).unwrap().as_bytes(), &[4; 32]);
        assert_eq!(read_key(&path).unwrap().as_bytes(), &[4; 32]);
        sync_dirs(&dir, &[dir.clone(), root.path().join("a")]).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_lock_syncs_the_folders_that_it_creates() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("r").join("s");
        SYNCED.with(|s| s.borrow_mut().clear());
        let lock = super::super::lock(&root, A).await.unwrap();
        // The lock made r, r/s and r/s/<owner>, so it synced the parent of each.
        let synced = SYNCED.with(|s| s.borrow().clone());
        for parent in [tmp.path().to_owned(), tmp.path().join("r"), root.clone()] {
            assert!(synced.contains(&parent), "{parent:?} in {synced:?}");
        }
        let mode = std::fs::metadata(root.join(A))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        // The save path then finds the folders and syncs the one that holds the key.
        SYNCED.with(|s| s.borrow_mut().clear());
        let path = key_path(&root, A, "default").unwrap();
        save_new(&path, &kek(5)).unwrap();
        assert_eq!(SYNCED.with(|s| s.borrow().clone()), [root.join(A)]);
        assert_eq!(read_key(&path).unwrap().as_bytes(), &[5; 32]);
        drop(lock);
    }

    #[cfg(unix)]
    #[test]
    fn the_index_is_synced_after_its_rename() {
        let root = tempfile::tempdir().unwrap();
        index::set(root.path(), A, "a", Some("keyring")).unwrap();
        SYNCED.with(|s| s.borrow_mut().clear());
        index::set(root.path(), A, "b", Some("keyring")).unwrap();
        assert_eq!(SYNCED.with(|s| s.borrow().clone()), [root.path().join(A)]);
        let index = index::read(root.path(), A).unwrap();
        assert_eq!(index.keys.keys().collect::<Vec<_>>(), ["a", "b"]);
    }

    #[test]
    fn a_file_and_a_keyring_key_under_one_name_are_both_listed() {
        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake::default());
        let (keys, _) = keys(root.path(), Mode::Auto, &fake);
        keys.put(A, "same", &kek(1)).unwrap();
        keys.put(A, "split", &kek(2)).unwrap();
        save_new(&key_path(root.path(), A, "same").unwrap(), &kek(1)).unwrap();
        save_new(&key_path(root.path(), A, "split").unwrap(), &kek(3)).unwrap();
        let mut got: Vec<_> = keys
            .entries(A, &BTreeSet::new())
            .unwrap()
            .into_iter()
            .map(|(t, e)| (t, e.store, e.key.unwrap().as_bytes()[0]))
            .collect();
        got.sort();
        let want = [
            ("same".to_owned(), "keyring", 1),
            ("split".to_owned(), "file", 3),
            ("split".to_owned(), "keyring", 2),
        ];
        assert_eq!(got, want);
    }

    #[test]
    fn the_keyring_comes_first() {
        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake::default());
        fake.keys
            .lock()
            .unwrap()
            .insert(format!("{A}/default"), [1; 32]);
        save_new(&key_path(root.path(), A, "default").unwrap(), &kek(2)).unwrap();
        let (keys, warnings) = keys(root.path(), Mode::Auto, &fake);
        let (k, place) = keys.get(A, "default").unwrap().unwrap();
        assert_eq!((k.as_bytes(), place), (&[1; 32], Place::Keyring));
        assert!(warnings.lock().unwrap().is_empty());
        let index = index::read(root.path(), A).unwrap();
        assert_eq!(index.keys["default"], "keyring");
    }

    #[test]
    fn a_key_file_is_used_when_the_keyring_has_no_entry() {
        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake::default());
        let path = key_path(root.path(), A, "default").unwrap();
        save_new(&path, &kek(2)).unwrap();
        let (keys, warnings) = keys(root.path(), Mode::Auto, &fake);
        let (k, place) = keys.get(A, "default").unwrap().unwrap();
        assert_eq!((k.as_bytes(), place), (&[2; 32], Place::File(path)));
        assert!(warnings.lock().unwrap().is_empty());
        // The file stays, and nothing moves into the keyring.
        assert!(fake.keys.lock().unwrap().is_empty());
        assert!(keys.get(A, "other").unwrap().is_none());
    }

    #[test]
    fn a_new_key_goes_to_the_keyring_and_is_read_back() {
        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake::default());
        let (keys, warnings) = keys(root.path(), Mode::Auto, &fake);
        assert_eq!(keys.put(A, "v2", &kek(3)).unwrap(), Place::Keyring);
        assert_eq!(fake.keys.lock().unwrap()[&format!("{A}/v2")], [3; 32]);
        assert!(!key_path(root.path(), A, "v2").unwrap().exists());
        assert!(warnings.lock().unwrap().is_empty());
        assert_eq!(stores(&keys), [("v2".to_owned(), "keyring")]);
    }

    #[test]
    fn without_a_keyring_a_new_key_goes_to_a_file_with_one_warning() {
        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake {
            unavailable: true,
            ..Fake::default()
        });
        let (keys, warnings) = keys(root.path(), Mode::Auto, &fake);
        assert!(keys.get(A, "default").unwrap().is_none());
        let path = key_path(root.path(), A, "default").unwrap();
        assert_eq!(
            keys.put(A, "default", &kek(4)).unwrap(),
            Place::File(path.clone())
        );
        assert_eq!(std::fs::read(&path).unwrap(), vec![4; 32]);
        let warnings = warnings.lock().unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(
            warnings[0].contains("unencrypted")
                && warnings[0].contains(&path.display().to_string())
        );
    }

    #[test]
    fn a_forced_keyring_never_falls_back() {
        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake {
            unavailable: true,
            ..Fake::default()
        });
        save_new(&key_path(root.path(), A, "default").unwrap(), &kek(2)).unwrap();
        let (keys, _) = keys(root.path(), Mode::Keyring, &fake);
        let e = keys.get(A, "default").err().unwrap().to_string();
        assert!(e.contains("unavailable"), "{e}");
        assert!(keys.put(A, "v2", &kek(5)).is_err());
        assert!(!key_path(root.path(), A, "v2").unwrap().exists());
    }

    #[test]
    fn file_mode_never_asks_the_keyring() {
        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake::default());
        fake.keys
            .lock()
            .unwrap()
            .insert(format!("{A}/default"), [1; 32]);
        let (keys, warnings) = keys(root.path(), Mode::File, &fake);
        index::set(root.path(), A, "default", Some("keyring")).unwrap();
        assert!(keys.get(A, "default").unwrap().is_none());
        assert!(keys.entries(A, &BTreeSet::new()).unwrap().is_empty());
        let path = key_path(root.path(), A, "default").unwrap();
        assert_eq!(keys.put(A, "default", &kek(6)).unwrap(), Place::File(path));
        assert!(warnings.lock().unwrap().is_empty());
    }

    #[test]
    fn an_unknown_keyring_error_is_fatal() {
        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake::default());
        save_new(&key_path(root.path(), A, "default").unwrap(), &kek(2)).unwrap();
        *fake.fail_get.lock().unwrap() = Some(StoreError::Fatal(anyhow!("ambiguous")));
        let (keys, _) = keys(root.path(), Mode::Auto, &fake);
        let e = keys.get(A, "default").err().unwrap().to_string();
        assert!(e.contains("ambiguous"), "{e}");
    }

    #[test]
    fn a_read_back_mismatch_is_fatal() {
        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake::default());
        *fake.read_back.lock().unwrap() = Some([9; 32]);
        let (keys, _) = keys(root.path(), Mode::Auto, &fake);
        assert!(keys.put(A, "default", &kek(7)).is_err());
        assert!(!key_path(root.path(), A, "default").unwrap().exists());
        // A failed read-back is fatal too, never a fallback to a file.
        *fake.fail_read_back.lock().unwrap() = Some(StoreError::Unavailable("locked".into()));
        assert!(keys.put(A, "v2", &kek(7)).is_err());
        assert!(!key_path(root.path(), A, "v2").unwrap().exists());
    }

    #[cfg(unix)]
    #[test]
    fn new_keyring_entries_share_one_lock_across_roots() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let lock = tmp
            .path()
            .join("run")
            .join("triton")
            .join("image-key-store.lock");
        let fake = Arc::new(Fake::default());
        let (mut one, _) = keys(&tmp.path().join("one"), Mode::Auto, &fake);
        let (mut two, _) = keys(&tmp.path().join("two"), Mode::Auto, &fake);
        one.keyring_lock = Some(lock.clone());
        two.keyring_lock = Some(lock.clone());
        // A held lock stops the get, put and read-back of a new entry.
        let held = super::super::lock_file(&lock).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&lock), mode(lock.parent().unwrap())), (0o600, 0o700));
        let waiting = std::thread::spawn(move || one.put(A, "default", &kek(1)).map(|_| ()));
        std::thread::sleep(Duration::from_millis(200));
        assert!(fake.keys.lock().unwrap().is_empty());
        drop(held);
        waiting.join().unwrap().unwrap();
        // The other root finds that key and never replaces it.
        let e = two.put(A, "default", &kek(2)).unwrap_err().to_string();
        assert!(e.contains("already holds another image key"), "{e}");
        assert_eq!(fake.keys.lock().unwrap()[&format!("{A}/default")], [1; 32]);
        assert_eq!(two.put(A, "default", &kek(1)).unwrap(), Place::Keyring);
    }

    #[test]
    fn keyring_lock_path_depends_only_on_the_home_folder() {
        let home = std::env::home_dir().unwrap();
        assert_eq!(keyring_lock_path().unwrap(), keyring_lock_in(&home));
        let path = keyring_lock_in(Path::new("/h"));
        let dir = if cfg!(target_os = "macos") {
            "/h/Library/Application Support/triton"
        } else if cfg!(windows) {
            "/h/AppData/Local/triton"
        } else {
            "/h/.local/state/triton"
        };
        assert_eq!(path, Path::new(dir).join("image-key-store.lock"));
    }

    #[test]
    fn the_index_drops_entries_the_keyring_lost() {
        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake::default());
        let (keys, _) = keys(root.path(), Mode::Auto, &fake);
        keys.put(A, "gone", &kek(1)).unwrap();
        keys.put(A, "kept", &kek(2)).unwrap();
        fake.keys.lock().unwrap().remove(&format!("{A}/gone"));
        let tags: Vec<_> = stores(&keys);
        assert_eq!(tags, [("kept".to_owned(), "keyring")]);
        let index = index::read(root.path(), A).unwrap();
        assert_eq!(index.keys.keys().collect::<Vec<_>>(), ["kept"]);
    }

    #[test]
    fn list_leaves_out_keyring_keys_when_the_keyring_is_unavailable() {
        let root = tempfile::tempdir().unwrap();
        index::set(root.path(), A, "remote", Some("keyring")).unwrap();
        save_new(&key_path(root.path(), A, "local").unwrap(), &kek(1)).unwrap();
        let fake = Arc::new(Fake {
            unavailable: true,
            ..Fake::default()
        });
        let (keys, warnings) = keys(root.path(), Mode::Auto, &fake);
        let tags: Vec<_> = stores(&keys);
        assert_eq!(tags, [("local".to_owned(), "file")]);
        assert_eq!(warnings.lock().unwrap().len(), 1);
        // The index keeps the entry for a later run.
        assert!(
            index::read(root.path(), A)
                .unwrap()
                .keys
                .contains_key("remote")
        );
    }

    fn mock_keyring() -> (KeyringStore, Arc<keyring_core::mock::Store>) {
        let store = keyring_core::mock::Store::new().unwrap();
        let s = store.clone();
        let open: Arc<Open> = Arc::new(move |svc, acct| {
            let store: Arc<keyring_core::CredentialStore> = s.clone();
            keyring_core::Entry::new_in_store(&store, svc, acct)
        });
        (KeyringStore::with(open, WAIT), store)
    }

    fn mock_entry(store: &Arc<keyring_core::mock::Store>, tag: &str) -> keyring_core::Entry {
        let store: Arc<keyring_core::CredentialStore> = store.clone();
        keyring_core::Entry::new_in_store(&store, SERVICE, &format!("{A}/{tag}")).unwrap()
    }

    fn fail_next(entry: &keyring_core::Entry, e: keyring_core::Error) {
        let cred: &keyring_core::mock::Cred = entry.as_any().downcast_ref().unwrap();
        cred.set_error(e);
    }

    #[test]
    fn the_keyring_adapter_stores_padded_base64() {
        let (kr, store) = mock_keyring();
        assert!(kr.get(A, "default").unwrap().is_none());
        kr.put(A, "default", &kek(0xfb), None).unwrap();
        let text = mock_entry(&store, "default").get_password().unwrap();
        assert_eq!(text, STANDARD.encode([0xfb; 32]));
        assert!(text.ends_with('='));
        assert_eq!(
            kr.get(A, "default").unwrap().unwrap().as_bytes(),
            &[0xfb; 32]
        );
        // A value of another length is an error, never a key.
        mock_entry(&store, "short")
            .set_password(&STANDARD.encode([1; 31]))
            .unwrap();
        mock_entry(&store, "junk")
            .set_password("not base64!")
            .unwrap();
        for tag in ["short", "junk"] {
            match kr.get(A, tag) {
                Err(StoreError::Fatal(e)) => assert!(e.to_string().contains("base64"), "{e}"),
                other => panic!("{tag}: {other:?}"),
            }
        }
    }

    /// The setup errors of a Secret Service store, as `keyring` keeps them.
    #[cfg(all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    ))]
    mod secret_service_setup {
        use super::*;
        use secret_service::Error as Ss;
        use std::io::{Error as Io, ErrorKind};
        use std::sync::LazyLock;

        fn wrap(e: Ss) -> keyring_core::Error {
            keyring_core::Error::PlatformFailure(Box::new(e))
        }

        /// The reply of a session bus to a call for a name that nobody owns.
        fn bus_error(name: &str) -> Ss {
            let call = zbus::Message::method_call("/org/freedesktop/secrets", "OpenSession");
            let call = call.unwrap().build(&()).unwrap();
            let reply = zbus::Message::error(&call.header(), name).unwrap();
            Ss::from(zbus::Error::from(reply.build(&"no owner").unwrap()))
        }

        #[test]
        fn only_a_missing_session_bus_or_service_falls_back() {
            // What a computer without a session bus gets: the bus socket is not there.
            let address = "unix:path=/nonexistent/triton-test/bus";
            let builder = zbus::blocking::connection::Builder::address(address).unwrap();
            let no_socket = Ss::from(builder.build().err().unwrap());
            let fdo = zbus::fdo::Error::ServiceUnknown("no .service file".into());
            for absent in [
                Ss::Unavailable,
                no_socket,
                bus_error("org.freedesktop.DBus.Error.ServiceUnknown"),
                bus_error("org.freedesktop.DBus.Error.NameHasNoOwner"),
                Ss::ZbusFdo(fdo),
            ] {
                let shown = absent.to_string();
                match not_opened(&wrap(absent)) {
                    StoreError::Unavailable(_) => {}
                    StoreError::Fatal(e) => panic!("{shown}: {e}"),
                }
            }
            let io = |kind| Arc::new(Io::from(kind));
            let refused =
                zbus::Error::Connection(io(ErrorKind::ConnectionRefused), address.parse().unwrap());
            for broken in [
                bus_error("org.freedesktop.DBus.Error.AccessDenied"),
                bus_error("org.freedesktop.DBus.Error.NoReply"),
                Ss::from(refused),
                Ss::from(zbus::Error::InputOutput(io(ErrorKind::PermissionDenied))),
                Ss::Crypto("bad session key"),
            ] {
                let shown = broken.to_string();
                match not_opened(&wrap(broken)) {
                    StoreError::Fatal(e) => {
                        assert!(e.to_string().contains("--image-key-store file"), "{e}")
                    }
                    StoreError::Unavailable(w) => panic!("{shown} fell back: {w}"),
                }
            }
        }

        #[test]
        fn the_adapter_reads_the_setup_error_behind_no_default_store() {
            static LOCKED: LazyLock<keyring_core::Result<()>> =
                LazyLock::new(|| Err(wrap(bus_error("org.freedesktop.DBus.Error.AccessDenied"))));
            static ABSENT: LazyLock<keyring_core::Result<()>> =
                LazyLock::new(|| Err(wrap(Ss::Unavailable)));
            let none: Arc<Open> = Arc::new(|_, _| Err(keyring_core::Error::NoDefaultStore));
            let broken = KeyringStore {
                status: || &LOCKED,
                ..KeyringStore::with(none.clone(), WAIT)
            };
            assert!(matches!(broken.get(A, "a"), Err(StoreError::Fatal(_))));
            let absent = KeyringStore {
                status: || &ABSENT,
                ..KeyringStore::with(none, WAIT)
            };
            assert!(matches!(
                absent.get(A, "a"),
                Err(StoreError::Unavailable(_))
            ));
        }
    }

    #[test]
    fn a_store_on_no_supported_platform_is_unavailable() {
        let e = keyring_core::Error::Invalid("platform".into(), "must be macOS".into());
        assert!(matches!(not_opened(&e), StoreError::Unavailable(_)));
        let other = keyring_core::Error::PlatformFailure("keychain broke".into());
        assert!(matches!(not_opened(&other), StoreError::Fatal(_)));
    }

    #[test]
    fn the_keyring_adapter_maps_errors() {
        // A store that never opened is unavailable.
        let none: Arc<Open> = Arc::new(|_, _| Err(keyring_core::Error::NoDefaultStore));
        let kr = KeyringStore::with(none, WAIT);
        assert!(matches!(kr.get(A, "a"), Err(StoreError::Unavailable(_))));
        assert!(matches!(
            kr.put(A, "a", &kek(1), None),
            Err(StoreError::Unavailable(_))
        ));
        // A store that opened and then fails, locked or denied, is fatal from the first call.
        let (kr, store) = mock_keyring();
        let locked = || keyring_core::Error::NoStorageAccess("locked".into());
        let platform = || keyring_core::Error::PlatformFailure("prompt dismissed".into());
        for e in [locked(), platform()] {
            fail_next(&mock_entry(&store, "a"), e);
            match kr.get(A, "a") {
                Err(StoreError::Fatal(e)) => {
                    assert!(e.to_string().contains("Unlock it"), "{e}");
                    assert!(e.to_string().contains("--image-key-store file"), "{e}");
                }
                other => panic!("{other:?}"),
            }
        }
        fail_next(&mock_entry(&store, "a"), locked());
        assert!(matches!(
            kr.put(A, "a", &kek(1), None),
            Err(StoreError::Fatal(_))
        ));
        // Ambiguous and malformed entries are fatal at any time.
        let (kr, store) = mock_keyring();
        fail_next(
            &mock_entry(&store, "b"),
            keyring_core::Error::BadEncoding(vec![1; 32]),
        );
        match kr.get(A, "b") {
            Err(StoreError::Fatal(e)) => assert!(!format!("{e:?}").contains("[1, 1"), "{e:?}"),
            other => panic!("{other:?}"),
        }
        fail_next(
            &mock_entry(&store, "b"),
            keyring_core::Error::Ambiguous(vec![]),
        );
        assert!(matches!(kr.get(A, "b"), Err(StoreError::Fatal(_))));
    }

    #[test]
    fn a_locked_keyring_never_falls_back_to_a_file() {
        let root = tempfile::tempdir().unwrap();
        let (kr, store) = mock_keyring();
        let warnings = Warnings::default();
        let w = warnings.clone();
        let warn = Box::new(move |s: &str| w.lock().unwrap().push(s.to_owned()));
        let keys = Keys::new(root.path().to_owned(), Mode::Auto, Box::new(kr), warn);
        let locked = || keyring_core::Error::NoStorageAccess("locked".into());
        fail_next(&mock_entry(&store, "default"), locked());
        assert!(keys.get(A, "default").is_err());
        fail_next(&mock_entry(&store, "default"), locked());
        let e = keys.put(A, "default", &kek(1)).unwrap_err().to_string();
        assert!(e.contains("Unlock it"), "{e}");
        assert!(!key_path(root.path(), A, "default").unwrap().exists());
        assert!(warnings.lock().unwrap().is_empty());
    }

    /// A mock keyring whose call number `slow` sleeps for `pause`, and a count of calls.
    fn slow_keyring(slow: usize, pause: Duration) -> (KeyringStore, Arc<AtomicUsize>) {
        let store = keyring_core::mock::Store::new().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let open: Arc<Open> = Arc::new(move |svc, acct| {
            if c.fetch_add(1, Ordering::SeqCst) == slow {
                std::thread::sleep(pause);
            }
            let store: Arc<keyring_core::CredentialStore> = store.clone();
            keyring_core::Entry::new_in_store(&store, svc, acct)
        });
        (KeyringStore::with(open, Duration::from_millis(100)), calls)
    }

    #[test]
    fn a_late_keyring_write_keeps_the_lock_and_never_falls_back() {
        let tmp = tempfile::tempdir().unwrap();
        let lock = tmp.path().join("state").join("image-key-store.lock");
        // The get is call 0; the put is call 1 and answers after the caller gave up.
        let (kr, calls) = slow_keyring(1, Duration::from_millis(600));
        let root = tmp.path().join("root");
        let mut keys = Keys::new(root.clone(), Mode::Auto, Box::new(kr), Box::new(|_| {}));
        keys.keyring_lock = Some(lock.clone());
        let e = keys.put(A, "default", &kek(1)).unwrap_err().to_string();
        assert!(e.contains("may or may not be saved"), "{e}");
        assert!(!e.contains("--image-key-store file"), "{e}");
        assert!(!FileStore::new(root).path(A, "default").unwrap().exists());
        let other = std::fs::OpenOptions::new().write(true).open(&lock).unwrap();
        assert!(
            other.try_lock().is_err(),
            "the pending write holds the lock"
        );
        std::thread::sleep(Duration::from_millis(1000));
        other.try_lock().unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_silent_keyring_gets_no_more_calls_in_a_list() {
        let root = tempfile::tempdir().unwrap();
        let (kr, calls) = slow_keyring(0, Duration::from_millis(500));
        let keys = Keys::new(
            root.path().into(),
            Mode::Auto,
            Box::new(kr),
            Box::new(|_| {}),
        );
        for tag in ["a", "b", "c"] {
            index::set(root.path(), A, tag, Some("keyring")).unwrap();
        }
        let entries = keys.entries(A, &["d".to_owned()].into()).unwrap();
        let why: Vec<_> = entries
            .iter()
            .map(|(t, e)| (t.as_str(), e.key.as_ref().err().unwrap().clone()))
            .collect();
        assert_eq!(why.len(), 3);
        assert!(why[0].1.contains("no answer in"), "{why:?}");
        for (_, w) in &why[1..] {
            assert!(w.contains("no answer to an earlier call"), "{why:?}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_silent_keyring_times_out() {
        let open: Arc<Open> = Arc::new(|_, _| {
            std::thread::sleep(Duration::from_secs(5));
            Err(keyring_core::Error::NoDefaultStore)
        });
        let kr = KeyringStore::with(open, Duration::from_millis(50));
        match kr.get(A, "default") {
            Err(StoreError::Fatal(e)) => assert!(e.to_string().contains("no answer"), "{e}"),
            other => panic!("{other:?}"),
        }
    }
}
