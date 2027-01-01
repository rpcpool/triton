//! Where this computer keeps image keys: the OS credential store, or with the file store
//! a 0600 file at `image-keys/<owner>/<name>.key`. `image-keys/<owner>/index.json` names
//! the keys in the credential store, because not every credential store can list its entries.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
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
/// The end of every error of the OS credential store.
const ADVICE: &str = "Unlock or start the OS credential store, or choose the file store: \
                      --image-key-store file, TRITON_IMAGE_KEY_STORE=file or \
                      image_key_store = \"file\" in the config file. It keeps the key in an \
                      unencrypted file";

/// A store entry that holds no image key. A listing shows it as unreadable.
#[derive(Debug)]
pub struct Malformed(String);

impl std::fmt::Display for Malformed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Malformed {}

/// A lock that a store call keeps until the call really ends.
pub type Hold = Option<Arc<std::fs::File>>;

/// One place that holds image keys.
pub trait KeyStore: Send + Sync {
    fn name(&self) -> &'static str;
    fn get(&self, owner: &str, tag: &str) -> anyhow::Result<Option<Kek>>;
    fn put(&self, owner: &str, tag: &str, kek: &Kek, hold: Hold) -> anyhow::Result<()>;
    fn remove(&self, owner: &str, tag: &str, hold: Hold) -> anyhow::Result<()>;
}

/// Which store a command uses.
#[derive(clap::ValueEnum, serde::Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// The OS credential store.
    #[default]
    Keyring,
    /// A file with mode 0600 that holds the key unencrypted.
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

    fn get(&self, owner: &str, tag: &str) -> anyhow::Result<Option<Kek>> {
        let path = self.path(owner, tag)?;
        match path.try_exists() {
            Ok(true) => read_key(&path)
                .map(Some)
                .map_err(|e| Malformed(format!("{e:#}")).into()),
            Ok(false) => Ok(None),
            Err(e) => Err(anyhow!(e).context(format!("check {}", path.display()))),
        }
    }

    fn remove(&self, owner: &str, tag: &str, _: Hold) -> anyhow::Result<()> {
        let path = self.path(owner, tag)?;
        std::fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
        sync_dirs(
            path.parent().context("the key has no parent directory")?,
            &[],
        )
    }

    fn put(&self, owner: &str, tag: &str, kek: &Kek, _hold: Hold) -> anyhow::Result<()> {
        let path = self.path(owner, tag)?;
        let kept = save_new(&path, kek)?;
        if kept.as_bytes() != kek.as_bytes() {
            bail!("{} already holds another image key", path.display());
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

/// The OS credential store through the `keyring` crate. The key is stored as padded base64.
pub struct KeyringStore {
    open: Arc<Open>,
    wait: Duration,
}

impl KeyringStore {
    /// Keychain on macOS, Credential Manager on Windows, Secret Service elsewhere.
    pub fn os() -> Self {
        Self::with(
            Arc::new(|s, a| keyring::Entry::new(s, a).map(|e| e.inner).map_err(setup)),
            WAIT,
        )
    }

    fn with(open: Arc<Open>, wait: Duration) -> Self {
        Self { open, wait }
    }

    /// Runs `f` on its own thread: a Secret Service can block without end on an unlock prompt.
    /// A write keeps its `Hold` until `f` ends; process exit ends the thread and frees the lock.
    fn call<T: Send + 'static>(
        &self,
        owner: &str,
        tag: &str,
        write: Option<Hold>,
        f: impl FnOnce(&keyring_core::Entry) -> keyring_core::Result<T> + Send + 'static,
    ) -> anyhow::Result<T> {
        let (write, hold) = (write.is_some(), write.flatten());
        let (open, account) = (self.open.clone(), format!("{owner}/{tag}"));
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(open(SERVICE, &account).and_then(|e| f(&e)));
            drop(hold);
        });
        let secs = self.wait.as_secs();
        match rx.recv_timeout(self.wait) {
            // Display only: the Debug form of some errors holds the stored bytes.
            Ok(r) => r.map_err(|e| anyhow!("the OS credential store failed: {e}. {ADVICE}")),
            Err(mpsc::RecvTimeoutError::Timeout) if write => Err(anyhow!(
                "the OS credential store gave no answer in {secs} seconds to the change of image \
                 key {owner}/{tag}, so the key may or may not have changed. Unlock the store and run \
                 the command again"
            )),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(anyhow!(
                "the OS credential store gave no answer in {secs} seconds. {ADVICE}"
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(anyhow!("the OS credential store call stopped"))
            }
        }
    }
}

/// `keyring` hides why the platform store did not open behind `NoDefaultStore`; this names it.
fn setup(e: keyring_core::Error) -> keyring_core::Error {
    match (e, keyring::Entry::store_status()) {
        (keyring_core::Error::NoDefaultStore, Err(why)) => {
            keyring_core::Error::NoStorageAccess(why.to_string().into())
        }
        (e, _) => e,
    }
}

impl KeyStore for KeyringStore {
    fn remove(&self, owner: &str, tag: &str, hold: Hold) -> anyhow::Result<()> {
        self.call(owner, tag, Some(hold), |entry| entry.delete_credential())
    }

    fn name(&self) -> &'static str {
        "keyring"
    }

    fn get(&self, owner: &str, tag: &str) -> anyhow::Result<Option<Kek>> {
        let text = self.call(owner, tag, None, |e| match e.get_password() {
            Ok(s) => Ok(Some(Zeroizing::new(s))),
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(e) => Err(e),
        })?;
        let Some(text) = text else { return Ok(None) };
        let bytes = Zeroizing::new(STANDARD.decode(text.as_bytes()).unwrap_or_default());
        match Kek::from_slice(&bytes) {
            Ok(kek) => Ok(Some(kek)),
            Err(_) => Err(Malformed(format!(
                "the OS credential store entry {SERVICE} {owner}/{tag} is no base64 image key of \
                 {} bytes",
                Kek::LEN
            ))
            .into()),
        }
    }

    fn put(&self, owner: &str, tag: &str, kek: &Kek, hold: Hold) -> anyhow::Result<()> {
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

/// The store of one command, chosen by [`Mode`]. Callers hold the owner lock.
pub struct Keys {
    mode: Mode,
    root: PathBuf,
    store: Box<dyn KeyStore>,
    file: FileStore,
    warn: Box<Warn>,
    /// The per-user lock file that serialises new keyring entries across configuration roots.
    keyring_lock: Option<PathBuf>,
}

impl Keys {
    /// The store for a command, with warnings on stderr.
    pub fn os(root: PathBuf, mode: Mode) -> Self {
        let warn = Box::new(|w: &str| eprintln!("warning: {w}"));
        let keys = Self::new(root, mode, Box::new(KeyringStore::os()), warn);
        Self {
            keyring_lock: keyring_lock_path(),
            ..keys
        }
    }

    /// `keyring` serves [`Mode::Keyring`]; [`Mode::File`] uses key files under `root`.
    pub fn new(root: PathBuf, mode: Mode, keyring: Box<dyn KeyStore>, warn: Box<Warn>) -> Self {
        let file = FileStore::new(root.clone());
        let store = match mode {
            Mode::Keyring => keyring,
            Mode::File => Box::new(FileStore::new(root.clone())),
        };
        Self {
            mode,
            root,
            store,
            file,
            warn,
            keyring_lock: None,
        }
    }

    // The profile lock protects the index. The account lock covers shared keyring credentials
    // across profiles, including registry publication and recovery.
    pub async fn transaction(
        &self,
        owner: &str,
    ) -> anyhow::Result<(std::fs::File, Option<std::fs::File>)> {
        anyhow::ensure!(super::write::valid_owner(owner), "invalid image key owner");
        let profile = super::lock(&self.root, owner).await?;
        let shared = if self.mode == Mode::Keyring {
            let path = self
                .keyring_lock
                .as_ref()
                .context("cannot determine the home directory for the image key lock")?
                .with_extension(format!("{owner}.transaction.lock"));
            Some(tokio::task::spawn_blocking(move || super::lock_file(&path)).await??)
        } else {
            None
        };
        Ok((profile, shared))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Prints a warning for the user.
    pub fn warn(&self, text: &str) {
        (self.warn)(text)
    }

    fn place(&self, owner: &str, tag: &str) -> anyhow::Result<Place> {
        Ok(match self.mode {
            Mode::Keyring => Place::Keyring,
            Mode::File => Place::File(self.file.path(owner, tag)?),
        })
    }

    /// The key of `owner` and `tag` in the selected store.
    pub fn get(&self, owner: &str, tag: &str) -> anyhow::Result<Option<(Kek, Place)>> {
        let kek = self.store.get(owner, tag)?;
        if self.mode == Mode::Keyring {
            let store = kek.as_ref().map(|_| self.store.name());
            index::set(&self.root, owner, tag, store)?;
        }
        let place = self.place(owner, tag)?;
        Ok(kek.map(|k| (k, place)))
    }

    /// Remove the selected key only if its fingerprint still matches the confirmed name.
    pub(super) fn remove(&self, owner: &str, label: &str, resource: &str) -> anyhow::Result<()> {
        let hold = match &self.keyring_lock {
            Some(path) if self.mode == Mode::Keyring => Some(Arc::new(super::lock_file(path)?)),
            _ => None,
        };
        let key = self
            .store
            .get(owner, label)?
            .context("the local key disappeared")?;
        if super::tag(label, &key) != resource {
            bail!("the local image key changed; keep it and check the key list");
        }
        self.store.remove(owner, label, hold.clone())?;
        if self.mode == Mode::Keyring {
            index::set(&self.root, owner, label, None)?;
        }
        Ok(())
    }

    /// Saves a new key in the selected store. A key file gets a warning.
    pub fn put(&self, owner: &str, tag: &str, kek: &Kek) -> anyhow::Result<Place> {
        if self.mode == Mode::Keyring {
            return self.keyring_create(owner, tag, kek);
        }
        let path = self.file.path(owner, tag)?;
        (self.warn)(&format!(
            "the image key is stored unencrypted at {}",
            path.display()
        ));
        self.file.put(owner, tag, kek, None)?;
        Ok(Place::File(path))
    }

    /// Gets, puts and reads back a new keyring entry under the per-user lock. The entry of
    /// another key under the same name stays, and the call fails.
    fn keyring_create(&self, owner: &str, tag: &str, kek: &Kek) -> anyhow::Result<Place> {
        let lock = match &self.keyring_lock {
            Some(path) => Some(Arc::new(super::lock_file(path)?)),
            None => None,
        };
        match self.store.get(owner, tag)? {
            Some(k) if k.as_bytes() == kek.as_bytes() => {}
            Some(_) => bail!(
                "the OS credential store already holds another image key {owner}/{tag}. Run the \
                 command again to use it"
            ),
            None => self.store.put(owner, tag, kek, lock.clone())?,
        }
        let back = self.store.get(owner, tag);
        let back = back.context("read the new image key back from the OS credential store")?;
        if back.is_none_or(|b| b.as_bytes() != kek.as_bytes()) {
            bail!(
                "the OS credential store returned another value for the new image key {owner}/{tag}"
            );
        }
        index::set(&self.root, owner, tag, Some(self.store.name()))?;
        Ok(Place::Keyring)
    }

    /// The keys of `owner` in the selected store, by name. The keyring is also asked for each
    /// name in `probe`. An unreadable key carries the reason; a failing store stops the list.
    pub fn entries(
        &self,
        owner: &str,
        probe: &BTreeSet<String>,
    ) -> anyhow::Result<Vec<(String, Entry)>> {
        let store = self.store.name();
        let mut found = Vec::new();
        if self.mode == Mode::File {
            for tag in super::local_tags(&self.root, owner)? {
                let key = match self.file.get(owner, &tag) {
                    Ok(Some(k)) => Ok(k),
                    Ok(None) => continue,
                    Err(e) => Err(format!("{e:#}")),
                };
                found.push((tag, Entry { store, key }));
            }
            return Ok(found);
        }
        let indexed: BTreeSet<String> = index::read(&self.root, owner)?
            .keys
            .into_iter()
            .filter(|(_, s)| s == store)
            .map(|(t, _)| t)
            .collect();
        for tag in indexed.union(probe) {
            let in_index = indexed.contains(tag);
            let key = match self.store.get(owner, tag) {
                Ok(Some(k)) => {
                    // A probed key goes back in the index; a failed write only warns.
                    let set = || index::set(&self.root, owner, tag, Some(store));
                    if let Err(e) = if in_index { Ok(()) } else { set() } {
                        (self.warn)(&format!(
                            "cannot record image key {tag:?} in the index ({e:#})"
                        ));
                    }
                    Ok(k)
                }
                Ok(None) if in_index => {
                    index::set(&self.root, owner, tag, None)?;
                    continue;
                }
                Ok(None) => continue,
                Err(e) if e.is::<Malformed>() => Err(format!("{e:#}")),
                Err(e) => return Err(e),
            };
            found.push((tag.clone(), Entry { store, key }));
        }
        Ok(found)
    }
}

impl Keys {
    /// [`Keys::entries`] of the selected store and of the key files.
    pub(super) fn entries_everywhere(
        &self,
        owner: &str,
        probe: &BTreeSet<String>,
    ) -> anyhow::Result<Vec<(String, Entry)>> {
        let mut found = self.entries(owner, probe)?;
        if self.mode == Mode::Keyring {
            for tag in super::local_tags(&self.root, owner)? {
                let key = self.file.get(owner, &tag).map_err(|e| format!("{e:#}"));
                if let Some(key) = key.transpose() {
                    let store = self.file.name();
                    found.push((tag, Entry { store, key }));
                }
            }
        }
        Ok(found)
    }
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
    use std::sync::atomic::Ordering;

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
        pub fail_get: Mutex<Option<anyhow::Error>>,
        /// Read back this value instead of an entry that exists.
        pub read_back: Mutex<Option<[u8; 32]>>,
        /// Fail the next read of an entry that exists.
        pub fail_read_back: Mutex<Option<anyhow::Error>>,
        /// Accounts whose entry is malformed: every read fails.
        pub malformed: Mutex<Vec<String>>,
    }

    impl KeyStore for Arc<Fake> {
        fn remove(&self, owner: &str, tag: &str, _: Hold) -> anyhow::Result<()> {
            self.keys.lock().unwrap().remove(&format!("{owner}/{tag}"));
            Ok(())
        }

        fn name(&self) -> &'static str {
            "keyring"
        }

        fn get(&self, owner: &str, tag: &str) -> anyhow::Result<Option<Kek>> {
            if self.unavailable {
                bail!("no bus");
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
                return Err(Malformed("the entry is no image key".into()).into());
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

        fn put(&self, owner: &str, tag: &str, kek: &Kek, _: Hold) -> anyhow::Result<()> {
            if self.unavailable {
                bail!("no bus");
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
        let (keys, _) = keys(root.path(), Mode::Keyring, &fake);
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
        // A keyring that fails stops the list.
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
    fn each_store_lists_only_its_own_keys() {
        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake::default());
        let (keys, _) = keys(root.path(), Mode::Keyring, &fake);
        keys.put(A, "ring", &kek(1)).unwrap();
        save_new(&key_path(root.path(), A, "file").unwrap(), &kek(2)).unwrap();
        assert_eq!(stores(&keys), [("ring".to_owned(), "keyring")]);
        let (files, _) = super::tests::keys(root.path(), Mode::File, &fake);
        assert_eq!(stores(&files), [("file".to_owned(), "file")]);
    }

    #[test]
    fn keyring_mode_never_reads_a_key_file() {
        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake::default());
        save_new(&key_path(root.path(), A, "default").unwrap(), &kek(2)).unwrap();
        let (keys, warnings) = keys(root.path(), Mode::Keyring, &fake);
        assert!(keys.get(A, "default").unwrap().is_none());
        fake.keys
            .lock()
            .unwrap()
            .insert(format!("{A}/default"), [1; 32]);
        let (k, place) = keys.get(A, "default").unwrap().unwrap();
        assert_eq!((k.as_bytes(), place), (&[1; 32], Place::Keyring));
        assert!(warnings.lock().unwrap().is_empty());
        let index = index::read(root.path(), A).unwrap();
        assert_eq!(index.keys["default"], "keyring");
    }

    #[test]
    fn a_new_key_goes_to_the_keyring_and_is_read_back() {
        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake::default());
        let (keys, warnings) = keys(root.path(), Mode::Keyring, &fake);
        assert_eq!(keys.put(A, "v2", &kek(3)).unwrap(), Place::Keyring);
        assert_eq!(fake.keys.lock().unwrap()[&format!("{A}/v2")], [3; 32]);
        assert!(!key_path(root.path(), A, "v2").unwrap().exists());
        assert!(warnings.lock().unwrap().is_empty());
        assert_eq!(stores(&keys), [("v2".to_owned(), "keyring")]);
    }

    #[test]
    fn a_failing_keyring_never_writes_a_file() {
        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake {
            unavailable: true,
            ..Fake::default()
        });
        let (keys, warnings) = keys(root.path(), Mode::Keyring, &fake);
        assert!(keys.get(A, "default").is_err());
        assert!(keys.put(A, "default", &kek(5)).is_err());
        assert!(!key_path(root.path(), A, "default").unwrap().exists());
        assert!(warnings.lock().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn file_mode_keeps_keys_in_files_and_never_asks_the_keyring() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake {
            unavailable: true,
            ..Fake::default()
        });
        index::set(root.path(), A, "default", Some("keyring")).unwrap();
        let (keys, warnings) = keys(root.path(), Mode::File, &fake);
        assert!(keys.get(A, "default").unwrap().is_none());
        assert!(
            keys.entries(A, &["default".to_owned()].into())
                .unwrap()
                .is_empty()
        );
        let path = key_path(root.path(), A, "default").unwrap();
        assert_eq!(
            keys.put(A, "default", &kek(6)).unwrap(),
            Place::File(path.clone())
        );
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!((std::fs::read(&path).unwrap(), mode), (vec![6; 32], 0o600));
        let (k, place) = keys.get(A, "default").unwrap().unwrap();
        assert_eq!((k.as_bytes(), place), (&[6; 32], Place::File(path.clone())));
        let warnings = warnings.lock().unwrap();
        let want = format!("the image key is stored unencrypted at {}", path.display());
        assert_eq!(warnings.as_slice(), [want]);
    }

    #[test]
    fn an_unknown_keyring_error_is_fatal() {
        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake::default());
        save_new(&key_path(root.path(), A, "default").unwrap(), &kek(2)).unwrap();
        *fake.fail_get.lock().unwrap() = Some(anyhow!("ambiguous"));
        let (keys, _) = keys(root.path(), Mode::Keyring, &fake);
        let e = keys.get(A, "default").err().unwrap().to_string();
        assert!(e.contains("ambiguous"), "{e}");
    }

    #[test]
    fn a_read_back_mismatch_is_fatal() {
        let root = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake::default());
        *fake.read_back.lock().unwrap() = Some([9; 32]);
        let (keys, _) = keys(root.path(), Mode::Keyring, &fake);
        assert!(keys.put(A, "default", &kek(7)).is_err());
        assert!(!key_path(root.path(), A, "default").unwrap().exists());
        // A failed read-back is fatal too.
        *fake.fail_read_back.lock().unwrap() = Some(anyhow!("locked"));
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
        let (mut one, _) = keys(&tmp.path().join("one"), Mode::Keyring, &fake);
        let (mut two, _) = keys(&tmp.path().join("two"), Mode::Keyring, &fake);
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

    #[tokio::test]
    async fn transaction_serializes_profiles_but_allows_short_store_locks() {
        let tmp = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake::default());
        let (mut one, _) = keys(&tmp.path().join("one"), Mode::Keyring, &fake);
        let (mut two, _) = keys(&tmp.path().join("two"), Mode::Keyring, &fake);
        one.keyring_lock = Some(keyring_lock_in(tmp.path()));
        two.keyring_lock = one.keyring_lock.clone();
        let held = one.transaction(A).await.unwrap();
        one.put(A, "demo", &kek(1)).unwrap();
        let waiting = two.transaction(A);
        tokio::pin!(waiting);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut waiting)
                .await
                .is_err()
        );
        drop(held);
        let _guard = waiting.await.unwrap();
        two.remove(A, "demo", &super::super::tag("demo", &kek(1)))
            .unwrap();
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
        let (keys, _) = keys(root.path(), Mode::Keyring, &fake);
        keys.put(A, "gone", &kek(1)).unwrap();
        keys.put(A, "kept", &kek(2)).unwrap();
        fake.keys.lock().unwrap().remove(&format!("{A}/gone"));
        let tags: Vec<_> = stores(&keys);
        assert_eq!(tags, [("kept".to_owned(), "keyring")]);
        let index = index::read(root.path(), A).unwrap();
        assert_eq!(index.keys.keys().collect::<Vec<_>>(), ["kept"]);
    }

    #[test]
    fn a_failing_keyring_stops_the_list() {
        let root = tempfile::tempdir().unwrap();
        index::set(root.path(), A, "remote", Some("keyring")).unwrap();
        save_new(&key_path(root.path(), A, "local").unwrap(), &kek(1)).unwrap();
        let fake = Arc::new(Fake {
            unavailable: true,
            ..Fake::default()
        });
        let (keys, _) = keys(root.path(), Mode::Keyring, &fake);
        assert!(keys.entries(A, &BTreeSet::new()).is_err());
        // The index keeps the entry for a later run.
        let index = index::read(root.path(), A).unwrap();
        assert!(index.keys.contains_key("remote"));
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
            let e = kr.get(A, tag).err().unwrap();
            assert!(
                e.is::<Malformed>() && e.to_string().contains("base64"),
                "{e}"
            );
        }
    }

    #[test]
    fn the_keyring_adapter_maps_errors() {
        let advice = "Unlock or start the OS credential store, or choose the file store: \
                      --image-key-store file, TRITON_IMAGE_KEY_STORE=file or \
                      image_key_store = \"file\" in the config file";
        // A store that never opened fails like any other.
        let none: Arc<Open> = Arc::new(|_, _| Err(keyring_core::Error::NoDefaultStore));
        let kr = KeyringStore::with(none, WAIT);
        for e in [kr.get(A, "a").err(), kr.put(A, "a", &kek(1), None).err()] {
            assert!(e.unwrap().to_string().contains(advice));
        }
        // A store that opened and then fails, locked or denied, fails from the first call.
        let (kr, store) = mock_keyring();
        let locked = || keyring_core::Error::NoStorageAccess("locked".into());
        let platform = || keyring_core::Error::PlatformFailure("prompt dismissed".into());
        for e in [locked(), platform()] {
            fail_next(&mock_entry(&store, "a"), e);
            let e = kr.get(A, "a").err().unwrap();
            assert!(
                e.to_string().contains(advice) && !e.is::<Malformed>(),
                "{e}"
            );
        }
        fail_next(&mock_entry(&store, "a"), locked());
        assert!(kr.put(A, "a", &kek(1), None).is_err());
        // Ambiguous and badly encoded entries fail too, and never show the stored bytes.
        let (kr, store) = mock_keyring();
        fail_next(
            &mock_entry(&store, "b"),
            keyring_core::Error::BadEncoding(vec![1; 32]),
        );
        let e = kr.get(A, "b").err().unwrap();
        assert!(!format!("{e:?}").contains("[1, 1"), "{e:?}");
        fail_next(
            &mock_entry(&store, "b"),
            keyring_core::Error::Ambiguous(vec![]),
        );
        assert!(kr.get(A, "b").is_err());
    }

    #[test]
    fn the_os_store_names_why_it_did_not_open() {
        let Err(why) = keyring::Entry::store_status() else {
            return; // This computer has a working credential store.
        };
        let e = KeyringStore::os()
            .get(A, "default")
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains(&why.to_string()), "{e}");
        assert!(e.contains("image_key_store = \"file\" in the config file"));
    }

    #[test]
    fn a_locked_keyring_never_falls_back_to_a_file() {
        let root = tempfile::tempdir().unwrap();
        let (kr, store) = mock_keyring();
        let warnings = Warnings::default();
        let w = warnings.clone();
        let warn = Box::new(move |s: &str| w.lock().unwrap().push(s.to_owned()));
        let keys = Keys::new(root.path().to_owned(), Mode::Keyring, Box::new(kr), warn);
        let locked = || keyring_core::Error::NoStorageAccess("locked".into());
        fail_next(&mock_entry(&store, "default"), locked());
        assert!(keys.get(A, "default").is_err());
        fail_next(&mock_entry(&store, "default"), locked());
        let e = keys.put(A, "default", &kek(1)).unwrap_err().to_string();
        assert!(e.contains("Unlock or start"), "{e}");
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
        let mut keys = Keys::new(root.clone(), Mode::Keyring, Box::new(kr), Box::new(|_| {}));
        keys.keyring_lock = Some(lock.clone());
        let e = keys.put(A, "default", &kek(1)).unwrap_err().to_string();
        assert!(e.contains("may or may not have changed"), "{e}");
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
    fn a_silent_keyring_stops_the_list_after_one_call() {
        let root = tempfile::tempdir().unwrap();
        let (kr, calls) = slow_keyring(0, Duration::from_millis(500));
        let keys = Keys::new(
            root.path().into(),
            Mode::Keyring,
            Box::new(kr),
            Box::new(|_| {}),
        );
        for tag in ["a", "b", "c"] {
            index::set(root.path(), A, tag, Some("keyring")).unwrap();
        }
        let e = keys.entries(A, &["d".to_owned()].into()).err().unwrap();
        assert!(e.to_string().contains("no answer in"), "{e}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_silent_keyring_times_out() {
        let open: Arc<Open> = Arc::new(|_, _| {
            std::thread::sleep(Duration::from_secs(5));
            Err(keyring_core::Error::NoDefaultStore)
        });
        let kr = KeyringStore::with(open, Duration::from_millis(50));
        let e = kr.get(A, "default").err().unwrap().to_string();
        assert!(
            e.contains("no answer") && e.contains("--image-key-store file"),
            "{e}"
        );
    }

    /// Needs an unlocked login keychain, which CI has.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_macos_keychain_keeps_a_key() {
        let (store, tag) = (KeyringStore::os(), format!("test-{}", std::process::id()));
        assert!(store.get(A, &tag).unwrap().is_none());
        let kek = kek(7);
        store.put(A, &tag, &kek, None).unwrap();
        let back = store.get(A, &tag);
        store
            .call(A, &tag, None, |e| e.delete_credential())
            .unwrap();
        assert_eq!(back.unwrap().unwrap().as_bytes(), kek.as_bytes());
        assert!(store.get(A, &tag).unwrap().is_none());
    }
}
