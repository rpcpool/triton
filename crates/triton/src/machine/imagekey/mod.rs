//! The image key: a 32-byte key that wraps the layer keys of the images you push. This computer
//! keeps it in a [`store`] under a short name, and the KBS keeps it for attested machines at
//! `kbs:///<owner>/image-key/<name>.<fingerprint>`. The KBS gives its copy to machines only. A
//! protected key has the type `_image-key.<group>`, and the local name `_image-key.<group>/<name>`.

mod store;

pub(super) use store::{create_dirs, sync_dirs};

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, bail, ensure};
use triton_approval::GroupId;
use triton_machine_image::encrypt::{Kek, KeyId};
use zeroize::Zeroizing;

use crate::kbs::verify::TrustArgs;
use crate::kbs::write::{self, Kind, Resource, Writer};
use crate::key::group::Groups;
use crate::key::ring::Ring;
use crate::machine::api::Client;
pub use store::{Keys, Malformed, Mode, Place};

/// The key name that a push uses without `--image-key`.
pub const DEFAULT_TAG: &str = "default";
/// The longest key name: the KBS name adds `.` and 16 fingerprint characters, 63 in all.
const MAX_LABEL: usize = 46;
/// The pauses before the second and the third upload of a key the KBS did not confirm.
#[cfg(not(test))]
const PAUSES: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(3)];
#[cfg(test)]
const PAUSES: [Duration; 2] = [Duration::from_millis(10), Duration::from_millis(10)];

#[derive(clap::Args, Debug, Clone)]
pub struct KeyArgs {
    /// The name of the image key: 1 to 46 characters of [a-z0-9._-], starting with [a-z0-9].
    /// A new name creates a new key. Images pushed with another key keep that key.
    #[arg(
        long = "image-key",
        env = "TRITON_IMAGE_KEY",
        value_name = "NAME",
        default_value = DEFAULT_TAG,
        verbatim_doc_comment
    )]
    pub image_key: String,
    /// Use the image key in this file: exactly 32 raw bytes, mode 0600. For CI, or a computer
    /// with no copy. The key is also saved in the selected image key store. Make one file for
    /// pushes without --protect, and one for each key group.
    #[arg(
        long = "image-key-file",
        env = "TRITON_IMAGE_KEY_FILE",
        value_name = "PATH",
        verbatim_doc_comment
    )]
    pub image_key_file: Option<PathBuf>,
    #[command(flatten)]
    pub scope: ScopeArgs,
    #[command(flatten)]
    pub store: StoreArgs,
    #[command(flatten)]
    pub trust: TrustArgs,
}

#[derive(clap::Args, Debug, Clone, Default)]
pub struct ScopeArgs {
    /// Use the image key that your key group protects. Only a machine that you approve with your
    /// hardware key gets it. It is another key than the one without --protect.
    #[arg(long, verbatim_doc_comment)]
    pub protect: bool,
    /// The ID of the key group. Needed on a computer without your keys, such as CI, and with
    /// several groups. `triton key group ls` shows it.
    #[arg(long, value_name = "ID", requires = "protect", verbatim_doc_comment)]
    pub group: Option<GroupId>,
}

impl ScopeArgs {
    /// The local name of the key `label` in this scope. With `start`, the group gets its member
    /// record when it has none: the KBS takes no protected image key before that.
    pub(super) async fn local_name(
        &self,
        s: &crate::secret::Session,
        label: &str,
        start: bool,
    ) -> anyhow::Result<String> {
        check_label(label)?;
        if !self.protect {
            return Ok(label.to_owned());
        }
        s.require_protection()?;
        let ring = Ring::open()?;
        let groups = Groups::read(s, &ring).await?;
        let group = match &self.group {
            Some(id) if groups.unknown.contains(id) => {
                return Ok(local_name(&Kind::ProtectedImageKey(id.clone()), label));
            }
            Some(id) => groups.get(id)?,
            None => {
                ensure!(
                    !ring.entries.is_empty(),
                    "this computer has no keys, so --protect needs --group <ID>"
                );
                ensure!(
                    groups.unknown.is_empty(),
                    "the account has key groups that this computer does not have the keys of, so \
                     --protect needs --group <ID>. `triton key group ls` shows them"
                );
                groups.choose(&ring, &[], &[])?
            }
        };
        if start && !group.started {
            group.warn_single();
            group.start(s).await?;
        }
        Ok(local_name(&Kind::ProtectedImageKey(group.id), label))
    }
}

/// Splits a local name into the KBS type of its scope and the label.
pub(super) fn scope_of(local: &str) -> (Kind, &str) {
    if let Some((kind, label)) = local.split_once('/')
        && let Ok(kind @ Kind::ProtectedImageKey(_)) = kind.parse()
    {
        return (kind, label);
    }
    (Kind::ImageKey, local)
}

/// The local name for `label` in the scope of `kind`.
fn local_name(kind: &Kind, label: &str) -> String {
    match kind.group() {
        Some(_) => format!("{kind}/{label}"),
        None => label.to_owned(),
    }
}

#[derive(clap::Args, Debug, Clone)]
pub struct StoreArgs {
    /// Where this computer keeps image keys: keyring is the OS credential store, and file is an
    /// unencrypted file with mode 0600. A computer without a credential store needs file.
    /// Without it: `image_key_store` in the config file, then keyring.
    #[arg(
        long = "image-key-store",
        env = "TRITON_IMAGE_KEY_STORE",
        value_name = "STORE",
        value_enum,
        verbatim_doc_comment
    )]
    pub image_key_store: Option<Mode>,
}

impl StoreArgs {
    /// The store: the flag, then `TRITON_IMAGE_KEY_STORE`, then the config file, then keyring.
    pub fn mode(&self) -> anyhow::Result<Mode> {
        if let Some(mode) = self.image_key_store {
            return Ok(mode);
        }
        let path = crate::machine::config::path()?;
        Ok(self.mode_with(&crate::machine::config::load(&path)?))
    }

    pub(crate) fn mode_with(&self, file: &crate::machine::config::File) -> Mode {
        self.image_key_store
            .or(file.image_key_store)
            .unwrap_or_default()
    }
}

/// The key that a push encrypts with, and the KBS resource that holds it.
pub struct ImageKey {
    pub kek: Kek,
    pub id: KeyId,
    pub series: String,
    writer: Writer,
    owner: String,
    label: String,
    keys: Keys,
    // Hold the same lock as key removal until the push has verified publication.
    _lock: (std::fs::File, Option<std::fs::File>),
}

/// What key resolution did besides returning the key.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The KBS already listed the key. Nothing was written.
    Present,
    /// The key was stored in the KBS. A key file was also saved here, if any.
    Stored(Option<Place>),
    /// The KBS listed the key from the key file, and this computer saved it here.
    Saved(Place),
    /// A new key was saved on this computer and stored in the KBS.
    Created(Place),
}

/// `$XDG_CONFIG_HOME/triton/image-keys`, or `~/.config/triton/image-keys`.
pub fn root() -> anyhow::Result<PathBuf> {
    let config = super::config::path()?;
    Ok(config
        .parent()
        .context("the config path has no folder")?
        .join("image-keys"))
}

/// The local key file of `owner` and the key name `label` under `root`.
pub fn key_path(root: &Path, owner: &str, label: &str) -> anyhow::Result<PathBuf> {
    ensure!(
        write::valid_owner(owner),
        "owner {owner:?} is not a valid account ID"
    );
    let (kind, label) = scope_of(label);
    check_label(label)?;
    let mut dir = root.join(owner);
    if kind.group().is_some() {
        dir.push(kind.to_string());
    }
    Ok(dir.join(format!("{label}.key")))
}

/// Key names: 1 to 46 characters of `[a-z0-9._-]`, starting with `[a-z0-9]`.
fn valid_label(label: &str) -> bool {
    label.len() <= MAX_LABEL && write::valid_name(label)
}

fn check_label(label: &str) -> anyhow::Result<()> {
    ensure!(
        valid_label(label),
        "the image key name {label:?} must be 1 to {MAX_LABEL} characters of [a-z0-9._-] and \
         start with a letter or a digit"
    );
    Ok(())
}

/// Reads a key file: exactly 32 bytes, and on Unix no access for group or others.
pub fn read_key(path: &Path) -> anyhow::Result<Kek> {
    let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    check_private(&file, path)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(Kek::LEN + 1));
    file.take(Kek::LEN as u64 + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        buf.len() == Kek::LEN,
        "{} must hold exactly {} raw bytes",
        path.display(),
        Kek::LEN
    );
    Ok(Kek::from_slice(&buf)?)
}

#[cfg(unix)]
fn check_private(file: &std::fs::File, path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "{} is not a regular file", path.display());
    if meta.permissions().mode() & 0o077 != 0 {
        bail!(
            "{} holds an image key and must not be readable by others; run chmod 600 on it",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private(file: &std::fs::File, path: &Path) -> anyhow::Result<()> {
    ensure!(
        file.metadata()?.is_file(),
        "{} is not a regular file",
        path.display()
    );
    Ok(())
}

/// Takes the lock that serialises key resolution for `owner` on this computer.
pub(super) async fn lock(root: &Path, owner: &str) -> anyhow::Result<std::fs::File> {
    let dir = root.join(owner);
    store::create_synced_dirs(&dir)?;
    let path = dir.join(".lock");
    tokio::task::spawn_blocking(move || lock_file(&path)).await?
}

/// Creates the lock file `path` with mode 0600 in 0700 folders, and waits for its lock.
fn lock_file(path: &Path) -> anyhow::Result<std::fs::File> {
    let dir = path.parent().context("the lock path has no folder")?;
    store::create_synced_dirs(dir)?;
    let mut open = std::fs::OpenOptions::new();
    open.create(true).write(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    let file = open
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    file.lock()
        .with_context(|| format!("lock {}", path.display()))?;
    Ok(file)
}

/// The domain prefix of [`fingerprint`].
const FINGERPRINT_DOMAIN: &[u8] = b"triton image key fingerprint v1";
/// The length of [`fingerprint`] in hex characters.
const FINGERPRINT_LEN: usize = 16;

/// The first 16 hex characters of SHA-384 over the domain and the key.
pub fn fingerprint(kek: &Kek) -> String {
    use sha2::{Digest as _, Sha384};
    let digest = Sha384::new()
        .chain_update(FINGERPRINT_DOMAIN)
        .chain_update(kek.as_bytes())
        .finalize();
    hex::encode(&digest[..FINGERPRINT_LEN / 2])
}

/// The KBS name of the key: `<label>.<fingerprint>`.
pub fn tag(label: &str, kek: &Kek) -> String {
    format!("{}.{}", scope_of(label).1, fingerprint(kek))
}

/// The key ID that encrypted layers name: `kbs:///<owner>/image-key/<label>.<fingerprint>`.
pub fn key_id(owner: &str, label: &str, kek: &Kek) -> anyhow::Result<KeyId> {
    let (kind, name) = scope_of(label);
    check_label(name)?;
    Ok(KeyId::new(owner, &kind.to_string(), &tag(label, kek))?)
}

/// Splits a KBS name into the key name and the fingerprint. None for other names.
pub(super) fn parse_tag(tag: &str) -> Option<(&str, &str)> {
    let (label, fp) = tag.rsplit_once('.')?;
    let hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
    let fp_ok = fp.len() == FINGERPRINT_LEN && fp.bytes().all(hex);
    (fp_ok && valid_label(label)).then_some((label, fp))
}

/// The names of the type `kind` that the KBS lists for `owner`.
async fn listed(
    writer: &Writer,
    ticket: &str,
    owner: &str,
    kind: &Kind,
) -> anyhow::Result<BTreeSet<String>> {
    Ok(tags(&writer.list(ticket, owner).await?, kind))
}

fn tags(all: &[Resource], kind: &Kind) -> BTreeSet<String> {
    let kind = kind.to_string();
    let names = all.iter().filter(|r| r.kind == kind);
    names.map(|r| r.tag.clone()).collect()
}

/// The image keys of every scope in `all`, as their type and name.
fn image_keys(all: &[Resource]) -> Vec<(Kind, &str)> {
    let keys = all
        .iter()
        .filter_map(|r| Some((r.kind.parse().ok()?, r.tag.as_str())));
    keys.filter(|(kind, _): &(Kind, _)| kind.is_image_key())
        .collect()
}

/// Stops a key that another scope uses, in the KBS or on this computer. A key that is also
/// stored without protection is not protected.
fn check_one_scope(
    keys: &Keys,
    owner: &str,
    local: &str,
    kek: &Kek,
    all: &[Resource],
) -> anyhow::Result<()> {
    let remote = image_keys(all);
    let named =
        |(kind, tag): &(Kind, &str)| parse_tag(tag).map(|(label, _)| local_name(kind, label));
    let probe = remote.iter().filter_map(named).collect();
    let here = keys.entries_everywhere(owner, &probe)?;
    let here = here.into_iter().filter_map(|(name, entry)| {
        let same = entry.key.is_ok_and(|k| k.as_bytes() == kek.as_bytes());
        same.then(|| scope_of(&name).0)
    });
    // The file store never asks the keyring, so the index stands for the keys in it.
    let ours = fingerprint(kek);
    let indexed = keys.indexed(owner)?;
    let unknown = |(name, fp): &&(String, Option<String>)| {
        fp.is_none() && scope_of(name).0 != scope_of(local).0
    };
    if keys.is_file()
        && let Some((name, _)) = indexed.iter().find(unknown)
    {
        bail!(
            "cannot check whether this key is the same as {name:?} in the OS credential store. Run \
             `triton machine image key ls --image-key-store keyring` once, then try again"
        );
    }
    let indexed = indexed.into_iter();
    let indexed = indexed.filter_map(|(name, fp)| (fp? == ours).then(|| scope_of(&name).0));
    one_scope(local, here.chain(indexed))?;
    check_remote_scopes(local, kek, all)
}

/// Stops a key that the KBS lists in another scope.
fn check_remote_scopes(local: &str, kek: &Kek, all: &[Resource]) -> anyhow::Result<()> {
    let ours = fingerprint(kek);
    let there = image_keys(all)
        .into_iter()
        .filter(|(_, tag)| parse_tag(tag).is_some_and(|(_, fp)| fp == ours));
    one_scope(local, there.map(|(kind, _)| kind))
}

fn one_scope(local: &str, mut used: impl Iterator<Item = Kind>) -> anyhow::Result<()> {
    let (kind, _) = scope_of(local);
    if let Some(other) = used.find(|other| *other != kind) {
        let used = match other.group() {
            None => "without protection".to_owned(),
            Some(group) => format!("with the protection of key group {group}"),
        };
        bail!("this key is already used {used}. Use another --image-key name or a new key file");
    }
    Ok(())
}

/// The two ways forward when this computer has no copy of the key `label`.
fn ways_out(label: &str) -> String {
    let (kind, label) = scope_of(label);
    let name = match label {
        DEFAULT_TAG => String::new(),
        l => format!("--image-key {l} "),
    };
    let scope = match kind.group() {
        Some(group) => format!("--protect --group {group} "),
        None => String::new(),
    };
    format!(
        "Run one of these:\n  \
         triton machine image push {scope}{name}--image-key-file <file-with-the-key> <image>\n  \
         triton machine image push {scope}--image-key <new-name> <image>"
    )
}

/// Saves a stored `--image-key-file` key in the selected store when that store has no copy. It
/// never replaces a local key, so another local key only gets a warning.
fn save_file_key(
    keys: &Keys,
    owner: &str,
    label: &str,
    kek: &Kek,
) -> anyhow::Result<Option<Place>> {
    let later = "Later pushes with this name need --image-key-file again, or use a new name";
    match keys.get(owner, label) {
        Ok(None) => keys.put(owner, label, kek).map(Some),
        Ok(Some((k, _))) if k.as_bytes() == kek.as_bytes() => Ok(None),
        Ok(Some((_, place))) => {
            keys.warn(&format!(
                "this computer holds a different image key under the name {label:?} {place}. \
                 {later}"
            ));
            Ok(None)
        }
        Err(e) if !e.is::<Malformed>() => Err(e),
        Err(e) => {
            keys.warn(&format!(
                "this computer holds an image key under the name {label:?} that the CLI cannot \
                 read ({e:#}). {later}"
            ));
            Ok(None)
        }
    }
}

/// The only PUT of an image key. The name comes from the key's own fingerprint, so a PUT never
/// replaces another key. Callers skip it when the KBS lists that name.
async fn upload(
    writer: &Writer,
    ticket: &str,
    owner: &str,
    label: &str,
    kek: &Kek,
) -> anyhow::Result<()> {
    let name = tag(label, kek);
    let (kind, _) = scope_of(label);
    let mut pauses = PAUSES.iter();
    // Set once a try may have stored the key; a later answer never clears it.
    let mut unsure = false;
    let failed = loop {
        let value = kek.as_bytes().to_vec();
        let e = match writer.put(ticket, owner, kind.clone(), &name, value).await {
            Ok(()) => return Ok(()),
            Err(e) => e,
        };
        let busy = e.is::<write::Busy>();
        let unknown = e.is::<write::Unconfirmed>() || e.is::<write::UnknownOutcome>();
        unsure |= unknown;
        if !busy && !unknown {
            break Some(e);
        }
        match pauses.next() {
            Some(pause) => tokio::time::sleep(*pause).await,
            None if unsure => break None,
            None => bail!("the KBS is busy and did not store the key; run the push again"),
        }
    };
    let failed = match (failed, unsure) {
        (Some(e), false) => return Err(e),
        (f, _) => f,
    };
    // One list settles an unknown outcome when the KBS already holds the name.
    if listed(writer, ticket, owner, &kind)
        .await
        .is_ok_and(|n| n.contains(&name))
    {
        return Ok(());
    }
    let unknown = "the KBS did not confirm that it stored the key, and it may still store it; run \
                   the push again";
    match failed {
        Some(e) => Err(e.context(unknown)),
        None => bail!("{unknown}"),
    }
}

/// Finds or creates the key named `label` and makes sure the KBS holds it under the name that
/// ends in its fingerprint. `file` replaces the local key store.
async fn ensure_locked(
    keys: &Keys,
    writer: &Writer,
    ticket: &str,
    owner: &str,
    label: &str,
    file: Option<&Path>,
) -> anyhow::Result<(Kek, KeyId, Outcome)> {
    let (kind, name) = scope_of(label);
    check_label(name)?;
    let in_hand = match file {
        Some(f) => Some(read_key(f)?),
        None => keys.get(owner, label)?.map(|(kek, _)| kek),
    };
    let all = writer.list(ticket, owner).await?;
    if let Some(kek) = &in_hand {
        check_one_scope(keys, owner, label, kek, &all)?;
    }
    let names = tags(&all, &kind);
    let same_label = names
        .iter()
        .any(|n| parse_tag(n).is_some_and(|(l, _)| l == name));
    let Some(kek) = in_hand else {
        if same_label {
            bail!(
                "the KBS holds image key {label:?} and this computer has no copy. {}",
                ways_out(label)
            );
        }
        // The local copy comes first, so a failed upload is retried with the same key.
        let kek = Kek::generate()?;
        let place = keys.put(owner, label, &kek)?;
        upload(writer, ticket, owner, label, &kek)
            .await
            .with_context(|| {
                format!("store the new image key in the KBS. The key is saved {place}")
            })?;
        let id = key_id(owner, label, &kek)?;
        return Ok((kek, id, Outcome::Created(place)));
    };
    let id = key_id(owner, label, &kek)?;
    let ours = tag(label, &kek);
    let missing = !names.contains(&ours);
    if missing {
        if same_label {
            let source = match file {
                Some(f) => format!("the key in {}", f.display()),
                None => "this computer's key".to_owned(),
            };
            keys.warn(&format!(
                "another key named {label:?} already exists in the KBS (created on another \
                 computer); this push uses {source}; images pushed with either key keep working"
            ));
        }
        upload(writer, ticket, owner, label, &kek)
            .await
            .context("store the image key in the KBS")?;
    }
    let saved = match file {
        Some(_) => save_file_key(keys, owner, label, &kek)?,
        None => None,
    };
    let outcome = match (missing, saved) {
        (true, saved) => Outcome::Stored(saved),
        (false, Some(place)) => Outcome::Saved(place),
        (false, None) => Outcome::Present,
    };
    Ok((kek, id, outcome))
}

/// Opens a verified KBS session and resolves the key that a push encrypts with.
pub async fn resolve(client: &Client, args: &KeyArgs) -> anyhow::Result<ImageKey> {
    check_label(&args.image_key)?;
    let s = crate::secret::Session::open(client, &args.trust).await?;
    let keys = Keys::os(root()?, args.store.mode()?);
    let label = args.scope.local_name(&s, &args.image_key, true).await?;
    resolve_in(client, keys, s, &label, args.image_key_file.as_deref()).await
}

// A push can hold the transaction through an upload that outlasts the initial ticket.
pub(super) async fn begin_transaction(
    client: &Client,
    keys: &Keys,
    session: &mut crate::secret::Session,
) -> anyhow::Result<(std::fs::File, Option<std::fs::File>)> {
    let guard = keys.transaction(&session.owner).await?;
    session.ticket = fresh_ticket(client, &session.series, &session.writer).await?;
    Ok(guard)
}

async fn resolve_in(
    client: &Client,
    keys: Keys,
    mut s: crate::secret::Session,
    label: &str,
    file: Option<&Path>,
) -> anyhow::Result<ImageKey> {
    let guard = begin_transaction(client, &keys, &mut s).await?;
    let (kek, id, outcome) =
        ensure_locked(&keys, &s.writer, &s.ticket, &s.owner, label, file).await?;
    match outcome {
        Outcome::Present => {}
        Outcome::Stored(None) => eprintln!("stored image key {id} in KBS series {}", s.series),
        Outcome::Stored(Some(place)) => eprintln!(
            "stored image key {id} in KBS series {} and saved it {place}",
            s.series
        ),
        Outcome::Saved(place) => eprintln!("saved image key {id} {place}"),
        Outcome::Created(place) => eprintln!(
            "created image key {id}, saved it {place} and stored it in KBS series {}. Later \
             pushes use the saved key. Keep it: the KBS gives its copy to machines only",
            s.series
        ),
    }
    Ok(ImageKey {
        kek,
        id,
        series: s.series,
        writer: s.writer,
        owner: s.owner,
        label: label.to_owned(),
        keys,
        _lock: guard,
    })
}

async fn restore_if_missing(
    writer: &Writer,
    ticket: &str,
    owner: &str,
    label: &str,
    kek: &Kek,
) -> anyhow::Result<()> {
    let all = writer.list(ticket, owner).await?;
    check_remote_scopes(label, kek, &all)?;
    if !tags(&all, &scope_of(label).0).contains(&tag(label, kek)) {
        upload(writer, ticket, owner, label, kek).await?;
    }
    Ok(())
}

pub(super) async fn fresh_ticket(
    client: &Client,
    series: &str,
    writer: &Writer,
) -> anyhow::Result<Zeroizing<String>> {
    let ticket = client.kbs_ticket(series).await?;
    write::check_ticket(&ticket.ticket, writer.audience())?;
    Ok(ticket.ticket.into())
}

impl ImageKey {
    /// A long push may outlive the first ticket. Keep the original verified KBS identity.
    pub(super) async fn after_push(&self, client: &Client) -> anyhow::Result<()> {
        let ticket = fresh_ticket(client, &self.series, &self.writer).await?;
        self.restore(&ticket).await
    }

    async fn restore(&self, ticket: &str) -> anyhow::Result<()> {
        // A deletion on another computer can run during upload. Keep a different local key intact.
        let local = save_file_key(&self.keys, &self.owner, &self.label, &self.kek);
        restore_if_missing(&self.writer, ticket, &self.owner, &self.label, &self.kek).await?;
        local.context("check the local image key")?;
        Ok(())
    }
}

/// One image key: its name, its fingerprint, and whether this computer and the KBS hold it.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct Listed {
    /// The key name, or the whole KBS name of an image-key resource that has no fingerprint. A
    /// protected key has the type and the group in front: `_image-key.<group>/<name>`.
    pub name: String,
    /// None for a local key that the CLI cannot read, and for a KBS name without one.
    pub fingerprint: Option<String>,
    /// The KBS resource of the key. None for a local key that the CLI cannot read.
    pub id: Option<String>,
    pub local: bool,
    /// The store of the local copy: `keyring` or `file`.
    pub store: Option<&'static str>,
    pub kbs: bool,
}

/// One row per local key and per image-key name in the KBS, joined on name and fingerprint.
pub async fn list(
    keys: &Keys,
    writer: &Writer,
    ticket: &str,
    owner: &str,
) -> anyhow::Result<Vec<Listed>> {
    // The lock comes first, so no local push runs between the two snapshots.
    let _lock = lock(keys.root(), owner).await?;
    let all = writer.list(ticket, owner).await?;
    let remote = image_keys(&all);
    let mut rows: BTreeMap<(String, Option<String>), Listed> = BTreeMap::new();
    // Keyring entries outlive the index and other configuration roots, so KBS names are probed.
    let probe = remote
        .iter()
        .filter_map(|(kind, t)| Some(local_name(kind, parse_tag(t)?.0)));
    for (label, entry) in keys.entries(owner, &probe.collect())? {
        let store = entry.store;
        let fp = match &entry.key {
            Ok(kek) => Some(fingerprint(kek)),
            Err(why) => {
                keys.warn(&format!("cannot read image key {label:?} ({why})"));
                None
            }
        };
        let (kind, name) = scope_of(&label);
        let id = fp
            .as_ref()
            .map(|f| write::uri(owner, &kind, &format!("{name}.{f}")));
        let row = Listed {
            name: label.clone(),
            fingerprint: fp.clone(),
            id,
            local: true,
            store: Some(store),
            kbs: false,
        };
        rows.insert((label, fp), row);
    }
    for (kind, tag) in remote {
        let (name, fp) = match parse_tag(tag) {
            Some((l, f)) => (local_name(&kind, l), Some(f.to_owned())),
            None => (local_name(&kind, tag), None),
        };
        let row = rows.entry((name.clone(), fp.clone())).or_insert(Listed {
            name,
            fingerprint: fp,
            id: Some(write::uri(owner, &kind, tag)),
            local: false,
            store: None,
            kbs: false,
        });
        row.kbs = true;
    }
    Ok(rows.into_values().collect())
}

fn local_tags(root: &Path, owner: &str) -> anyhow::Result<BTreeSet<String>> {
    ensure!(
        write::valid_owner(owner),
        "owner {owner:?} is not a valid account ID"
    );
    let dir = root.join(owner);
    let names = |dir: &Path| -> anyhow::Result<Vec<String>> {
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e).with_context(|| format!("read {}", dir.display())),
        };
        let names = entries.map(|e| Ok(e?.file_name().to_string_lossy().into_owned()));
        names.collect()
    };
    let label = |name: &str| {
        let label = name.strip_suffix(".key").filter(|l| valid_label(l));
        label.map(str::to_owned)
    };
    let mut tags = BTreeSet::new();
    for name in names(&dir)? {
        tags.extend(label(&name));
        if let Ok(kind @ Kind::ProtectedImageKey(_)) = name.parse() {
            let inside = names(&dir.join(&name))?;
            let inside = inside.iter().filter_map(|n| label(n));
            tags.extend(inside.map(|l| local_name(&kind, &l)));
        }
    }
    Ok(tags)
}

#[derive(clap::Args)]
pub struct ListArgs {
    #[command(flatten)]
    pub store: StoreArgs,
    #[command(flatten)]
    pub trust: TrustArgs,
}

/// `triton machine image key list`.
pub async fn run_list(client: &Client, args: &ListArgs) -> anyhow::Result<(String, Vec<Listed>)> {
    let s = crate::secret::Session::open(client, &args.trust).await?;
    let keys = Keys::os(root()?, args.store.mode()?);
    let keys = list(&keys, &s.writer, &s.ticket, &s.owner).await?;
    Ok((s.series, keys))
}

pub(super) struct Deletion {
    /// The local name.
    label: String,
    kind: Kind,
    pub resource: String,
    pub remote: bool,
    pub local: bool,
}

/// Match the label in both stores under the account lock held by the caller.
pub(super) async fn deletion(
    keys: &Keys,
    session: &crate::secret::Session,
    label: &str,
    fingerprint: Option<&str>,
    legacy: bool,
) -> anyhow::Result<Deletion> {
    let (local_name, (kind, label)) = (label, scope_of(label));
    ensure!(write::valid_name(label), "invalid image key label");
    let remote = listed(&session.writer, &session.ticket, &session.owner, &kind).await?;
    let local = if !legacy && valid_label(label) {
        keys.get(&session.owner, local_name)?
            .map(|(key, _)| tag(local_name, &key))
    } else {
        None
    };
    let mut names: BTreeSet<_> = remote
        .iter()
        .filter(|name| parse_tag(name).map_or(name.as_str() == label, |(l, _)| l == label))
        .cloned()
        .collect();
    names.extend(local.iter().cloned());
    if legacy {
        names.retain(|name| parse_tag(name).is_none());
    }
    if let Some(fp) = fingerprint {
        names.retain(|name| parse_tag(name) == Some((label, fp)));
    }
    ensure!(!names.is_empty(), "no matching image key in this account");
    ensure!(
        names.len() == 1,
        "several image keys share this name; select one with --fingerprint or --legacy"
    );
    let resource = names.pop_first().unwrap();
    Ok(Deletion {
        label: local_name.to_owned(),
        kind,
        local: local.as_ref() == Some(&resource),
        remote: remote.contains(&resource),
        resource,
    })
}

impl Deletion {
    /// `<type>/<name>` in the KBS.
    pub(super) fn path(&self) -> String {
        format!("{}/{}", self.kind, self.resource)
    }

    pub(super) async fn delete(
        &self,
        keys: &Keys,
        session: &crate::secret::Session,
        recheck: impl Future<Output = anyhow::Result<()>>,
    ) -> anyhow::Result<()> {
        let backup = if self.local && self.remote {
            let (key, _) = keys
                .get(&session.owner, &self.label)?
                .context("the local image key disappeared")?;
            ensure!(
                tag(&self.label, &key) == self.resource,
                "the local image key changed"
            );
            Some(key)
        } else {
            None
        };
        if self.remote {
            session
                .writer
                .delete(
                    &session.ticket,
                    &session.owner,
                    self.kind.clone(),
                    &self.resource,
                )
                .await?;
            // A push can publish after our preflight. Recheck before discarding the last local copy.
            if let Err(changed) = recheck.await {
                let Some(key) = backup else {
                    return Err(changed.context("KBS deletion completed without a local copy. Recheck image usage and restore the key from a computer that holds it"));
                };
                restore_if_missing(&session.writer, &session.ticket, &session.owner, &self.label, &key)
                    .await
                    .context("could not confirm recovery of the KBS image key. Keep the local copy and push with it again")?;
                return Err(
                    changed.context("kept the local image key and ensured the KBS has a copy")
                );
            }
        }
        if self.local {
            keys.remove(&session.owner, &self.label, &self.resource)
                .context("remove the local key after checking the KBS; run image key ls to verify both copies")?;
        }
        Ok(())
    }
}

/// The table that `key list` prints. It never shows a key.
pub fn render(keys: &[Listed]) -> String {
    let width = keys.iter().map(|k| k.name.len()).max().unwrap_or(0).max(4);
    let mut out = format!(
        "{:<width$}  {:<16}  {:<7}  KBS\n",
        "NAME", "FINGERPRINT", "LOCAL"
    );
    for k in keys {
        let fp = k.fingerprint.as_deref().unwrap_or("-");
        let kbs = if k.kbs { "yes" } else { "no" };
        let line = format!(
            "{:<width$}  {fp:<16}  {:<7}  {kbs}",
            k.name,
            k.store.unwrap_or("-")
        );
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kbs::write::double;
    use std::io::Write as _;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use store::save_new;
    use store::tests::{A, Fake};

    async fn ensure(
        keys: &Keys,
        writer: &Writer,
        ticket: &str,
        owner: &str,
        label: &str,
        file: Option<&Path>,
    ) -> anyhow::Result<(Kek, KeyId, Outcome)> {
        let _guard = lock(keys.root(), owner).await?;
        ensure_locked(keys, writer, ticket, owner, label, file).await
    }

    /// The file store only, so no test reaches the OS credential store.
    fn files(root: &Path) -> Keys {
        store::tests::keys(root, Mode::File, &Arc::new(Fake::default())).0
    }

    fn kek(b: u8) -> Kek {
        Kek::from_slice(&[b; 32]).unwrap()
    }

    /// The writer double: a PUT stores or replaces, the list holds names, and 502s on demand.
    async fn kbs() -> (Writer, double::Store, double::Faults) {
        double::faulty_writer().await
    }

    /// Puts an image key in the KBS double under `<label>.<fingerprint>`.
    fn hold(kbs: &double::Store, label: &str, b: u8) -> String {
        let name = tag(label, &kek(b));
        let key = (A.to_owned(), "image-key".to_owned(), name.clone());
        kbs.lock().unwrap().insert(key, vec![b; 32]);
        name
    }

    fn stored(kbs: &double::Store, name: &str) -> Option<Vec<u8>> {
        let key = (A.to_owned(), "image-key".to_owned(), name.to_owned());
        kbs.lock().unwrap().get(&key).cloned()
    }

    fn image_keys(kbs: &double::Store) -> Vec<String> {
        let kbs = kbs.lock().unwrap();
        let keys = kbs.keys().filter(|(_, k, _)| k == "image-key");
        keys.map(|(_, _, t)| t.clone()).collect()
    }

    #[test]
    fn the_fingerprint_matches_the_kbs_vector() {
        // python3: hashlib.sha384(b"triton image key fingerprint v1" + key).hexdigest()[:16]
        assert_eq!(fingerprint(&kek(7)), "e191b4cb135aa45d");
        let k: Vec<u8> = (0..32).collect();
        assert_eq!(
            fingerprint(&Kek::from_slice(&k).unwrap()),
            "ac2b539e440e0508"
        );
        assert_eq!(tag("v2", &kek(7)), "v2.e191b4cb135aa45d");
        let id = key_id(A, "v2", &kek(7)).unwrap();
        assert_eq!(
            id.as_str(),
            format!("kbs:///{A}/image-key/v2.e191b4cb135aa45d")
        );
    }

    #[test]
    fn names_are_short_labels() {
        let longest = "a".repeat(46);
        for good in ["default", "v2", "2026.12", "a_b-c", "0", longest.as_str()] {
            check_label(good).unwrap();
            key_id(A, good, &kek(1)).unwrap();
            assert!(write::valid_name(&tag(good, &kek(1))), "{good}");
        }
        let too_long = "a".repeat(47);
        for bad in [
            "", "Default", "dEfault", ".x", "-x", "_x", "a/b", "../x", &too_long,
        ] {
            let e = check_label(bad).unwrap_err().to_string();
            assert!(e.contains("1 to 46 characters"), "{bad}: {e}");
            assert!(key_id(A, bad, &kek(1)).is_err(), "{bad}");
            assert!(key_path(Path::new("/r"), A, bad).is_err(), "{bad}");
        }
        assert!(key_path(Path::new("/r"), "../x", "default").is_err());
    }

    #[test]
    fn kbs_names_split_into_label_and_fingerprint() {
        let fp = "0123456789abcdef";
        assert_eq!(parse_tag(&format!("default.{fp}")), Some(("default", fp)));
        assert_eq!(parse_tag(&format!("a.b.{fp}")), Some(("a.b", fp)));
        let long = format!("{}.{fp}", "a".repeat(46));
        assert_eq!(parse_tag(&long).map(|(l, _)| l.len()), Some(46));
        for other in [
            "default".to_owned(),
            format!("default{fp}"),
            format!("default.{}", fp.to_uppercase()),
            format!("default.{}", &fp[1..]),
            format!("default.{fp}0"),
            format!(".{fp}"),
            format!("Default.{fp}"),
            format!("{}.{fp}", "a".repeat(47)),
        ] {
            assert_eq!(parse_tag(&other), None, "{other}");
        }
    }

    #[tokio::test]
    async fn a_bad_name_stops_before_any_request() {
        let root = tempfile::tempdir().unwrap();
        let w = Writer::with_client("http://127.0.0.1:1", reqwest::Client::new());
        let e = ensure(&files(root.path()), &w, &double::ticket(A), A, "Big", None).await;
        assert!(e.err().unwrap().to_string().contains("1 to 46"));
    }

    #[tokio::test]
    async fn a_first_push_creates_saves_and_stores_the_key() {
        let root = tempfile::tempdir().unwrap();
        let (w, store, _) = kbs().await;
        let t = double::ticket(A);
        let keys = files(root.path());
        let (kek, id, outcome) = ensure(&keys, &w, &t, A, DEFAULT_TAG, None).await.unwrap();
        let path = root.path().join(A).join("default.key");
        assert_eq!(outcome, Outcome::Created(Place::File(path.clone())));
        let name = format!("default.{}", fingerprint(&kek));
        assert_eq!(id.as_str(), format!("kbs:///{A}/image-key/{name}"));
        assert_eq!(std::fs::read(&path).unwrap(), kek.as_bytes());
        assert_eq!(stored(&store, &name).unwrap(), kek.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(&root.path().join(A)), 0o700);
        }
        // The next push finds its name in the list and writes nothing.
        let (again, id2, outcome) = ensure(&keys, &w, &t, A, DEFAULT_TAG, None).await.unwrap();
        assert_eq!(outcome, Outcome::Present);
        assert_eq!((again.as_bytes(), id2), (kek.as_bytes(), id));
        assert_eq!(image_keys(&store), [name]);
    }

    #[tokio::test]
    async fn a_local_key_missing_from_the_kbs_is_stored() {
        let root = tempfile::tempdir().unwrap();
        let (w, store, _) = kbs().await;
        let t = double::ticket(A);
        save_new(&key_path(root.path(), A, "v2").unwrap(), &kek(7)).unwrap();
        let keys = files(root.path());
        let (k, _, outcome) = ensure(&keys, &w, &t, A, "v2", None).await.unwrap();
        assert_eq!((outcome, k.as_bytes()), (Outcome::Stored(None), &[7; 32]));
        assert_eq!(image_keys(&store), ["v2.e191b4cb135aa45d"]);
    }

    #[tokio::test]
    async fn transient_kbs_errors_retry_and_settle_before_failing() {
        // (bad_gateway, busy, busy_after_gateway, lands, pre_saved, want_ok, want_err_sub, not_err_sub)
        let cases = [
            // Two lost 502s, then 204 succeeds.
            (2, 0, 0, false, false, true, "", ""),
            // Landed 502, then 204 succeeds.
            (1, 0, 0, true, true, true, "", ""),
            // Single 503 retries and succeeds.
            (0, 1, 0, false, false, true, "", ""),
            // Three 503s fail with busy message and keep the saved key.
            (
                0,
                3,
                0,
                false,
                false,
                false,
                "the KBS is busy and did not store the key; run the push again",
                "",
            ),
            // Three lost 502s fail with unknown-outcome message and keep the saved key.
            (
                3,
                0,
                0,
                false,
                false,
                false,
                "the KBS did not confirm that it stored the key, and it may still store it; run the push again",
                "",
            ),
            // Three lost 502s with a pre-saved key still get three tries.
            (3, 0, 0, false, true, false, "run the push again", ""),
            // 502 followed by two 503s (not landed) keeps outcome unknown.
            (
                1,
                0,
                2,
                false,
                false,
                false,
                "it may still store it; run the push again",
                "did not store the key",
            ),
            // 502 followed by two 503s (landed) is settled by one list.
            (1, 0, 2, true, true, true, "", ""),
            // Three landed 502s are settled by one list.
            (3, 0, 0, true, false, true, "", ""),
        ];
        for (i, (gw, busy, busy_after, lands, pre_saved, want_ok, want_err, not_err)) in
            cases.into_iter().enumerate()
        {
            let root = tempfile::tempdir().unwrap();
            let (w, store, faults) = kbs().await;
            let t = double::ticket(A);
            let keys = files(root.path());
            let name = format!("v{i}");
            if pre_saved {
                save_new(&key_path(root.path(), A, &name).unwrap(), &kek(2)).unwrap();
            }
            faults.bad_gateway.store(gw, Ordering::Release);
            faults.busy.store(busy, Ordering::Release);
            faults
                .busy_after_gateway
                .store(busy_after, Ordering::Release);
            faults.lands.store(lands, Ordering::Release);
            let res = ensure(&keys, &w, &t, A, &name, None).await;
            if want_ok {
                let (k, _, outcome) = res.unwrap();
                if pre_saved {
                    assert_eq!(outcome, Outcome::Stored(None), "case {i}");
                } else {
                    assert!(matches!(outcome, Outcome::Created(_)), "case {i}");
                }
                assert_eq!(stored(&store, &tag(&name, &k)).unwrap(), k.as_bytes());
                assert_eq!(faults.bad_gateway.load(Ordering::Acquire), 0);
                assert_eq!(faults.busy.load(Ordering::Acquire), 0);
            } else {
                let e = format!("{:#}", res.err().unwrap());
                assert!(e.contains(want_err), "case {i}: {e}");
                if !not_err.is_empty() {
                    assert!(!e.contains(not_err), "case {i}: {e}");
                }
                assert!(image_keys(&store).is_empty(), "case {i}");
                let saved = read_key(&key_path(root.path(), A, &name).unwrap()).unwrap();
                if !pre_saved {
                    assert!(e.contains("The key is saved at "), "case {i}: {e}");
                    // A subsequent retry stores the saved key.
                    let (k, _, outcome) = ensure(&keys, &w, &t, A, &name, None).await.unwrap();
                    assert_eq!(
                        (outcome, k.as_bytes()),
                        (Outcome::Stored(None), saved.as_bytes())
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn a_key_on_the_second_list_page_is_found() {
        let root = tempfile::tempdir().unwrap();
        let (w, store, faults) = kbs().await;
        let t = double::ticket(A);
        let keys = files(root.path());
        hold(&store, "v1", 1);
        save_new(&key_path(root.path(), A, "v2").unwrap(), &kek(2)).unwrap();
        hold(&store, "v2", 2);
        faults.page_size.store(1, Ordering::Release);
        let puts = image_key_puts(&faults).len();
        let (_, _, outcome) = ensure(&keys, &w, &t, A, "v2", None).await.unwrap();
        assert_eq!(outcome, Outcome::Present);
        assert_eq!(image_key_puts(&faults).len(), puts);
    }

    #[tokio::test]
    async fn a_kbs_key_without_a_local_copy_stops_the_push() {
        let root = tempfile::tempdir().unwrap();
        let (w, store, _) = kbs().await;
        let t = double::ticket(A);
        let keys = files(root.path());
        hold(&store, DEFAULT_TAG, 5);
        let e = ensure(&keys, &w, &t, A, DEFAULT_TAG, None).await;
        let e = e.err().unwrap().to_string();
        assert!(
            e.starts_with("the KBS holds image key \"default\" and this computer has no copy."),
            "{e}"
        );
        assert!(
            e.contains("push --image-key-file <file-with-the-key> <image>"),
            "{e}"
        );
        assert!(e.contains("push --image-key <new-name> <image>"), "{e}");
        // The commands keep a name other than the default.
        hold(&store, "v2", 1);
        let e = ensure(&keys, &w, &t, A, "v2", None).await;
        let e = e.err().unwrap().to_string();
        assert!(
            e.contains("push --image-key v2 --image-key-file <file-with-the-key> <image>"),
            "{e}"
        );
        // Nothing was created anywhere.
        assert!(keys.entries(A, &Default::default()).unwrap().is_empty());
        assert_eq!(image_keys(&store).len(), 2);
        // Another name, or a KBS name without a fingerprint, is no reason to stop.
        let key = (A.to_owned(), "image-key".to_owned(), "v3".to_owned());
        store.lock().unwrap().insert(key, vec![3; 32]);
        let (_, _, outcome) = ensure(&keys, &w, &t, A, "v3", None).await.unwrap();
        assert!(matches!(outcome, Outcome::Created(_)));
    }

    #[tokio::test]
    async fn a_key_that_another_computer_made_gets_a_note_and_both_work() {
        let root = tempfile::tempdir().unwrap();
        let (w, store, _) = kbs().await;
        let t = double::ticket(A);
        let theirs = hold(&store, DEFAULT_TAG, 9);
        save_new(&key_path(root.path(), A, DEFAULT_TAG).unwrap(), &kek(1)).unwrap();
        let fake = Arc::new(Fake::default());
        let (keys, warnings) = store::tests::keys(root.path(), Mode::File, &fake);
        let (k, id, outcome) = ensure(&keys, &w, &t, A, DEFAULT_TAG, None).await.unwrap();
        assert_eq!((outcome, k.as_bytes()), (Outcome::Stored(None), &[1; 32]));
        let ours = tag(DEFAULT_TAG, &kek(1));
        assert!(id.as_str().ends_with(&ours));
        assert_eq!(stored(&store, &theirs).unwrap(), vec![9; 32]);
        assert_eq!(stored(&store, &ours).unwrap(), vec![1; 32]);
        assert_eq!(
            warnings.lock().unwrap().as_slice(),
            [
                "another key named \"default\" already exists in the KBS (created on another \
              computer); this push uses this computer's key; images pushed with either key keep \
              working"
            ]
        );
        // The next push finds its own name and says nothing.
        let (_, _, outcome) = ensure(&keys, &w, &t, A, DEFAULT_TAG, None).await.unwrap();
        assert_eq!(outcome, Outcome::Present);
        assert_eq!(warnings.lock().unwrap().len(), 1);
        // A key file with a third key gets the note too, and names the file.
        let file = root.path().join("ci.key");
        save_new(&file, &kek(4)).unwrap();
        let (k, _, outcome) = ensure(&keys, &w, &t, A, DEFAULT_TAG, Some(&file))
            .await
            .unwrap();
        assert_eq!((outcome, k.as_bytes()), (Outcome::Stored(None), &[4; 32]));
        let w1 = warnings.lock().unwrap()[1].clone();
        assert!(
            w1.contains(&format!("this push uses the key in {}", file.display())),
            "{w1}"
        );
        assert_eq!(image_keys(&store).len(), 3);
    }

    #[tokio::test]
    async fn a_key_file_is_never_blocked_by_the_local_store() {
        let root = tempfile::tempdir().unwrap();
        let (w, store, _) = kbs().await;
        let t = double::ticket(A);
        hold(&store, DEFAULT_TAG, 5);
        let file = root.path().join("ci.key");
        save_new(&file, &kek(5)).unwrap();
        // A malformed local key file gets a warning, and the push goes on.
        let local = key_path(root.path(), A, DEFAULT_TAG).unwrap();
        std::fs::create_dir_all(local.parent().unwrap()).unwrap();
        std::fs::write(&local, b"short").unwrap();
        let (k, _, outcome) = ensure(&files(root.path()), &w, &t, A, DEFAULT_TAG, Some(&file))
            .await
            .unwrap();
        assert_eq!((outcome, k.as_bytes()), (Outcome::Present, &[5; 32]));
        assert_eq!(std::fs::read(&local).unwrap(), b"short");
        // So does a malformed keyring entry.
        let fake = Arc::new(Fake::default());
        fake.malformed.lock().unwrap().push(format!("{A}/default"));
        let (keys, warnings) = store::tests::keys(root.path(), Mode::Keyring, &fake);
        let (_, _, outcome) = ensure(&keys, &w, &t, A, DEFAULT_TAG, Some(&file))
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Present);
        assert!(warnings.lock().unwrap()[0].contains("cannot read"));
        assert!(fake.keys.lock().unwrap().is_empty());
        fake.malformed.lock().unwrap().clear();
        // A different keyring entry stays as it is, with a warning.
        fake.keys
            .lock()
            .unwrap()
            .insert(format!("{A}/default"), [7; 32]);
        let (keys, warnings) = store::tests::keys(root.path(), Mode::Keyring, &fake);
        let (_, _, outcome) = ensure(&keys, &w, &t, A, DEFAULT_TAG, Some(&file))
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Present);
        let w0 = warnings.lock().unwrap()[0].clone();
        assert!(
            w0.contains("different image key") && w0.contains("credential store"),
            "{w0}"
        );
        assert_eq!(fake.keys.lock().unwrap()[&format!("{A}/default")], [7; 32]);
        // An empty keyring gets the key.
        fake.keys.lock().unwrap().clear();
        let (keys, warnings) = store::tests::keys(root.path(), Mode::Keyring, &fake);
        let (_, _, outcome) = ensure(&keys, &w, &t, A, DEFAULT_TAG, Some(&file))
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Saved(Place::Keyring));
        assert!(warnings.lock().unwrap().is_empty());
        // Later pushes use the saved key.
        let (_, _, outcome) = ensure(&keys, &w, &t, A, DEFAULT_TAG, None).await.unwrap();
        assert_eq!(outcome, Outcome::Present);
    }

    #[tokio::test]
    async fn ensure_with_key_file_saves_to_the_selected_store_after_upload() {
        let root = tempfile::tempdir().unwrap();
        let (w, store, faults) = kbs().await;
        let t = double::ticket(A);
        let file = root.path().join("ci.key");
        save_new(&file, &kek(4)).unwrap();

        // Keyring mode: an unconfirmed upload saves nothing; a confirmed upload saves to keyring.
        let fake = Arc::new(Fake::default());
        let (keys, _) = store::tests::keys(root.path(), Mode::Keyring, &fake);
        faults.bad_gateway.store(3, Ordering::Release);
        assert!(ensure(&keys, &w, &t, A, "v3", Some(&file)).await.is_err());
        assert!(fake.keys.lock().unwrap().is_empty());
        let (_, _, outcome) = ensure(&keys, &w, &t, A, "v3", Some(&file)).await.unwrap();
        assert_eq!(outcome, Outcome::Stored(Some(Place::Keyring)));
        assert_eq!(stored(&store, &tag("v3", &kek(4))).unwrap(), vec![4; 32]);
        assert_eq!(fake.keys.lock().unwrap()[&format!("{A}/v3")], [4; 32]);
        assert!(!key_path(root.path(), A, "v3").unwrap().exists());

        // File mode: saves a copy in its own key file with a warning; missing file fails.
        let fake_file = Arc::new(Fake::default());
        let (keys, warnings) = store::tests::keys(root.path(), Mode::File, &fake_file);
        let (k, _, outcome) = ensure(&keys, &w, &t, A, "ci", Some(&file)).await.unwrap();
        let saved = root.path().join(A).join("ci.key");
        assert_eq!(
            (outcome, k.as_bytes()),
            (Outcome::Stored(Some(Place::File(saved.clone()))), &[4; 32])
        );
        assert_eq!(read_key(&saved).unwrap().as_bytes(), &[4; 32]);
        assert_eq!(warnings.lock().unwrap().len(), 1);
        assert!(fake_file.keys.lock().unwrap().is_empty());
        let missing = root.path().join("missing.key");
        assert!(
            ensure(&keys, &w, &t, A, "ci2", Some(&missing))
                .await
                .is_err()
        );

        // Unavailable keyring stops key-file import and writes no file.
        let down = Arc::new(Fake {
            unavailable: true,
            ..Fake::default()
        });
        let (keys, _) = store::tests::keys(root.path(), Mode::Keyring, &down);
        assert!(ensure(&keys, &w, &t, A, "ci3", Some(&file)).await.is_err());
        assert!(!root.path().join(A).join("ci3.key").exists());
    }

    #[tokio::test]
    async fn ensure_uses_the_selected_store_and_never_falls_back() {
        let root = tempfile::tempdir().unwrap();
        let (w, store, _) = kbs().await;
        let t = double::ticket(A);
        let fake = Arc::new(Fake::default());
        let (keys, warnings) = store::tests::keys(root.path(), Mode::Keyring, &fake);
        // Keyring mode: creates, reads back, and uploads a pre-existing keyring key.
        let (k, _, outcome) = ensure(&keys, &w, &t, A, "v1", None).await.unwrap();
        assert_eq!(outcome, Outcome::Created(Place::Keyring));
        assert_eq!(&fake.keys.lock().unwrap()[&format!("{A}/v1")], k.as_bytes());
        assert_eq!(stored(&store, &tag("v1", &k)).unwrap(), k.as_bytes());
        assert!(!root.path().join(A).join("v1.key").exists());
        let (again, _, outcome) = ensure(&keys, &w, &t, A, "v1", None).await.unwrap();
        assert_eq!(
            (outcome, again.as_bytes()),
            (Outcome::Present, k.as_bytes())
        );
        fake.keys.lock().unwrap().insert(format!("{A}/v2"), [8; 32]);
        let (k2, _, outcome) = ensure(&keys, &w, &t, A, "v2", None).await.unwrap();
        assert_eq!((outcome, k2.as_bytes()), (Outcome::Stored(None), &[8; 32]));
        assert!(warnings.lock().unwrap().is_empty());

        // Unavailable keyring stops before creating a key; file mode ignores the keyring.
        let down = Arc::new(Fake {
            unavailable: true,
            ..Fake::default()
        });
        let (keys, warnings) = store::tests::keys(root.path(), Mode::Keyring, &down);
        assert!(ensure(&keys, &w, &t, A, DEFAULT_TAG, None).await.is_err());
        assert!(!root.path().join(A).join("default.key").exists());
        assert!(warnings.lock().unwrap().is_empty());
        let (keys, warnings) = store::tests::keys(root.path(), Mode::File, &down);
        let (k3, _, outcome) = ensure(&keys, &w, &t, A, DEFAULT_TAG, None).await.unwrap();
        let path = root.path().join(A).join("default.key");
        assert_eq!(outcome, Outcome::Created(Place::File(path.clone())));
        assert_eq!(std::fs::read(&path).unwrap(), k3.as_bytes());
        assert_eq!(
            stored(&store, &tag(DEFAULT_TAG, &k3)).unwrap(),
            k3.as_bytes()
        );
        assert_eq!(warnings.lock().unwrap().len(), 1);
    }

    #[test]
    fn key_files_must_be_32_private_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k");
        for len in [0, 31, 33, 64] {
            let mut f = std::fs::File::create(&p).unwrap();
            f.write_all(&vec![1; len]).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            let e = read_key(&p).err().unwrap().to_string();
            assert!(e.contains("exactly 32"), "{len}: {e}");
        }
        std::fs::write(&p, [1; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for mode in [0o644, 0o640, 0o604] {
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
                let e = read_key(&p).err().unwrap().to_string();
                assert!(e.contains("chmod 600"), "{mode:o}: {e}");
            }
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(read_key(dir.path()).is_err());
        }
        assert_eq!(read_key(&p).unwrap().as_bytes(), &[1; 32]);
    }

    #[test]
    fn a_saved_key_never_replaces_another() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("o").join("default.key");
        save_new(&p, &kek(1)).unwrap();
        let kept = save_new(&p, &kek(2)).unwrap();
        assert_eq!(kept.as_bytes(), &[1; 32]);
        assert_eq!(std::fs::read(&p).unwrap(), vec![1; 32]);
    }

    /// The image-key PUTs that reached the double, as `(tag, value)`.
    fn image_key_puts(faults: &double::Faults) -> Vec<(String, Vec<u8>)> {
        let puts = faults.puts.lock().unwrap();
        let keys = puts.iter().filter(|(k, _, _)| k == "image-key");
        keys.map(|(_, t, v)| (t.clone(), v.clone())).collect()
    }

    #[tokio::test]
    async fn every_put_is_named_by_the_fingerprint_of_its_own_key() {
        let root = tempfile::tempdir().unwrap();
        let (w, store, faults) = kbs().await;
        let t = double::ticket(A);
        let fake = Arc::new(Fake::default());
        let (keys, _) = store::tests::keys(root.path(), Mode::Keyring, &fake);
        // A new key, a local key the KBS lacks, another computer's key and a key file.
        ensure(&keys, &w, &t, A, DEFAULT_TAG, None).await.unwrap();
        fake.keys.lock().unwrap().insert(format!("{A}/v2"), [8; 32]);
        ensure(&keys, &w, &t, A, "v2", None).await.unwrap();
        hold(&store, "v3", 9);
        fake.keys.lock().unwrap().insert(format!("{A}/v3"), [3; 32]);
        ensure(&keys, &w, &t, A, "v3", None).await.unwrap();
        let file = root.path().join("ci.key");
        save_new(&file, &kek(4)).unwrap();
        faults.bad_gateway.store(2, Ordering::Release);
        ensure(&keys, &w, &t, A, "ci", Some(&file)).await.unwrap();
        let puts = image_key_puts(&faults);
        assert_eq!(puts.len(), 6);
        for (name, value) in &puts {
            let k = Kek::from_slice(value).unwrap();
            let (_, fp) = parse_tag(name).unwrap();
            assert_eq!(fp, fingerprint(&k), "{name}");
        }
        // A listed name gets no PUT, with or without a key file.
        for (label, file) in [(DEFAULT_TAG, None), ("v2", None), ("ci", Some(&file))] {
            let (_, _, outcome) = ensure(&keys, &w, &t, A, label, file.map(|f| f.as_path()))
                .await
                .unwrap();
            assert!(matches!(outcome, Outcome::Present | Outcome::Saved(_)));
        }
        assert_eq!(image_key_puts(&faults).len(), 6);
    }

    #[tokio::test]
    async fn list_joins_local_and_kbs_keys_on_name_and_fingerprint() {
        let root = tempfile::tempdir().unwrap();
        let (w, store, _) = kbs().await;
        let t = double::ticket(A);
        let fake = Arc::new(Fake::default());
        let (keys, _) = store::tests::keys(root.path(), Mode::Keyring, &fake);
        let (both, _, _) = ensure(&keys, &w, &t, A, "both", None).await.unwrap();
        keys.put(A, "local", &kek(1)).unwrap();
        keys.put(A, "other", &kek(2)).unwrap();
        // A key file is not in the keyring store, so the list leaves it out.
        save_new(&key_path(root.path(), A, "stray").unwrap(), &kek(4)).unwrap();
        hold(&store, "other", 3);
        hold(&store, "remote", 1);
        for (kind, name) in [("image-key", "old"), ("secret", "db")] {
            let key = (A.to_owned(), kind.to_owned(), name.to_owned());
            store.lock().unwrap().insert(key, vec![1; 32]);
        }
        let got = list(&keys, &w, &t, A).await.unwrap();
        let rows: Vec<_> = got
            .iter()
            .map(|l| (l.name.as_str(), l.fingerprint.clone(), l.store, l.kbs))
            .collect();
        let fp = |k: &Kek| Some(fingerprint(k));
        assert_eq!(
            rows,
            [
                ("both", fp(&both), Some("keyring"), true),
                ("local", fp(&kek(1)), Some("keyring"), false),
                ("old", None, None, true),
                ("other", fp(&kek(2)), Some("keyring"), false),
                ("other", fp(&kek(3)), None, true),
                ("remote", fp(&kek(1)), None, true),
            ]
        );
        let remote = got.last().unwrap();
        let name = format!("remote.{}", fingerprint(&kek(1)));
        assert_eq!(remote.id, Some(write::uri(A, &Kind::ImageKey, &name)));
        let json = serde_json::to_value(remote).unwrap();
        let fields: Vec<_> = json.as_object().unwrap().keys().cloned().collect();
        assert_eq!(
            fields,
            ["fingerprint", "id", "kbs", "local", "name", "store"]
        );
        let table = render(&got);
        let lines: Vec<_> = table.lines().collect();
        assert_eq!(lines[0], "NAME    FINGERPRINT       LOCAL    KBS");
        assert_eq!(
            lines[2],
            format!("local   {}  keyring  no", fingerprint(&kek(1)))
        );
        assert_eq!(lines[3], "old     -                 -        yes");
        // The table never shows a key.
        for k in [&both, &kek(1), &kek(2), &kek(3), &kek(4)] {
            assert!(!table.contains(&hex::encode(k.as_bytes())));
        }
    }

    #[tokio::test]
    async fn list_in_file_mode_shows_the_key_files_only() {
        let root = tempfile::tempdir().unwrap();
        let (w, store, _) = kbs().await;
        let t = double::ticket(A);
        let fake = Arc::new(Fake::default());
        let (ring, _) = store::tests::keys(root.path(), Mode::Keyring, &fake);
        ring.put(A, "v1", &kek(1)).unwrap();
        save_new(&key_path(root.path(), A, "v1").unwrap(), &kek(2)).unwrap();
        hold(&store, "v1", 2);
        let (keys, _) = store::tests::keys(root.path(), Mode::File, &fake);
        let got = list(&keys, &w, &t, A).await.unwrap();
        let rows: Vec<_> = got
            .iter()
            .map(|l| (l.fingerprint.clone().unwrap(), l.local, l.store, l.kbs))
            .collect();
        assert_eq!(rows, [(fingerprint(&kek(2)), true, Some("file"), true)]);
    }

    #[tokio::test]
    async fn list_shows_an_unreadable_keyring_key_and_goes_on() {
        let root = tempfile::tempdir().unwrap();
        let (w, store, _) = kbs().await;
        let t = double::ticket(A);
        let fake = Arc::new(Fake::default());
        let (keys, warnings) = store::tests::keys(root.path(), Mode::Keyring, &fake);
        ensure(&keys, &w, &t, A, "good", None).await.unwrap();
        ensure(&keys, &w, &t, A, "bad", None).await.unwrap();
        fake.malformed.lock().unwrap().push(format!("{A}/bad"));
        hold(&store, "remote", 1);
        let got = list(&keys, &w, &t, A).await.unwrap();
        let rows: Vec<_> = got
            .iter()
            .map(|l| (l.name.as_str(), l.fingerprint.is_some(), l.store, l.kbs))
            .collect();
        assert_eq!(
            rows,
            [
                ("bad", false, Some("keyring"), false),
                ("bad", true, None, true),
                ("good", true, Some("keyring"), true),
                ("remote", true, None, true),
            ]
        );
        let w0 = warnings.lock().unwrap()[0].clone();
        assert!(w0.starts_with("cannot read image key \"bad\""), "{w0}");
    }

    #[tokio::test]
    async fn list_finds_keyring_keys_of_kbs_names_without_the_index() {
        let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (w, store, _) = kbs().await;
        let t = double::ticket(A);
        let fake = Arc::new(Fake::default());
        // Another configuration root saved these keys, so this root's index has no entry.
        let (other, _) = store::tests::keys(one.path(), Mode::Keyring, &fake);
        other.put(A, "same", &kek(1)).unwrap();
        other.put(A, "split", &kek(2)).unwrap();
        hold(&store, "same", 1);
        hold(&store, "split", 3);
        hold(&store, "remote", 4);
        let (keys, warnings) = store::tests::keys(two.path(), Mode::Keyring, &fake);
        let got = list(&keys, &w, &t, A).await.unwrap();
        let rows: Vec<_> = got
            .iter()
            .map(|l| (l.name.as_str(), l.fingerprint.clone(), l.store, l.kbs))
            .collect();
        let fp = |b| Some(fingerprint(&kek(b)));
        assert_eq!(
            rows,
            [
                ("remote", fp(4), None, true),
                ("same", fp(1), Some("keyring"), true),
                ("split", fp(2), Some("keyring"), false),
                ("split", fp(3), None, true),
            ]
        );
        assert!(warnings.lock().unwrap().is_empty());
        // The probe put both names back in the index, so they stay listed without the KBS.
        store.lock().unwrap().clear();
        let got = list(&keys, &w, &t, A).await.unwrap();
        let names: Vec<_> = got.iter().map(|l| (l.name.as_str(), l.store)).collect();
        assert_eq!(
            names,
            [("same", Some("keyring")), ("split", Some("keyring"))]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_index_write_never_fails_the_list() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let (w, store, _) = kbs().await;
        let t = double::ticket(A);
        let fake = Arc::new(Fake::default());
        fake.keys
            .lock()
            .unwrap()
            .insert(format!("{A}/same"), [1; 32]);
        hold(&store, "same", 1);
        let (keys, warnings) = store::tests::keys(root.path(), Mode::Keyring, &fake);
        drop(lock(root.path(), A).await.unwrap());
        let dir = root.path().join(A);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::write(dir.join("probe"), b"").is_ok() {
            return; // Root writes to a read-only folder, so this check needs another user.
        }
        let got = list(&keys, &w, &t, A).await;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let got = got.unwrap();
        assert!(got[0].local && got[0].kbs && got.len() == 1);
        let warnings = warnings.lock().unwrap().clone();
        assert_eq!(warnings.len(), 1);
        assert!(
            warnings[0].starts_with("cannot record image key \"same\""),
            "{warnings:?}"
        );
    }

    #[tokio::test]
    async fn an_unreadable_probed_key_is_listed_and_a_failing_keyring_stops_the_list() {
        let root = tempfile::tempdir().unwrap();
        let (w, store, _) = kbs().await;
        let t = double::ticket(A);
        let fake = Arc::new(Fake::default());
        fake.malformed.lock().unwrap().push(format!("{A}/bad"));
        fake.keys
            .lock()
            .unwrap()
            .insert(format!("{A}/later"), [2; 32]);
        hold(&store, "bad", 1);
        hold(&store, "later", 2);
        let (keys, warnings) = store::tests::keys(root.path(), Mode::Keyring, &fake);
        let got = list(&keys, &w, &t, A).await.unwrap();
        let rows: Vec<_> = got
            .iter()
            .map(|l| (l.name.as_str(), l.local, l.kbs))
            .collect();
        let want = [
            ("bad", true, false),
            ("bad", false, true),
            ("later", true, true),
        ];
        assert_eq!(rows, want);
        let warnings = warnings.lock().unwrap().clone();
        assert_eq!(warnings.len(), 1);
        assert!(
            warnings[0].starts_with("cannot read image key \"bad\""),
            "{}",
            warnings[0]
        );
        // A keyring that fails stops the list.
        let down = Arc::new(Fake {
            unavailable: true,
            ..Fake::default()
        });
        let (keys, _) = store::tests::keys(root.path(), Mode::Keyring, &down);
        assert!(list(&keys, &w, &t, A).await.is_err());
    }

    #[tokio::test]
    async fn list_waits_for_a_push_before_it_asks_the_kbs() {
        let root = tempfile::tempdir().unwrap();
        let (w, store, _) = kbs().await;
        let t = double::ticket(A);
        let fake = Arc::new(Fake::default());
        let (keys, _) = store::tests::keys(root.path(), Mode::Keyring, &fake);
        let held = lock(root.path(), A).await.unwrap();
        // A push that holds the lock saves and uploads a key while the list waits.
        let push = async {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            keys.put(A, "new", &kek(5)).unwrap();
            hold(&store, "new", 5);
            drop(held);
        };
        let (got, ()) = tokio::join!(list(&keys, &w, &t, A), push);
        let rows: Vec<_> = got
            .unwrap()
            .into_iter()
            .map(|l| (l.name, l.local, l.kbs))
            .collect();
        assert_eq!(rows, [("new".to_owned(), true, true)]);
    }

    #[test]
    fn store_mode_prefers_flag_then_config_then_keyring() {
        let file = |mode| crate::machine::config::File {
            image_key_store: mode,
            ..Default::default()
        };
        let args = |mode| StoreArgs {
            image_key_store: mode,
        };
        assert_eq!(args(None).mode_with(&file(None)), Mode::Keyring);
        assert_eq!(args(None).mode_with(&file(Some(Mode::File))), Mode::File);
        assert_eq!(args(Some(Mode::File)).mode_with(&file(None)), Mode::File);
        assert_eq!(
            args(Some(Mode::Keyring)).mode_with(&file(Some(Mode::File))),
            Mode::Keyring
        );
    }

    fn session(writer: Writer) -> crate::secret::Session {
        crate::secret::Session {
            owner: A.into(),
            ticket: double::ticket(A).into(),
            writer,
            series: double::SERIES.into(),
            url: String::new(),
            genesis: String::new(),
            too_old: None,
        }
    }

    #[tokio::test]
    async fn a_protected_and_a_normal_key_never_share_key_material() {
        let desk = crate::key::group::Desk::software(&[1]);
        let set = triton_approval::KeySet::parse(&[desk.ring.entries[0].key.as_str()]).unwrap();
        let kind = Kind::ProtectedImageKey(set.group_id());
        let protected = local_name(&kind, "app");
        for order in [["app", &protected], [&protected, "app"]] {
            let root = tempfile::tempdir().unwrap();
            let (w, store, faults) = kbs().await;
            let record = (0, set.clone());
            let id = set.group_id().to_string();
            faults.book.lock().unwrap().groups.insert(id, record);
            let (t, keys) = (double::ticket(A), files(root.path()));
            let mut made = Vec::new();
            for name in order {
                let (kek, id, outcome) = ensure(&keys, &w, &t, A, name, None).await.unwrap();
                assert!(matches!(outcome, Outcome::Created(_)), "{name}");
                let stored_as = format!("kbs:///{A}/{}/{}", scope_of(name).0, tag(name, &kek));
                assert_eq!(id.as_str(), stored_as);
                made.push(kek);
            }
            assert_ne!(made[0].as_bytes(), made[1].as_bytes());
            assert_eq!(store.lock().unwrap().len(), 2);
            assert_eq!(list(&keys, &w, &t, A).await.unwrap().len(), 2);

            // The key file of the first scope is refused in the second one, under any label.
            let file = root.path().join("ci.key");
            save_new(&file, &made[0]).unwrap();
            let other = match scope_of(order[1]).0.group() {
                Some(_) => local_name(&kind, "other"),
                None => "other".to_owned(),
            };
            let empty = tempfile::tempdir().unwrap();
            for keys in [&keys, &files(empty.path())] {
                let err = ensure(keys, &w, &t, A, &other, Some(&file)).await;
                let err = err.err().unwrap().to_string();
                assert!(err.contains("this key is already used"), "{err}");
            }
            // The local copy alone is enough to stop it.
            store.lock().unwrap().clear();
            let err = ensure(&keys, &w, &t, A, &other, Some(&file)).await;
            assert!(err.is_err());
            assert!(store.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn a_keyring_copy_is_refused_after_a_key_file_protected_the_same_key() {
        let desk = crate::key::group::Desk::software(&[1]);
        let set = triton_approval::KeySet::parse(&[desk.ring.entries[0].key.as_str()]).unwrap();
        let protected = local_name(&Kind::ProtectedImageKey(set.group_id()), "app");
        let root = tempfile::tempdir().unwrap();
        let (w, store, faults) = kbs().await;
        let id = set.group_id().to_string();
        faults.book.lock().unwrap().groups.insert(id, (0, set));
        let (t, os) = (double::ticket(A), Arc::new(Fake::default()));
        let keyring = store::tests::keys(root.path(), Mode::Keyring, &os).0;
        let (kek, ..) = ensure(&keyring, &w, &t, A, "app", None).await.unwrap();
        store.lock().unwrap().clear();

        let file = root.path().join("ci.key");
        save_new(&file, &kek).unwrap();
        let other = tempfile::tempdir().unwrap();
        ensure(&files(other.path()), &w, &t, A, &protected, Some(&file))
            .await
            .unwrap();
        let err = ensure(&keyring, &w, &t, A, "app", None)
            .await
            .err()
            .unwrap();
        assert!(
            err.to_string().contains("this key is already used"),
            "{err}"
        );
        assert!(restore_if_missing(&w, &t, A, "app", &kek).await.is_err());
        assert_eq!(store.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_keyring_key_is_refused_in_another_scope_in_file_mode() {
        let desk = crate::key::group::Desk::software(&[1]);
        let set = triton_approval::KeySet::parse(&[desk.ring.entries[0].key.as_str()]).unwrap();
        let protected = local_name(&Kind::ProtectedImageKey(set.group_id()), "app");
        for (first, second) in [("app", protected.as_str()), (protected.as_str(), "app")] {
            let root = tempfile::tempdir().unwrap();
            let (w, store, faults) = kbs().await;
            let id = set.group_id().to_string();
            let record = (0, set.clone());
            faults.book.lock().unwrap().groups.insert(id, record);
            let (t, os) = (double::ticket(A), Arc::new(Fake::default()));
            let keyring = store::tests::keys(root.path(), Mode::Keyring, &os).0;
            let (kek, ..) = ensure(&keyring, &w, &t, A, first, None).await.unwrap();
            let file = root.path().join("ci.key");
            save_new(&file, &kek).unwrap();
            // The KBS copy is gone, so only the index knows the first scope.
            store.lock().unwrap().clear();
            let files = files(root.path());
            let err = ensure(&files, &w, &t, A, second, Some(&file)).await;
            let err = err.err().unwrap().to_string();
            assert!(err.contains("this key is already used"), "{err}");
            assert!(store.lock().unwrap().is_empty());
            // An index without fingerprints loads, and another scope needs a refresh first.
            let index = root.path().join(A).join("index.json");
            let old = serde_json::json!({"keys": {first: "keyring"}});
            std::fs::write(index, old.to_string()).unwrap();
            let err = ensure(&files, &w, &t, A, second, Some(&file)).await;
            let err = err.err().unwrap().to_string();
            assert!(err.contains("image key ls"), "{err}");
            keyring.entries(A, &Default::default()).unwrap();
            let err = ensure(&files, &w, &t, A, second, Some(&file)).await;
            let err = err.err().unwrap().to_string();
            assert!(err.contains("this key is already used"), "{err}");
            assert!(store.lock().unwrap().is_empty());
            ensure(&files, &w, &t, A, first, Some(&file)).await.unwrap();
        }
    }

    #[tokio::test]
    async fn push_holds_the_account_lock_and_restores_missing_copies_after_publication() {
        let root = tempfile::tempdir().unwrap();
        let (writer, remote, faults) = kbs().await;
        let keys = files(root.path());
        keys.put(A, "demo", &kek(1)).unwrap();
        let name = hold(&remote, "demo", 1);
        let (client, _) = crate::machine::api::mock::serve("registry.example").await;
        let mut stale = session(writer);
        stale.ticket.clear();
        let pushed = resolve_in(&client, keys, stale, "demo", None)
            .await
            .unwrap();
        let other = std::fs::OpenOptions::new()
            .write(true)
            .open(root.path().join(A).join(".lock"))
            .unwrap();
        assert!(matches!(
            other.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        remote.lock().unwrap().clear();
        std::fs::remove_file(key_path(root.path(), A, "demo").unwrap()).unwrap();
        let different = hold(&remote, "demo", 2);
        pushed.restore(&double::ticket(A)).await.unwrap();
        assert_eq!(stored(&remote, &name).unwrap(), vec![1; 32]);
        assert_eq!(stored(&remote, &different).unwrap(), vec![2; 32]);
        assert_eq!(
            pushed.keys.get(A, "demo").unwrap().unwrap().0.as_bytes(),
            &[1; 32]
        );
        // A later check keeps a different local key and leaves the KBS entry untouched.
        pushed.keys.remove(A, "demo", &name).unwrap();
        pushed.keys.put(A, "demo", &kek(3)).unwrap();
        pushed.restore(&double::ticket(A)).await.unwrap();
        assert_eq!(
            pushed.keys.get(A, "demo").unwrap().unwrap().0.as_bytes(),
            &[3; 32]
        );
        assert_eq!(faults.puts.lock().unwrap().len(), 1);
        drop(pushed);
        // A process forked by a parallel test can share the descriptor until exec.
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match other.try_lock() {
                    Err(std::fs::TryLockError::WouldBlock) => {
                        tokio::time::sleep(Duration::from_millis(10)).await
                    }
                    result => break result.unwrap(),
                }
            }
        })
        .await
        .expect("push releases the account lock");
    }

    #[tokio::test]
    async fn a_push_during_key_deletion_keeps_the_local_copy_and_recovers_the_kbs_copy() {
        let root = tempfile::tempdir().unwrap();
        let (writer, remote) = double::writer().await;
        let session = session(writer);
        let keys = files(root.path());
        keys.put(A, "demo", &kek(1)).unwrap();
        let name = hold(&remote, "demo", 1);
        let key = deletion(&keys, &session, "demo", None, false)
            .await
            .unwrap();
        let result = key
            .delete(&keys, &session, async {
                assert!(stored(&remote, &name).is_none());
                bail!("image list changed")
            })
            .await;
        assert!(result.is_err());
        assert_eq!(stored(&remote, &name).unwrap(), vec![1; 32]);
        assert_eq!(keys.get(A, "demo").unwrap().unwrap().0.as_bytes(), &[1; 32]);
    }

    #[tokio::test]
    async fn removal_refreshes_after_the_push_releases_the_lock() {
        let root = tempfile::tempdir().unwrap();
        let keys = files(root.path());
        let held = keys.transaction(A).await.unwrap();
        let (client, seen) = crate::machine::api::mock::serve("registry.example").await;
        let (writer, remote) = double::writer().await;
        let mut stale = session(writer);
        stale.ticket.clear();
        let name = hold(&remote, "demo", 1);
        let _guard = {
            let waiting = begin_transaction(&client, &keys, &mut stale);
            tokio::pin!(waiting);
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(100), &mut waiting)
                    .await
                    .is_err()
            );
            assert!(seen.lock().unwrap().is_empty());
            drop(held);
            waiting.await.unwrap()
        };
        assert_eq!(seen.lock().unwrap()[0].0, "kbs-ticket");
        let key = deletion(&keys, &stale, "demo", None, false).await.unwrap();
        assert_eq!(key.resource, name);
    }

    #[tokio::test]
    async fn refreshed_ticket_must_match_the_verified_writer() {
        let (client, _) = crate::machine::api::mock::serve("registry.example").await;
        let (writer, _) = double::writer().await;
        assert_eq!(
            fresh_ticket(&client, double::SERIES, &writer)
                .await
                .unwrap(),
            double::ticket(A).into()
        );
        assert!(fresh_ticket(&client, "b", &writer).await.is_err());
    }

    #[tokio::test]
    async fn legacy_deletion_keeps_fingerprinted_siblings() {
        let root = tempfile::tempdir().unwrap();
        let keys = files(root.path());
        let (writer, remote) = double::writer().await;
        let session = session(writer);
        keys.put(A, "demo", &kek(1)).unwrap();
        let sibling = hold(&remote, "demo", 1);
        remote
            .lock()
            .unwrap()
            .insert((A.into(), "image-key".into(), "demo".into()), vec![2; 32]);
        assert!(
            deletion(&keys, &session, "demo", None, false)
                .await
                .is_err()
        );
        let legacy = deletion(&keys, &session, "demo", None, true).await.unwrap();
        assert!(!legacy.local && legacy.remote);
        legacy
            .delete(&keys, &session, async { Ok(()) })
            .await
            .unwrap();
        assert!(stored(&remote, "demo").is_none());
        assert!(stored(&remote, &sibling).is_some());
        assert!(keys.get(A, "demo").unwrap().is_some());
        assert!(deletion(&keys, &session, "demo", None, true).await.is_err());
    }

    #[tokio::test]
    async fn deletion_only_removes_the_selected_fingerprint_in_both_stores() {
        for mode in [Mode::File, Mode::Keyring] {
            let root = tempfile::tempdir().unwrap();
            let keys = store::tests::keys(root.path(), mode, &Arc::new(Fake::default())).0;
            let (writer, remote) = double::writer().await;
            let mut session = session(writer);
            keys.put(A, "demo", &kek(1)).unwrap();
            let first = hold(&remote, "demo", 1);
            let other = hold(&remote, "demo", 2);
            assert!(
                deletion(&keys, &session, "demo", None, false)
                    .await
                    .is_err()
            );
            let selected = deletion(&keys, &session, "demo", Some(&fingerprint(&kek(1))), false)
                .await
                .unwrap();
            assert!(selected.local && selected.remote);
            let ticket = std::mem::take(&mut session.ticket);
            assert!(
                selected
                    .delete(&keys, &session, async { Ok(()) })
                    .await
                    .is_err()
            );
            assert!(keys.get(A, "demo").unwrap().is_some());
            session.ticket = ticket;
            selected
                .delete(&keys, &session, async { Ok(()) })
                .await
                .unwrap();
            assert!(keys.get(A, "demo").unwrap().is_none());
            assert!(stored(&remote, &first).is_none());
            assert!(stored(&remote, &other).is_some());
            let remaining = deletion(&keys, &session, "demo", None, false)
                .await
                .unwrap();
            assert!(!remaining.local && remaining.remote);
            remaining
                .delete(&keys, &session, async { Ok(()) })
                .await
                .unwrap();
            assert!(image_keys(&remote).is_empty());
            keys.put(A, "demo", &kek(3)).unwrap();
            let local = deletion(&keys, &session, "demo", None, false)
                .await
                .unwrap();
            assert!(local.local && !local.remote);
            local
                .delete(&keys, &session, async { Ok(()) })
                .await
                .unwrap();
            assert!(keys.get(A, "demo").unwrap().is_none());
        }
    }
}
