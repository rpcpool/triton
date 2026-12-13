//! The image key: a 32-byte key that wraps the layer keys of the images you push. This computer
//! keeps it in a [`store`], and the KBS keeps it at `kbs:///<owner>/image-key/<tag>` for attested
//! machines. The KBS gives its copy to machines only, so the local copy is the one you can read.

mod store;

use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail, ensure};
use triton_machine_image::encrypt::{Kek, KeyId};
use zeroize::Zeroizing;

use crate::kbs::verify::TrustArgs;
use crate::kbs::write::{self, IMAGE_KEY_LEN, Kind, Writer};
use crate::machine::api::Client;
pub use store::{Keys, Mode, Place};

/// The key generation that a push uses without `--image-key`.
pub const DEFAULT_TAG: &str = "default";

#[derive(clap::Args, Debug, Clone)]
pub struct KeyArgs {
    /// The name of the image key, [a-z0-9][a-z0-9._-]{0,62}. A new name creates a new key.
    /// Images pushed with another key keep that key.
    #[arg(
        long = "image-key",
        env = "TRITON_IMAGE_KEY",
        value_name = "NAME",
        default_value = DEFAULT_TAG,
        verbatim_doc_comment
    )]
    pub image_key: String,
    /// Use the image key in this file: exactly 32 raw bytes, mode 0600. Push reads the key from
    /// this file only. Use it in CI, or on a computer that has no copy of the key.
    #[arg(
        long = "image-key-file",
        env = "TRITON_IMAGE_KEY_FILE",
        value_name = "PATH",
        verbatim_doc_comment
    )]
    pub image_key_file: Option<PathBuf>,
    #[command(flatten)]
    pub store: StoreArgs,
    #[command(flatten)]
    pub trust: TrustArgs,
}

#[derive(clap::Args, Debug, Clone)]
pub struct StoreArgs {
    /// Where this computer keeps image keys. auto uses the OS credential store, or a file with
    /// a warning when no credential store is available.
    #[arg(
        long = "image-key-store",
        env = "TRITON_IMAGE_KEY_STORE",
        value_name = "STORE",
        value_enum,
        default_value_t = Mode::Auto,
        verbatim_doc_comment
    )]
    pub image_key_store: Mode,
}

/// The key that a push encrypts with, and the KBS resource that holds it.
pub struct ImageKey {
    pub kek: Kek,
    pub id: KeyId,
    /// The KBS series that holds the key.
    pub series: String,
}

/// What [`ensure`] did besides returning the key.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The KBS already listed the key. Nothing was written.
    Present,
    /// The local key was stored in the KBS.
    Stored,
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

/// The local key file of `owner` and `tag` under `root`.
pub fn key_path(root: &Path, owner: &str, tag: &str) -> anyhow::Result<PathBuf> {
    ensure!(
        write::valid_owner(owner),
        "owner {owner:?} is not a valid account ID"
    );
    check_tag(tag)?;
    Ok(root.join(owner).join(format!("{tag}.key")))
}

fn check_tag(tag: &str) -> anyhow::Result<()> {
    ensure!(
        write::valid_name(tag),
        "the image key tag {tag:?} must match [a-z0-9][a-z0-9._-]{{0,62}}"
    );
    Ok(())
}

/// The key ID that encrypted layers name: `kbs:///<owner>/image-key/<tag>`.
pub fn key_id(owner: &str, tag: &str) -> anyhow::Result<KeyId> {
    check_tag(tag)?;
    Ok(KeyId::new(owner, Kind::ImageKey.as_str(), tag)?)
}

/// Reads a key file: exactly 32 bytes, and on Unix no access for group or others.
pub fn read_key(path: &Path) -> anyhow::Result<Kek> {
    let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    check_private(&file, path)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(IMAGE_KEY_LEN + 1));
    file.take(IMAGE_KEY_LEN as u64 + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        buf.len() == IMAGE_KEY_LEN,
        "{} must hold exactly {IMAGE_KEY_LEN} raw bytes",
        path.display()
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
async fn lock(root: &Path, owner: &str) -> anyhow::Result<std::fs::File> {
    let dir = root.join(owner);
    super::store::create_private_dir(&dir)?;
    let path = dir.join(".lock");
    tokio::task::spawn_blocking(move || {
        let file =
            std::fs::File::create(&path).with_context(|| format!("create {}", path.display()))?;
        file.lock()
            .with_context(|| format!("lock {}", path.display()))?;
        Ok(file)
    })
    .await?
}

/// The image-key tags that the KBS lists for `owner`.
async fn listed(writer: &Writer, ticket: &str, owner: &str) -> anyhow::Result<BTreeSet<String>> {
    let all = writer.list(ticket, owner).await?;
    Ok(all
        .into_iter()
        .filter(|r| r.kind == Kind::ImageKey.as_str())
        .map(|r| r.tag)
        .collect())
}

/// Finds or creates the key for `tag` and makes sure the KBS holds it. It never replaces a key
/// that the KBS lists. `file` replaces the local key store.
pub async fn ensure(
    keys: &Keys,
    writer: &Writer,
    ticket: &str,
    owner: &str,
    tag: &str,
    file: Option<&Path>,
) -> anyhow::Result<(Kek, KeyId, Outcome)> {
    let id = key_id(owner, tag)?;
    let _lock = lock(keys.root(), owner).await?;
    let local = match file {
        Some(f) => Some(read_key(f)?),
        None => keys.get(owner, tag)?.map(|(kek, _)| kek),
    };
    let in_kbs = listed(writer, ticket, owner).await?.contains(tag);
    let put = |kek: &Kek| {
        let value = kek.as_bytes().to_vec();
        writer.put(ticket, owner, Kind::ImageKey, tag, value)
    };
    match (local, in_kbs) {
        (Some(kek), true) => Ok((kek, id, Outcome::Present)),
        (Some(kek), false) => {
            put(&kek).await.context("store the image key in the KBS")?;
            Ok((kek, id, Outcome::Stored))
        }
        (None, true) => bail!(
            "the KBS holds image key {tag:?}, and this computer has no copy of it. Run one of \
             these:\n  \
             triton machine image push --image-key-file <file-with-the-key> <image>\n  \
             triton machine image push --image-key <new-name> <image>"
        ),
        (None, false) => {
            // The local copy comes first, so a failed KBS write is retried with the same key.
            let kek = Kek::generate()?;
            let place = keys.put(owner, tag, &kek)?;
            put(&kek).await.with_context(|| {
                format!(
                    "store the new image key in the KBS. The key is saved {place}; run the push \
                     again to store it"
                )
            })?;
            Ok((kek, id, Outcome::Created(place)))
        }
    }
}

/// Opens a verified KBS session and resolves the key that a push encrypts with.
pub async fn resolve(client: &Client, args: &KeyArgs) -> anyhow::Result<ImageKey> {
    check_tag(&args.image_key)?;
    let s = crate::secret::Session::open(client, &args.trust).await?;
    let keys = Keys::os(root()?, args.store.image_key_store);
    let (kek, id, outcome) = ensure(
        &keys,
        &s.writer,
        &s.ticket,
        &s.owner,
        &args.image_key,
        args.image_key_file.as_deref(),
    )
    .await?;
    match outcome {
        Outcome::Present => {}
        Outcome::Stored => eprintln!("stored image key {id} in KBS series {}", s.series),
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
    })
}

/// One key tag: whether this computer and the KBS hold it.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct Listed {
    pub tag: String,
    pub id: String,
    pub local: bool,
    /// The store of the local copy: `keyring` or `file`.
    pub store: Option<&'static str>,
    pub kbs: bool,
}

/// The local key tags of `owner` and the image-key tags that the KBS lists.
pub async fn list(
    keys: &Keys,
    writer: &Writer,
    ticket: &str,
    owner: &str,
) -> anyhow::Result<Vec<Listed>> {
    let remote = listed(writer, ticket, owner).await?;
    let local = {
        let _lock = lock(keys.root(), owner).await?;
        keys.tags(owner)?
    };
    let all: BTreeSet<&String> = remote.iter().chain(local.keys()).collect();
    all.into_iter()
        .map(|tag| {
            Ok(Listed {
                id: key_id(owner, tag)?.to_string(),
                local: local.contains_key(tag),
                store: local.get(tag).copied(),
                kbs: remote.contains(tag),
                tag: tag.clone(),
            })
        })
        .collect()
}

fn local_tags(root: &Path, owner: &str) -> anyhow::Result<BTreeSet<String>> {
    ensure!(
        write::valid_owner(owner),
        "owner {owner:?} is not a valid account ID"
    );
    let dir = root.join(owner);
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(e).with_context(|| format!("read {}", dir.display())),
    };
    let mut tags = BTreeSet::new();
    for entry in entries {
        let name = entry?.file_name();
        if let Some(tag) = name.to_str().and_then(|n| n.strip_suffix(".key"))
            && write::valid_name(tag)
        {
            tags.insert(tag.to_owned());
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
    let keys = Keys::os(root()?, args.store.image_key_store);
    let keys = list(&keys, &s.writer, &s.ticket, &s.owner).await?;
    Ok((s.series, keys))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kbs::write::double;
    use std::io::Write as _;
    use std::sync::Arc;
    use store::save_new;
    use store::tests::{A, Fake};

    /// The file store only, so no test reaches the OS credential store.
    fn files(root: &Path) -> Keys {
        store::tests::keys(root, Mode::File, &Arc::new(Fake::default())).0
    }

    fn kek(b: u8) -> Kek {
        Kek::from_slice(&[b; 32]).unwrap()
    }

    fn stored(store: &double::Store, tag: &str) -> Option<Vec<u8>> {
        let key = (A.to_owned(), "image-key".to_owned(), tag.to_owned());
        store.lock().unwrap().get(&key).cloned()
    }

    #[tokio::test]
    async fn a_first_push_creates_saves_and_stores_the_key() {
        let root = tempfile::tempdir().unwrap();
        let (w, store) = double::writer().await;
        let t = double::ticket(A);
        let keys = files(root.path());
        let (kek, id, outcome) = ensure(&keys, &w, &t, A, DEFAULT_TAG, None).await.unwrap();
        let path = root.path().join(A).join("default.key");
        assert_eq!(outcome, Outcome::Created(Place::File(path.clone())));
        assert_eq!(id.as_str(), format!("kbs:///{A}/image-key/default"));
        assert_eq!(std::fs::read(&path).unwrap(), kek.as_bytes());
        assert_eq!(stored(&store, "default").unwrap(), kek.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(&root.path().join(A)), 0o700);
        }
        // The next push finds both copies and writes nothing.
        store.lock().unwrap().clear();
        let key = (A.to_owned(), "image-key".to_owned(), "default".to_owned());
        store.lock().unwrap().insert(key, vec![9; 32]);
        let (again, _, outcome) = ensure(&keys, &w, &t, A, DEFAULT_TAG, None).await.unwrap();
        assert_eq!(outcome, Outcome::Present);
        assert_eq!(again.as_bytes(), kek.as_bytes());
        assert_eq!(stored(&store, "default").unwrap(), vec![9; 32]);
    }

    #[tokio::test]
    async fn a_local_key_missing_from_the_kbs_is_stored() {
        let root = tempfile::tempdir().unwrap();
        let (w, store) = double::writer().await;
        let t = double::ticket(A);
        let path = key_path(root.path(), A, "v2").unwrap();
        save_new(&path, &kek(7)).unwrap();
        let keys = files(root.path());
        let (kek, _, outcome) = ensure(&keys, &w, &t, A, "v2", None).await.unwrap();
        assert_eq!(outcome, Outcome::Stored);
        assert_eq!(kek.as_bytes(), &[7; 32]);
        assert_eq!(stored(&store, "v2").unwrap(), vec![7; 32]);
    }

    #[tokio::test]
    async fn a_key_made_elsewhere_is_never_overwritten() {
        let root = tempfile::tempdir().unwrap();
        let (w, store) = double::writer().await;
        let t = double::ticket(A);
        let key = (A.to_owned(), "image-key".to_owned(), "default".to_owned());
        store.lock().unwrap().insert(key, vec![5; 32]);
        let keys = files(root.path());
        let e = ensure(&keys, &w, &t, A, DEFAULT_TAG, None)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(
            e.contains("this computer has no copy")
                && e.contains("push --image-key-file <file-with-the-key> <image>")
                && e.contains("push --image-key <new-name> <image>"),
            "{e}"
        );
        assert_eq!(stored(&store, "default").unwrap(), vec![5; 32]);
        assert!(!root.path().join(A).join("default.key").exists());
        // The holder of that key passes it as a file, and nothing is written.
        let file = root.path().join("ci.key");
        save_new(&file, &kek(5)).unwrap();
        let (kek, _, outcome) = ensure(&keys, &w, &t, A, DEFAULT_TAG, Some(&file))
            .await
            .unwrap();
        assert_eq!((outcome, kek.as_bytes()), (Outcome::Present, &[5; 32]));
    }

    #[tokio::test]
    async fn a_key_file_replaces_the_local_store() {
        let root = tempfile::tempdir().unwrap();
        let (w, store) = double::writer().await;
        let t = double::ticket(A);
        let file = root.path().join("ci.key");
        save_new(&file, &kek(3)).unwrap();
        let keys = files(root.path());
        let (kek, _, outcome) = ensure(&keys, &w, &t, A, "ci", Some(&file)).await.unwrap();
        assert_eq!((outcome, kek.as_bytes()), (Outcome::Stored, &[3; 32]));
        assert_eq!(stored(&store, "ci").unwrap(), vec![3; 32]);
        assert!(!root.path().join(A).join("ci.key").exists());
        // A missing key file is an error, never a new key.
        let missing = root.path().join("missing.key");
        let e = ensure(&keys, &w, &t, A, "ci2", Some(&missing)).await;
        assert!(e.is_err());
        assert!(stored(&store, "ci2").is_none());
    }

    #[tokio::test]
    async fn ensure_uses_the_keyring() {
        let root = tempfile::tempdir().unwrap();
        let (w, store) = double::writer().await;
        let t = double::ticket(A);
        let fake = Arc::new(Fake::default());
        let (keys, warnings) = store::tests::keys(root.path(), Mode::Auto, &fake);
        // A first push saves the new key in the keyring only.
        let (kek, _, outcome) = ensure(&keys, &w, &t, A, "v1", None).await.unwrap();
        assert_eq!(outcome, Outcome::Created(Place::Keyring));
        assert_eq!(
            &fake.keys.lock().unwrap()[&format!("{A}/v1")],
            kek.as_bytes()
        );
        assert_eq!(stored(&store, "v1").unwrap(), kek.as_bytes());
        assert!(!root.path().join(A).join("v1.key").exists());
        // The next push reads it back and writes nothing.
        let (again, _, outcome) = ensure(&keys, &w, &t, A, "v1", None).await.unwrap();
        assert_eq!(
            (outcome, again.as_bytes()),
            (Outcome::Present, kek.as_bytes())
        );
        // A keyring key that the KBS lacks is stored there.
        fake.keys.lock().unwrap().insert(format!("{A}/v2"), [8; 32]);
        let (k, _, outcome) = ensure(&keys, &w, &t, A, "v2", None).await.unwrap();
        assert_eq!((outcome, k.as_bytes()), (Outcome::Stored, &[8; 32]));
        // A KBS key with no local copy stops the push, and nothing is written.
        let key = (A.to_owned(), "image-key".to_owned(), "v3".to_owned());
        store.lock().unwrap().insert(key, vec![5; 32]);
        assert!(ensure(&keys, &w, &t, A, "v3", None).await.is_err());
        assert!(!fake.keys.lock().unwrap().contains_key(&format!("{A}/v3")));
        assert!(warnings.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn ensure_falls_back_to_a_file_without_a_keyring() {
        let root = tempfile::tempdir().unwrap();
        let (w, store) = double::writer().await;
        let t = double::ticket(A);
        let fake = Arc::new(Fake {
            unavailable: true,
            ..Fake::default()
        });
        let (keys, warnings) = store::tests::keys(root.path(), Mode::Auto, &fake);
        let (kek, _, outcome) = ensure(&keys, &w, &t, A, DEFAULT_TAG, None).await.unwrap();
        let path = root.path().join(A).join("default.key");
        assert_eq!(outcome, Outcome::Created(Place::File(path.clone())));
        assert_eq!(std::fs::read(&path).unwrap(), kek.as_bytes());
        assert_eq!(stored(&store, "default").unwrap(), kek.as_bytes());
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

    #[test]
    fn tags_follow_the_kbs_names() {
        for good in ["default", "v2", "2026.12", "a_b-c"] {
            key_id(A, good).unwrap();
        }
        for bad in ["", "Default", ".x", "-x", "a/b", "../x", &"a".repeat(64)] {
            assert!(key_id(A, bad).is_err(), "{bad}");
            assert!(key_path(Path::new("/r"), A, bad).is_err(), "{bad}");
        }
        assert!(key_path(Path::new("/r"), "../x", "default").is_err());
    }

    #[tokio::test]
    async fn a_kbs_without_the_image_key_type_is_named() {
        use axum::routing::{get, put};
        // A KBS release that lists resources and knows no image-key type.
        let app = axum::Router::new()
            .route(
                "/triton/v1/resource/{owner}",
                get(|| async { axum::Json(serde_json::json!({"resources": []})) }),
            )
            .route(
                "/triton/v1/resource/{owner}/{kind}/{tag}",
                put(|| async { axum::http::StatusCode::NOT_FOUND }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let w = Writer::with_client(&format!("http://{addr}"), reqwest::Client::new());
        let root = tempfile::tempdir().unwrap();
        let t = double::ticket(A);
        let e = ensure(&files(root.path()), &w, &t, A, DEFAULT_TAG, None).await;
        let e = format!("{:#}", e.err().unwrap());
        assert!(e.contains("does not store image keys yet"), "{e}");
        assert!(e.contains("run the push again"), "{e}");
        // The key stays on disk for the next run.
        assert!(root.path().join(A).join("default.key").exists());
    }

    #[tokio::test]
    async fn list_shows_local_and_kbs_tags() {
        let root = tempfile::tempdir().unwrap();
        let (w, store) = double::writer().await;
        let t = double::ticket(A);
        let fake = Arc::new(Fake::default());
        let (keys, _) = store::tests::keys(root.path(), Mode::Auto, &fake);
        ensure(&keys, &w, &t, A, "both", None).await.unwrap();
        save_new(&key_path(root.path(), A, "local").unwrap(), &kek(1)).unwrap();
        for (kind, tag) in [("image-key", "remote"), ("secret", "db")] {
            let key = (A.to_owned(), kind.to_owned(), tag.to_owned());
            store.lock().unwrap().insert(key, vec![1; 32]);
        }
        let got = list(&keys, &w, &t, A).await.unwrap();
        let got: Vec<_> = got
            .iter()
            .map(|l| (l.tag.as_str(), l.store, l.kbs))
            .collect();
        assert_eq!(
            got,
            [
                ("both", Some("keyring"), true),
                ("local", Some("file"), false),
                ("remote", None, true)
            ]
        );
    }

    #[test]
    fn the_key_flags_default_to_the_default_tag() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            key: KeyArgs,
        }
        if std::env::var_os("TRITON_IMAGE_KEY").is_none() {
            assert_eq!(
                Cli::try_parse_from(["t"]).unwrap().key.image_key,
                DEFAULT_TAG
            );
        }
        if std::env::var_os("TRITON_IMAGE_KEY_STORE").is_none() {
            let cli = Cli::try_parse_from(["t"]).unwrap();
            assert_eq!(cli.key.store.image_key_store, Mode::Auto);
        }
        let cli = Cli::try_parse_from(["t", "--image-key-store", "file"]).unwrap();
        assert_eq!(cli.key.store.image_key_store, Mode::File);
        assert!(Cli::try_parse_from(["t", "--image-key-store", "sops"]).is_err());
        let cli = Cli::try_parse_from(["t", "--image-key", "v2", "--image-key-file", "/k"]);
        let cli = cli.unwrap();
        assert_eq!(cli.key.image_key, "v2");
        assert_eq!(cli.key.image_key_file.as_deref(), Some(Path::new("/k")));
    }
}
