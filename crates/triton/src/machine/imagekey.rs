//! The image key: a 32-byte key that wraps the layer keys of the images you push. It lives in
//! a local file and at `kbs:///<owner>/image-key/<tag>`, where an attested machine reads it.
//! The KBS never returns a value to the CLI, so the local file is the only copy you can read.

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail, ensure};
use triton_machine_image::encrypt::{Kek, KeyId};
use zeroize::Zeroizing;

use crate::kbs::verify::TrustArgs;
use crate::kbs::write::{self, IMAGE_KEY_LEN, Kind, Writer};
use crate::machine::api::Client;

/// The key generation that a push uses without `--image-key`.
pub const DEFAULT_TAG: &str = "default";

#[derive(clap::Args, Debug, Clone)]
pub struct KeyArgs {
    /// The image key generation, [a-z0-9][a-z0-9._-]{0,62}. A new tag starts a new key; images
    /// pushed with an older tag keep their key.
    #[arg(
        long = "image-key",
        env = "TRITON_IMAGE_KEY",
        value_name = "TAG",
        default_value = DEFAULT_TAG,
        verbatim_doc_comment
    )]
    pub image_key: String,
    /// Read the image key from this file instead of the local key store: exactly 32 raw bytes,
    /// mode 0600. For CI.
    #[arg(
        long = "image-key-file",
        env = "TRITON_IMAGE_KEY_FILE",
        value_name = "PATH",
        verbatim_doc_comment
    )]
    pub image_key_file: Option<PathBuf>,
    #[command(flatten)]
    pub trust: TrustArgs,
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
    /// A new key was saved at this path and stored in the KBS.
    Created(PathBuf),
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

/// Saves `kek` at `path` with mode 0600. An existing file wins: its key comes back instead.
fn save_new(path: &Path, kek: Kek) -> anyhow::Result<Kek> {
    let dir = path.parent().context("the key path has no folder")?;
    super::store::create_private_dir(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)
        .with_context(|| format!("create a file in {}", dir.display()))?;
    tmp.write_all(kek.as_bytes())?;
    tmp.as_file().sync_all()?;
    match tmp.persist_noclobber(path) {
        Ok(_) => Ok(kek),
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => read_key(path),
        Err(e) => Err(e.error).with_context(|| format!("write {}", path.display())),
    }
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
    root: &Path,
    writer: &Writer,
    ticket: &str,
    owner: &str,
    tag: &str,
    file: Option<&Path>,
) -> anyhow::Result<(Kek, KeyId, Outcome)> {
    let id = key_id(owner, tag)?;
    let path = key_path(root, owner, tag)?;
    let _lock = lock(root, owner).await?;
    let local = match file {
        Some(f) => Some(read_key(f)?),
        None if path.exists() => Some(read_key(&path)?),
        None => None,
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
            "the KBS already holds image key {id}, and this computer has no copy of it at {}. \
             It was created elsewhere. Pass that key with --image-key-file, or start a new key \
             generation with --image-key <new-tag>",
            path.display()
        ),
        (None, false) => {
            // The file comes first, so a failed KBS write is retried with the same key.
            let kek = save_new(&path, Kek::generate()?)?;
            put(&kek).await.with_context(|| {
                format!(
                    "store the new image key in the KBS. The key is saved at {}; run the push \
                     again to store it",
                    path.display()
                )
            })?;
            Ok((kek, id, Outcome::Created(path)))
        }
    }
}

/// Opens a verified KBS session and resolves the key that a push encrypts with.
pub async fn resolve(client: &Client, args: &KeyArgs) -> anyhow::Result<ImageKey> {
    check_tag(&args.image_key)?;
    let s = crate::secret::Session::open(client, &args.trust).await?;
    let (kek, id, outcome) = ensure(
        &root()?,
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
        Outcome::Created(p) => eprintln!(
            "created image key {id} in KBS series {} and saved it at {}. Keep that file: \
             without it, new pushes need a new key tag. Images already pushed keep working",
            s.series,
            p.display()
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
    pub kbs: bool,
}

/// The local key tags of `owner` and the image-key tags that the KBS lists.
pub async fn list(
    root: &Path,
    writer: &Writer,
    ticket: &str,
    owner: &str,
) -> anyhow::Result<Vec<Listed>> {
    let remote = listed(writer, ticket, owner).await?;
    let local = local_tags(root, owner)?;
    remote
        .union(&local)
        .map(|tag| {
            Ok(Listed {
                id: key_id(owner, tag)?.to_string(),
                local: local.contains(tag),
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
    pub trust: TrustArgs,
}

/// `triton machine image key list`.
pub async fn run_list(client: &Client, args: &ListArgs) -> anyhow::Result<(String, Vec<Listed>)> {
    let s = crate::secret::Session::open(client, &args.trust).await?;
    let keys = list(&root()?, &s.writer, &s.ticket, &s.owner).await?;
    Ok((s.series, keys))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kbs::write::double;

    const A: &str = "6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10";

    fn stored(store: &double::Store, tag: &str) -> Option<Vec<u8>> {
        let key = (A.to_owned(), "image-key".to_owned(), tag.to_owned());
        store.lock().unwrap().get(&key).cloned()
    }

    #[tokio::test]
    async fn a_first_push_creates_saves_and_stores_the_key() {
        let root = tempfile::tempdir().unwrap();
        let (w, store) = double::writer().await;
        let t = double::ticket(A);
        let (kek, id, outcome) = ensure(root.path(), &w, &t, A, DEFAULT_TAG, None)
            .await
            .unwrap();
        let path = root.path().join(A).join("default.key");
        assert_eq!(outcome, Outcome::Created(path.clone()));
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
        let (again, _, outcome) = ensure(root.path(), &w, &t, A, DEFAULT_TAG, None)
            .await
            .unwrap();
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
        save_new(&path, Kek::from_slice(&[7; 32]).unwrap()).unwrap();
        let (kek, _, outcome) = ensure(root.path(), &w, &t, A, "v2", None).await.unwrap();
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
        let e = ensure(root.path(), &w, &t, A, DEFAULT_TAG, None)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(
            e.contains("created elsewhere")
                && e.contains("--image-key-file")
                && e.contains("--image-key <new-tag>"),
            "{e}"
        );
        assert_eq!(stored(&store, "default").unwrap(), vec![5; 32]);
        assert!(!root.path().join(A).join("default.key").exists());
        // The holder of that key passes it as a file, and nothing is written.
        let file = root.path().join("ci.key");
        save_new(&file, Kek::from_slice(&[5; 32]).unwrap()).unwrap();
        let (kek, _, outcome) = ensure(root.path(), &w, &t, A, DEFAULT_TAG, Some(&file))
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
        save_new(&file, Kek::from_slice(&[3; 32]).unwrap()).unwrap();
        let (kek, _, outcome) = ensure(root.path(), &w, &t, A, "ci", Some(&file))
            .await
            .unwrap();
        assert_eq!((outcome, kek.as_bytes()), (Outcome::Stored, &[3; 32]));
        assert_eq!(stored(&store, "ci").unwrap(), vec![3; 32]);
        assert!(!root.path().join(A).join("ci.key").exists());
        // A missing key file is an error, never a new key.
        let missing = root.path().join("missing.key");
        let e = ensure(root.path(), &w, &t, A, "ci2", Some(&missing)).await;
        assert!(e.is_err());
        assert!(stored(&store, "ci2").is_none());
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
        save_new(&p, Kek::from_slice(&[1; 32]).unwrap()).unwrap();
        let kept = save_new(&p, Kek::from_slice(&[2; 32]).unwrap()).unwrap();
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
        let e = ensure(root.path(), &w, &t, A, DEFAULT_TAG, None).await;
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
        ensure(root.path(), &w, &t, A, "both", None).await.unwrap();
        save_new(
            &key_path(root.path(), A, "local").unwrap(),
            Kek::from_slice(&[1; 32]).unwrap(),
        )
        .unwrap();
        for (kind, tag) in [("image-key", "remote"), ("secret", "db")] {
            let key = (A.to_owned(), kind.to_owned(), tag.to_owned());
            store.lock().unwrap().insert(key, vec![1; 32]);
        }
        let got = list(root.path(), &w, &t, A).await.unwrap();
        let got: Vec<_> = got
            .iter()
            .map(|l| (l.tag.as_str(), l.local, l.kbs))
            .collect();
        assert_eq!(
            got,
            [
                ("both", true, true),
                ("local", true, false),
                ("remote", false, true)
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
        let cli = Cli::try_parse_from(["t", "--image-key", "v2", "--image-key-file", "/k"]);
        let cli = cli.unwrap();
        assert_eq!(cli.key.image_key, "v2");
        assert_eq!(cli.key.image_key_file.as_deref(), Some(Path::new("/k")));
    }
}
