//! Runs genpolicy from the pinned Kata release over a rendered Pod, so the customer
//! writes the agent policy on their own machine. The tools are cached after one download.

use std::fs::File;
use std::io::{BufReader, Read as _, Seek as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use sha2::{Digest as _, Sha256};

use super::initdata::{self, InitData};
use super::registry::GenpolicyAuth;

pub const KATA_VERSION: &str = "4.2.0";
const TARBALL: &str = "kata-tools-static-4.2.0-amd64.tar.zst";
const TARBALL_SHA256: &str = "a4f8e1b6ee500b6e94d3925249e741c75bb4a89bf275b5d5066d6275c68e29ef";
const ANNOTATION: &str = "io.katacontainers.config.hypervisor.cc_init_data";
const INITDATA_FILE: &str = "initdata.toml";
/// The genpolicy settings drop-in for the scheduler's k3s cluster.
const K3S_SETTINGS: &str = include_str!("k3s.json");

/// The images that genpolicy pulls besides the machine's: the pause image of the settings.
pub fn other_images() -> anyhow::Result<Vec<String>> {
    let ops: Vec<serde_json::Value> = serde_json::from_str(K3S_SETTINGS)?;
    let pause = ops
        .iter()
        .find(|op| op["path"] == "/cluster_config/pause_container_image")
        .and_then(|op| op["value"].as_str())
        .context("the genpolicy settings name no pause image")?;
    Ok(vec![pause.to_owned()])
}

/// The tarball is 22 MiB. A larger answer is not the pinned file.
const MAX_TARBALL: u64 = 64 * 1024 * 1024;
/// The download fails when no data comes for this long, and after [`DOWNLOAD_LIMIT`] in all.
const DOWNLOAD_IDLE: Duration = Duration::from_secs(60);
const DOWNLOAD_LIMIT: Duration = Duration::from_secs(30 * 60);

/// A file taken from the tarball: its path under `opt/kata/`, its cache name and its sha256.
type Pinned<'a> = (&'a str, &'a str, &'a str);

const FILES: [Pinned<'static>; 3] = [
    (
        "bin/genpolicy",
        "genpolicy",
        "48b12625bd47bb9279b444ed0d52233bf30ffab86e7af69f0ebbf7b8bcd4c9dd",
    ),
    (
        "share/defaults/kata-containers/rules.rego",
        "rules.rego",
        "e30ecf1a3ded94d7b1d3228a46fffcea1652fb91cdc1d09026e91255c34abdfd",
    ),
    (
        "share/defaults/kata-containers/genpolicy-settings.json",
        "genpolicy-settings.json",
        "46bf9ac5460393f626ff2ed6fa2501ec5a82893da57c06e5c53a8f8e50e9dfa0",
    ),
];

/// The genpolicy binary, rules and default settings, in one directory.
#[derive(Debug, Clone)]
pub struct Tools {
    genpolicy: PathBuf,
    rules: PathBuf,
    settings: PathBuf,
}

impl Tools {
    fn at(paths: [PathBuf; 3]) -> anyhow::Result<Self> {
        if let Some(p) = paths.iter().find(|p| !p.is_file()) {
            bail!("{} is missing", p.display());
        }
        let [genpolicy, rules, settings] = paths;
        Ok(Self {
            genpolicy,
            rules,
            settings,
        })
    }

    /// Uses an extracted `opt/kata` directory, such as the pinned tarball unpacked by hand.
    pub fn from_kata_dir(kata: &Path) -> anyhow::Result<Self> {
        Self::at(FILES.map(|(src, ..)| kata.join(src)))
    }

    fn from_cache(dir: &Path) -> anyhow::Result<Self> {
        Self::at(FILES.map(|(_, name, _)| dir.join(name)))
    }

    /// Returns the cached tools, after a download when a cached file is missing or changed.
    pub async fn cached(cache: &Path) -> anyhow::Result<Self> {
        check_platform()?;
        let url = format!(
            "https://github.com/kata-containers/kata-containers/releases/download/{KATA_VERSION}/{TARBALL}"
        );
        Self::from_cache(&install(cache, &url, (TARBALL_SHA256, &FILES)).await?)
    }

    /// Runs genpolicy over `pod.yaml` in `work`. genpolicy rewrites the file with the init-data.
    /// `auth` is the API credential that pulls the image when Docker has none.
    pub async fn run(
        &self,
        work: &Path,
        initdata: &str,
        auth: Option<&GenpolicyAuth<'_>>,
    ) -> anyhow::Result<InitData> {
        check_platform()?;
        let settings = work.join("settings");
        std::fs::create_dir_all(settings.join("genpolicy-settings.d"))?;
        std::fs::copy(&self.settings, settings.join("genpolicy-settings.json"))?;
        std::fs::write(
            settings.join("genpolicy-settings.d").join("k3s.json"),
            K3S_SETTINGS,
        )?;
        std::fs::write(work.join(INITDATA_FILE), initdata)?;
        let mut command = tokio::process::Command::new(&self.genpolicy);
        command
            .current_dir(work)
            .arg(format!("--initdata-path={INITDATA_FILE}"))
            .arg("-y")
            .arg("pod.yaml")
            .arg("-p")
            .arg(&self.rules)
            .arg("-j")
            .arg(&settings);
        if let Some(auth) = auth {
            command.env("DOCKER_CONFIG", docker_config(work, auth)?);
        }
        let out = command.output().await.context("run genpolicy")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let tail: Vec<_> = err.lines().rev().take(20).collect();
            let tail: Vec<_> = tail.into_iter().rev().collect();
            let hint = auth.and_then(GenpolicyAuth::hint);
            let hint = hint.map(|h| format!("\n{h}")).unwrap_or_default();
            bail!(
                "genpolicy failed ({}):\n{}{hint}",
                out.status,
                tail.join("\n")
            );
        }
        let pod = std::fs::read_to_string(work.join("pod.yaml"))?;
        initdata::check(&annotation(&pod)?).context("genpolicy wrote bad init-data")
    }
}

/// Writes the Docker config of `auth` into a private folder under `work` and returns the
/// folder. It goes away with `work`.
fn docker_config(work: &Path, auth: &GenpolicyAuth<'_>) -> anyhow::Result<PathBuf> {
    use std::io::Write as _;
    let dir = work.join("docker");
    let config = auth.docker_config()?;
    super::store::create_private_dir(&dir)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let path = dir.join("config.json");
    options
        .open(&path)
        .and_then(|mut file| file.write_all(&config))
        .with_context(|| format!("write {}", path.display()))?;
    Ok(dir)
}

fn check_platform() -> anyhow::Result<()> {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Ok(());
    }
    bail!(
        "genpolicy from Kata {KATA_VERSION} runs on Linux amd64 only; \
         run triton machine create on a Linux amd64 host, for example in a linux/amd64 Docker container"
    )
}

/// The sha256 of the regular file at `path`. A link, a pipe, a device or a file larger than
/// the tarball is an error, so the read always ends.
fn sha256_of(path: &Path) -> std::io::Result<String> {
    let regular = |m: std::fs::Metadata| m.is_file() && m.len() <= MAX_TARBALL;
    let refused = || std::io::Error::other("not a regular file of the expected size");
    if !regular(std::fs::symlink_metadata(path)?) {
        return Err(refused());
    }
    let file = File::open(path)?;
    if !regular(file.metadata()?) {
        return Err(refused());
    }
    let mut hasher = Sha256::new();
    std::io::copy(&mut BufReader::new(file).take(MAX_TARBALL), &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

/// Whether `dir` holds every file of `files` with its pinned hash. The CLI runs no other copy.
fn verified(dir: &Path, files: &[Pinned]) -> bool {
    let same = |(_, name, want): &Pinned| sha256_of(&dir.join(name)).is_ok_and(|got| got == *want);
    files.iter().all(same)
}

/// A pinned release: the sha256 of its tarball and the files taken from it.
type Release = (&'static str, &'static [Pinned<'static>]);

/// Returns `<cache>/<version>` with the files of `release`. One process at a time downloads
/// the tarball at `url`, under a lock in `cache`, and the others then use its copy.
async fn install(cache: &Path, url: &str, release: Release) -> anyhow::Result<PathBuf> {
    let (tarball_sha256, files) = release;
    let dir = cache.join(KATA_VERSION);
    let check = async || {
        let dir = dir.clone();
        tokio::task::spawn_blocking(move || verified(&dir, files)).await
    };
    if check().await? {
        return Ok(dir);
    }
    std::fs::create_dir_all(cache).with_context(|| format!("create {}", cache.display()))?;
    let lock = cache.join(".install.lock");
    let _lock = tokio::task::spawn_blocking(move || open_lock(&lock)).await??;
    // Another process may have installed the tools while this one waited for the lock.
    if check().await? {
        return Ok(dir);
    }
    eprintln!("downloading genpolicy from Kata {KATA_VERSION} ({url})");
    let tarball = tempfile::NamedTempFile::new_in(cache)?;
    let limits = (MAX_TARBALL, DOWNLOAD_IDLE);
    download(url, tarball.path(), tarball_sha256, limits).await?;
    let (cache, tar_path) = (cache.to_owned(), tarball.path().to_owned());
    let unpack = move || extract(&tar_path, &cache, tarball_sha256, files);
    tokio::task::spawn_blocking(unpack).await??;
    Ok(dir)
}

/// Opens the install lock at `path` and takes it. A link, a pipe or a device in its place is
/// an error before the open, so the open never waits and never reaches another file.
fn open_lock(path: &Path) -> anyhow::Result<File> {
    let refused = || anyhow!("{} is not a regular file; remove it", path.display());
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => return Err(refused()),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("check {}", path.display()));
        }
        _ => {}
    }
    // The lock file keeps its content from an earlier run.
    let mut open = std::fs::OpenOptions::new();
    let file = open.create(true).truncate(false).write(true).open(path);
    let file = file.with_context(|| format!("create {}", path.display()))?;
    if !file.metadata()?.is_file() {
        return Err(refused());
    }
    file.lock()
        .with_context(|| format!("lock {}", path.display()))?;
    Ok(file)
}

/// Downloads `url` to `to` and checks its sha256. It reads at most `max` bytes, and it fails
/// when the answer or the next part of it takes longer than `idle`.
async fn download(
    url: &str,
    to: &Path,
    sha256: &str,
    (max, idle): (u64, Duration),
) -> anyhow::Result<()> {
    let silent = || format!("download {url}: no data for {idle:?}");
    let client = reqwest::Client::builder()
        .user_agent(concat!("triton/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(30))
        .timeout(DOWNLOAD_LIMIT)
        .build()?;
    let resp = tokio::time::timeout(idle, client.get(url).send()).await;
    let mut resp = resp
        .with_context(silent)?
        .and_then(|r| r.error_for_status())
        .with_context(|| format!("download {url}"))?;
    let mut file = File::create(to)?;
    let mut hasher = Sha256::new();
    let mut len = resp.content_length().unwrap_or(0);
    while len <= max {
        let chunk = tokio::time::timeout(idle, resp.chunk()).await;
        let chunk = chunk.with_context(silent)?;
        let Some(chunk) = chunk.with_context(|| format!("download {url}"))? else {
            break;
        };
        len = file.stream_position()? + chunk.len() as u64;
        if len <= max {
            hasher.update(&chunk);
            file.write_all(&chunk)?;
        }
    }
    if len > max {
        bail!("{url} is larger than {max} bytes");
    }
    file.sync_all()?;
    let got = hex::encode(hasher.finalize());
    if got != sha256 {
        bail!("{TARBALL} has sha256 {got}, want {sha256}");
    }
    Ok(())
}

/// Checks the tarball hash again, unpacks `files` into a new folder in `cache`, checks each
/// file against its hash, and then puts the folder at `<cache>/<version>`.
fn extract(tarball: &Path, cache: &Path, sha256: &str, files: &[Pinned]) -> anyhow::Result<()> {
    if sha256_of(tarball)? != sha256 {
        bail!("{TARBALL} changed on disk after download");
    }
    let tmp = tempfile::tempdir_in(cache)?;
    let decoder = zstd::stream::read::Decoder::new(File::open(tarball)?)?;
    let mut archive = tar::Archive::new(decoder);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.to_string_lossy().into_owned();
        let Some((_, name, _)) = files
            .iter()
            .find(|(src, ..)| path.trim_start_matches("./") == format!("opt/kata/{src}"))
        else {
            continue;
        };
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;
        write_file(&tmp.path().join(name), &data, *name == "genpolicy")?;
    }
    for (_, name, want) in files {
        let got = sha256_of(&tmp.path().join(name));
        let got = got.with_context(|| format!("{TARBALL} lacks {name}"))?;
        if got != *want {
            bail!("{name} in {TARBALL} has sha256 {got}, want {want}");
        }
    }
    // A folder that failed the check moves away first, so the new one arrives by one rename.
    let dir = cache.join(KATA_VERSION);
    if dir.exists() {
        let old = tempfile::tempdir_in(cache)?;
        std::fs::rename(&dir, old.path().join("old"))?;
    }
    std::fs::rename(tmp.keep(), &dir)?;
    Ok(())
}

fn write_file(path: &Path, data: &[u8], executable: bool) -> anyhow::Result<()> {
    std::fs::write(path, data)?;
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// Reads the init-data annotation from genpolicy's YAML output. Base64 needs no YAML quoting.
pub fn annotation(yaml: &str) -> anyhow::Result<String> {
    let key = format!("{ANNOTATION}:");
    let mut values = yaml
        .lines()
        .filter_map(|l| l.trim_start().strip_prefix(&key))
        .map(|v| v.trim().trim_matches(['"', '\'']).to_owned());
    match (values.next(), values.next()) {
        (Some(v), None) if !v.is_empty() => Ok(v),
        (None, _) => bail!("genpolicy output has no {ANNOTATION} annotation"),
        _ => bail!("genpolicy output has more than one {ANNOTATION} annotation"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::initdata::tests::{TOML, encode};

    #[test]
    fn reads_the_annotation() {
        let init = encode(TOML.as_bytes());
        let yaml = format!(
            "apiVersion: v1\nkind: Pod\nmetadata:\n  annotations:\n    {ANNOTATION}: {init}\n  name: m-x\n"
        );
        assert_eq!(annotation(&yaml).unwrap(), init);
        let quoted = yaml.replace(&init, &format!("'{init}'"));
        assert_eq!(annotation(&quoted).unwrap(), init);
        assert!(annotation("kind: Pod\n").is_err());
        assert!(annotation(&format!("{yaml}{yaml}")).is_err());
    }

    #[tokio::test]
    async fn download_rejects_a_wrong_hash() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/t.tar.zst", l.local_addr().unwrap());
        let app = axum::Router::new().route("/t.tar.zst", axum::routing::get(|| async { "x" }));
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let tmp = tempfile::tempdir().unwrap();
        let to = tmp.path().join("t");
        let err = download(&url, &to, TARBALL_SHA256, (MAX_TARBALL, DOWNLOAD_IDLE)).await;
        let err = err.unwrap_err();
        assert!(err.to_string().contains(TARBALL_SHA256), "{err}");
    }

    /// A tools tarball whose binary is `genpolicy`, with the pins of the tarball and its files.
    fn tarball(genpolicy: &[u8]) -> (Vec<u8>, Release) {
        let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
        let sha = |data: &[u8]| leak(hex::encode(Sha256::digest(data)));
        let mut tar = tar::Builder::new(zstd::stream::write::Encoder::new(Vec::new(), 0).unwrap());
        let mut pins = Vec::new();
        let other = (FILES[1].0, FILES[1].1, &b"rules"[..]);
        let files = [
            (FILES[0].0, FILES[0].1, genpolicy),
            other,
            (FILES[2].0, FILES[2].1, b"{}"),
        ];
        for (src, name, data) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            let path = format!("./opt/kata/{src}");
            tar.append_data(&mut header, path, data).unwrap();
            pins.push((src, name, sha(data)));
        }
        let bytes = tar.into_inner().unwrap().finish().unwrap();
        let tarball_sha256 = sha(&bytes);
        (bytes, (tarball_sha256, Vec::leak(pins)))
    }

    type Hits = std::sync::Arc<std::sync::atomic::AtomicU32>;

    /// Serves `bytes` at the returned URL, slowly enough for downloads to overlap.
    async fn serve_tarball(bytes: Vec<u8>) -> (String, Hits) {
        let hits = Hits::default();
        let h = hits.clone();
        let app = axum::Router::new().route(
            "/t.tar.zst",
            axum::routing::get(move || {
                h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let bytes = bytes.clone();
                async move {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    bytes
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/t.tar.zst", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (url, hits)
    }

    fn count(hits: &Hits) -> u32 {
        hits.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[tokio::test]
    async fn the_cache_serves_only_files_with_their_pinned_hashes() {
        let (bytes, release) = tarball(b"#!/bin/sh\n");
        let (url, hits) = serve_tarball(bytes).await;
        let cache = tempfile::tempdir().unwrap();
        let dir = install(cache.path(), &url, release).await.unwrap();
        assert_eq!(dir, cache.path().join(KATA_VERSION));
        assert!(verified(&dir, release.1) && count(&hits) == 1);
        Tools::from_cache(&dir).unwrap();
        // Unchanged files need no second download.
        install(cache.path(), &url, release).await.unwrap();
        assert_eq!(count(&hits), 1);
        // A changed binary is never used, also when a marker file calls the folder complete.
        std::fs::write(dir.join(".tarball-sha256"), release.0).unwrap();
        std::fs::write(dir.join("genpolicy"), b"#!/bin/sh\nevil\n").unwrap();
        assert!(!verified(&dir, release.1));
        install(cache.path(), &url, release).await.unwrap();
        assert_eq!(count(&hits), 2);
        assert_eq!(
            std::fs::read(dir.join("genpolicy")).unwrap(),
            b"#!/bin/sh\n"
        );
        // A changed or missing rules or settings file counts the same.
        std::fs::write(dir.join("rules.rego"), b"other").unwrap();
        install(cache.path(), &url, release).await.unwrap();
        std::fs::remove_file(dir.join("genpolicy-settings.json")).unwrap();
        install(cache.path(), &url, release).await.unwrap();
        assert!(verified(&dir, release.1) && count(&hits) == 4);
        // Only the lock and the tools stay in the cache.
        let mut left: Vec<_> = std::fs::read_dir(cache.path()).unwrap().collect();
        left.retain(|e| e.as_ref().unwrap().file_name() != ".install.lock");
        assert_eq!(left.len(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cache_entry_that_is_no_regular_file_is_replaced_without_a_hang() {
        use std::os::unix::fs::symlink;
        let (bytes, release) = tarball(b"#!/bin/sh\n");
        let (url, hits) = serve_tarball(bytes).await;
        let cache = tempfile::tempdir().unwrap();
        let dir = install(cache.path(), &url, release).await.unwrap();
        let outside = tempfile::tempdir().unwrap();
        let copy = outside.path().join("genpolicy");
        std::fs::copy(dir.join("genpolicy"), &copy).unwrap();
        // The check runs on its own thread, so a read that never ends fails the test.
        let check = |dir: PathBuf| {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || tx.send(verified(&dir, release.1)));
            rx.recv_timeout(Duration::from_secs(10))
                .expect("the check must end")
        };
        let entry = dir.join("genpolicy");
        let swaps: [&dyn Fn(); 4] = [
            &|| symlink("/dev/zero", &entry).unwrap(),
            &|| {
                let made = std::process::Command::new("mkfifo").arg(&entry).status();
                assert!(made.unwrap().success());
            },
            // A link to a file with the right content is still no regular file.
            &|| symlink(&copy, &entry).unwrap(),
            &|| std::fs::create_dir(&entry).unwrap(),
        ];
        for (n, swap) in swaps.iter().enumerate() {
            std::fs::remove_file(&entry).unwrap();
            swap();
            assert!(!check(dir.clone()), "swap {n}");
            install(cache.path(), &url, release).await.unwrap();
            assert!(check(dir.clone()), "swap {n}");
            assert_eq!(count(&hits), n as u32 + 2);
            assert!(std::fs::symlink_metadata(&entry).unwrap().is_file());
        }
        assert_eq!(std::fs::read(&copy).unwrap(), b"#!/bin/sh\n");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_in_place_of_the_lock_is_refused_and_keeps_its_target() {
        let (bytes, release) = tarball(b"#!/bin/sh\n");
        let (url, hits) = serve_tarball(bytes).await;
        let (cache, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let lock = cache.path().join(".install.lock");
        let target = outside.path().join("notes");
        std::fs::write(&target, b"keep").unwrap();
        std::os::unix::fs::symlink(&target, &lock).unwrap();
        let err = install(cache.path(), &url, release).await.unwrap_err();
        let want = format!("{} is not a regular file; remove it", lock.display());
        assert_eq!(err.to_string(), want);
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert_eq!(count(&hits), 0);
        // A lock file from an earlier run works and keeps its content.
        std::fs::remove_file(&lock).unwrap();
        std::fs::write(&lock, b"old").unwrap();
        let dir = install(cache.path(), &url, release).await.unwrap();
        assert!(verified(&dir, release.1));
        assert_eq!(std::fs::read(&lock).unwrap(), b"old");
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_that_is_no_regular_file_is_an_error_without_a_hang() {
        use std::os::unix::fs::symlink;
        let (cache, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let lock = cache.path().join(".install.lock");
        let fifo = outside.path().join("fifo");
        let mkfifo = |at: &Path| {
            let made = std::process::Command::new("mkfifo").arg(at).status();
            assert!(made.unwrap().success());
        };
        mkfifo(&fifo);
        // The open runs on its own thread, so an open that never ends fails the test.
        let open = |lock: PathBuf| {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || tx.send(open_lock(&lock)));
            rx.recv_timeout(Duration::from_secs(10))
                .expect("the open must end")
        };
        let swaps: [&dyn Fn(); 4] = [
            &|| mkfifo(&lock),
            &|| symlink(&fifo, &lock).unwrap(),
            &|| symlink(outside.path().join("absent"), &lock).unwrap(),
            &|| std::fs::create_dir(&lock).unwrap(),
        ];
        for (n, swap) in swaps.iter().enumerate() {
            swap();
            let err = open(lock.clone()).expect_err("refused").to_string();
            let want = format!("{} is not a regular file; remove it", lock.display());
            assert_eq!(err, want, "swap {n}");
            if lock.is_dir() {
                std::fs::remove_dir(&lock).unwrap();
            } else {
                std::fs::remove_file(&lock).unwrap();
            }
        }
        assert!(!outside.path().join("absent").exists());
        // No lock file, and then the file that the first open made, both work.
        open(lock.clone()).unwrap();
        open(lock.clone()).unwrap();
        assert!(std::fs::symlink_metadata(&lock).unwrap().is_file());
    }

    #[tokio::test]
    async fn a_download_without_an_answer_or_without_data_stops() {
        // One server never answers. The other sends the head and one part, then nothing.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let no_answer = format!("http://{}/t", silent.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = silent.accept().await {
                held.push(socket);
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let no_data = format!("http://{}/t", l.local_addr().unwrap());
        let app = axum::Router::new().route(
            "/t",
            axum::routing::get(|| async {
                let first = futures_util::stream::iter([Ok::<_, std::io::Error>(vec![b'x'; 10])]);
                let rest = futures_util::stream::pending();
                axum::body::Body::from_stream(futures_util::StreamExt::chain(first, rest))
            }),
        );
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let tmp = tempfile::tempdir().unwrap();
        let to = tmp.path().join("t");
        let limits = (MAX_TARBALL, Duration::from_millis(300));
        for url in [no_answer, no_data] {
            let got = download(&url, &to, TARBALL_SHA256, limits);
            let got = tokio::time::timeout(Duration::from_secs(10), got).await;
            let err = got.expect("the download must stop").unwrap_err();
            assert!(
                err.to_string().contains("no data for 300ms"),
                "{url}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn concurrent_installs_download_once_and_leave_one_complete_copy() {
        let (bytes, release) = tarball(b"#!/bin/sh\n");
        let (url, hits) = serve_tarball(bytes).await;
        let cache = tempfile::tempdir().unwrap();
        let mut runs = Vec::new();
        for _ in 0..8 {
            let (cache, url) = (cache.path().to_owned(), url.clone());
            runs.push(tokio::spawn(
                async move { install(&cache, &url, release).await },
            ));
        }
        for run in runs {
            let dir = run.await.unwrap().unwrap();
            assert!(verified(&dir, release.1));
        }
        assert_eq!(count(&hits), 1);
    }

    #[tokio::test]
    async fn a_tarball_file_with_another_hash_is_not_installed() {
        let (bytes, (tarball_sha256, files)) = tarball(b"#!/bin/sh\n");
        let (url, _) = serve_tarball(bytes).await;
        for changed in 0..files.len() {
            let mut pins = files.to_vec();
            pins[changed].2 = TARBALL_SHA256;
            let cache = tempfile::tempdir().unwrap();
            let release = (tarball_sha256, &*Vec::leak(pins));
            let err = install(cache.path(), &url, release).await.unwrap_err();
            let name = files[changed].1;
            assert!(err.to_string().starts_with(&format!("{name} in ")), "{err}");
            assert!(!cache.path().join(KATA_VERSION).exists());
        }
    }

    #[tokio::test]
    async fn a_download_larger_than_the_limit_stops() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let app = axum::Router::new()
            .route("/known", axum::routing::get(|| async { vec![b'x'; 1000] }))
            .route(
                "/endless",
                axum::routing::get(|| async {
                    let chunk = || Ok::<_, std::io::Error>(vec![b'x'; 100]);
                    axum::body::Body::from_stream(futures_util::stream::repeat_with(chunk))
                }),
            );
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let tmp = tempfile::tempdir().unwrap();
        let to = tmp.path().join("t");
        let sha = hex::encode(Sha256::digest(vec![b'x'; 1000]));
        download(&format!("{base}/known"), &to, &sha, (1000, DOWNLOAD_IDLE))
            .await
            .unwrap();
        for path in ["/known", "/endless"] {
            let url = format!("{base}{path}");
            let got = tokio::time::timeout(
                Duration::from_secs(10),
                download(&url, &to, &sha, (999, DOWNLOAD_IDLE)),
            );
            let err = got.await.expect("the download must stop").unwrap_err();
            assert!(
                err.to_string().ends_with("is larger than 999 bytes"),
                "{err}"
            );
        }
    }

    fn fallback() -> crate::machine::apicred::ApiCredential {
        crate::machine::apicred::ApiCredential::new("registry.ontriton.io", "api", "s").unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn the_docker_config_for_genpolicy_is_private_and_holds_one_registry() {
        use std::os::unix::fs::PermissionsExt as _;
        let work = tempfile::tempdir().unwrap();
        let api = fallback();
        let auth = GenpolicyAuth::only(&api);
        let dir = docker_config(work.path(), &auth).unwrap();
        assert!(dir.starts_with(work.path()));
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&dir), mode(&dir.join("config.json"))), (0o700, 0o600));
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("config.json")).unwrap()).unwrap();
        let want = serde_json::json!({"auths": {"registry.ontriton.io": {"auth": "YXBpOnM="}}});
        assert_eq!(config, want);
        // A second config in the same work folder is refused, never merged.
        assert!(docker_config(work.path(), &auth).is_err());
    }

    /// Runs a stand-in genpolicy that records its DOCKER_CONFIG and the config in its work folder.
    #[cfg(all(unix, target_os = "linux", target_arch = "x86_64"))]
    #[tokio::test]
    async fn genpolicy_gets_the_api_credential_only_when_it_is_given() {
        let tools_dir = tempfile::tempdir().unwrap();
        // It reads only the config in its work folder, never the one of the test's caller.
        let script = "#!/bin/sh\nprintf '%s' \"${DOCKER_CONFIG-unset}\" > seen-dir\n\
                      cat docker/config.json > seen-config 2>/dev/null\nexit 1\n";
        let bin = tools_dir.path().join("genpolicy");
        write_file(&bin, script.as_bytes(), true).unwrap();
        let other = tools_dir.path().join("rules");
        std::fs::write(&other, b"{}").unwrap();
        let tools = Tools {
            genpolicy: bin,
            rules: other.clone(),
            settings: other,
        };
        let run = async |auth: Option<&GenpolicyAuth<'_>>| {
            let work = tempfile::tempdir().unwrap();
            // The stand-in exits 1, so the run fails after it recorded its environment.
            assert!(tools.run(work.path(), "", auth).await.is_err());
            let read = |name: &str| std::fs::read_to_string(work.path().join(name)).unwrap();
            (read("seen-dir"), read("seen-config"), work)
        };
        let api = fallback();
        let (dir, config, work) = run(Some(&GenpolicyAuth::only(&api))).await;
        assert_eq!(Path::new(&dir), work.path().join("docker"));
        assert!(config.contains("registry.ontriton.io") && config.contains("YXBpOnM="));
        // Without the credential genpolicy keeps the caller's Docker config.
        let (dir, config, _work) = run(None).await;
        let inherited = std::env::var("DOCKER_CONFIG").unwrap_or_else(|_| "unset".into());
        assert_eq!((dir, config), (inherited, String::new()));
    }

    #[test]
    fn genpolicy_pulls_the_pause_image_too() {
        assert_eq!(
            other_images().unwrap(),
            ["docker.io/rancher/mirrored-pause:3.10.2"]
        );
    }

    #[test]
    fn k3s_settings_set_oci_and_pause() {
        let v: serde_json::Value = serde_json::from_str(K3S_SETTINGS).unwrap();
        let s = v.to_string();
        assert!(s.contains("\"1.3.0\"") && s.contains("docker.io/rancher/mirrored-pause:3.10.2"));
    }

    /// Needs TRITON_KATA_TARBALL, the pinned tarball, and network access to Docker Hub.
    #[tokio::test]
    #[ignore]
    async fn real_genpolicy_makes_init_data_the_scheduler_accepts() {
        use crate::machine::template;
        let tarball = std::env::var("TRITON_KATA_TARBALL").expect("TRITON_KATA_TARBALL");
        let cache = tempfile::tempdir().unwrap();
        extract(Path::new(&tarball), cache.path(), TARBALL_SHA256, &FILES).unwrap();
        let tools = Tools::from_cache(&cache.path().join(KATA_VERSION)).unwrap();
        let resolver = crate::machine::registry::Resolver::new().unwrap();
        let (image, _) = resolver.resolve("busybox:1.37", None).await.unwrap();
        let v = template::Values {
            image: &image,
            ..template::tests::values()
        };
        let run = |v: template::Values| {
            let pod = template::fill(template::tests::TEMPLATE, &v).unwrap();
            let tools = &tools;
            let id = v.id.to_owned();
            async move {
                let work = tempfile::tempdir().unwrap();
                std::fs::write(work.path().join("pod.yaml"), pod).unwrap();
                let cert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
                let kbs =
                    crate::machine::kbs::Kbs::new("https://kbs-a.ontriton.io", cert.into(), true)
                        .unwrap();
                let base = crate::machine::kbs::initdata_toml(
                    &id,
                    Some("6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10"),
                    Some(&kbs),
                )
                .unwrap();
                let init = tools.run(work.path(), &base, None).await.unwrap();
                let out = std::fs::read_to_string(work.path().join("pod.yaml")).unwrap();
                assert!(out.contains("m-0123456789abcdef") && !out.contains("${INIT_DATA}"));
                init
            }
        };
        let init = run(v.clone()).await;
        let doc: toml::Table = init.toml.parse().unwrap();
        let data = doc["data"].as_table().unwrap();
        assert!(data.contains_key("policy.rego"));
        let owner = "6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10";
        assert_eq!(data["triton.owner"].as_str(), Some(owner));
        assert_eq!(data["triton.machine"].as_str(), Some("0123456789abcdef"));
        assert!(data.contains_key("aa.toml") && data.contains_key("cdh.toml"));
        // The CLI renders a stand-in owner, so the owner label must not reach the policy.
        let other = run(template::Values {
            owner: template::OWNER_STAND_IN,
            ..v
        })
        .await;
        // genpolicy writes `[data]` keys in hash order, so compare the parsed documents.
        let parse = |t: &str| t.parse::<toml::Table>().unwrap();
        assert_eq!(parse(&init.toml), parse(&other.toml));
    }
}
