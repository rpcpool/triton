//! KBS release measurements from signed release assets. `measurements.json` counts only when
//! `SHA256SUMS` lists its hash and the release workflow of this repository signed `SHA256SUMS`.

use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, ensure};
use sha2::Digest as _;
use triton_attest::allowlist::check_release_tag;
use triton_attest::release::{Measurements, listed_measurements};
use triton_attest::{Allowlist, AllowlistEntry, GuestPolicy, Product};

use triton_release::sigstore::{self, GITHUB_ACTIONS_ISSUER, Signer, TrustedRoot};

/// The repository whose `kbs-release.yml` workflow signs KBS releases.
pub const REPOSITORY: &str = triton_attest::authority::REPOSITORY;
/// GitHub's numeric ID of [`REPOSITORY`].
pub const REPOSITORY_ID: &str = triton_attest::authority::REPOSITORY_ID;
/// The release assets that `fetch-release` saves and every check reads.
pub const ASSETS: [&str; 3] = [
    "SHA256SUMS",
    "SHA256SUMS.sigstore.json",
    "measurements.json",
];
const MAX_ASSET_LEN: usize = 256 * 1024;
const TIMEOUT: Duration = Duration::from_secs(60);

/// The release workflow run for `tag`, as the signing certificate must name it.
pub fn signer(tag: &str) -> Signer<'_> {
    Signer {
        repository: REPOSITORY,
        repository_id: REPOSITORY_ID,
        workflow: "kbs-release.yml",
        tag,
        issuer: GITHUB_ACTIONS_ISSUER,
    }
}

/// `$XDG_CACHE_HOME/triton/kbs-releases`, or `~/.cache/triton/kbs-releases`.
pub fn default_dir() -> anyhow::Result<PathBuf> {
    Ok(crate::machine::config::xdg_dir("XDG_CACHE_HOME", ".cache")?
        .join("triton")
        .join("kbs-releases"))
}

/// The release folder: `dir`, or [`default_dir`] when it is unset or empty.
pub fn dir_or_default(dir: Option<&Path>) -> anyhow::Result<PathBuf> {
    match dir.filter(|d| !d.as_os_str().is_empty()) {
        Some(d) => Ok(d.to_owned()),
        None => default_dir(),
    }
}

/// One allowed MEASUREMENT: the release that publishes it and the CPU product it runs on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Measured {
    pub release: String,
    pub product: Product,
    pub measurement: [u8; 48],
}

/// The MEASUREMENTs of every verified release, with the allowlist that `triton-attest` reads.
#[derive(Debug, Clone)]
pub struct Releases {
    pub allowlist: Allowlist,
    pub measured: Vec<Measured>,
}

impl Releases {
    /// Checks that `release` publishes `measurement` for `product`.
    pub fn check_product(
        &self,
        release: &str,
        measurement: &[u8; 48],
        product: Product,
    ) -> anyhow::Result<()> {
        let ok = self
            .measured
            .iter()
            .any(|m| m.release == release && m.measurement == *measurement && m.product == product);
        ensure!(
            ok,
            "{release} does not publish MEASUREMENT {} for {product}",
            hex::encode(measurement)
        );
        Ok(())
    }
}

/// Parses a `measurements.json` that is already verified for `tag`.
pub fn parse_measurements(tag: &str, raw: &[u8]) -> anyhow::Result<Vec<(Measured, GuestPolicy)>> {
    check_release_tag(tag)?;
    let parsed = Measurements::parse(raw)?;
    Ok(parsed
        .products
        .into_iter()
        .map(|(product, measurement)| {
            let measured = Measured {
                release: tag.to_owned(),
                product,
                measurement,
            };
            (measured, parsed.policy)
        })
        .collect())
}

/// Verifies the three release assets of `tag` and returns its MEASUREMENTs.
pub fn verify_assets(
    tag: &str,
    sums: &[u8],
    bundle: &[u8],
    measurements: &[u8],
    root: &TrustedRoot,
) -> anyhow::Result<Vec<(Measured, GuestPolicy)>> {
    check_release_tag(tag)?;
    sigstore::verify_blob(sums, bundle, &signer(tag), root)
        .with_context(|| format!("the cosign bundle of {tag} SHA256SUMS"))?;
    listed_measurements(sums, measurements)
        .with_context(|| format!("the {tag} measurements.json and its signed SHA256SUMS"))?;
    parse_measurements(tag, measurements)
}

/// The verified signed files of one release: its MEASUREMENTs, and the form that a chain walk reads.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub measured: Vec<(Measured, GuestPolicy)>,
    pub signed: triton_attest::handoff::chain::SignedRelease,
    /// The verified files, in the order of [`ASSETS`].
    pub files: [Vec<u8>; 3],
}

impl Releases {
    /// The releases that a run accepts: each tag with its verified files, in order.
    pub fn of(loaded: &[(String, Loaded)]) -> Self {
        let mut releases = Vec::new();
        let mut measured = Vec::new();
        for (tag, one) in loaded {
            for (m, policy) in &one.measured {
                releases.push(AllowlistEntry {
                    release: tag.clone(),
                    measurement: m.measurement,
                    policy: *policy,
                });
                measured.push(m.clone());
            }
        }
        Self {
            allowlist: Allowlist {
                version: 1,
                releases,
            },
            measured,
        }
    }
}

/// Reads and verifies the assets of `tag` from `dir/<tag>/`. It never trusts an earlier check.
pub fn load(dir: &Path, tag: &str, root: &TrustedRoot) -> anyhow::Result<Loaded> {
    check_release_tag(tag)?;
    let [sums, bundle, json] = read_assets(dir, tag)?;
    let measured = verify_assets(tag, &sums, &bundle, &json, root)?;
    Loaded::of(measured, [sums, bundle, json])
}

impl Loaded {
    /// The release of verified `files`.
    pub fn of(measured: Vec<(Measured, GuestPolicy)>, files: [Vec<u8>; 3]) -> anyhow::Result<Self> {
        let [sums, _, json] = &files;
        Ok(Self {
            measured,
            signed: triton_attest::handoff::chain::SignedRelease {
                sums_sha256: sha2::Sha256::digest(sums).into(),
                measurements: listed_measurements(sums, json)?,
            },
            files,
        })
    }
}

/// Downloads the assets of `tag`, verifies them, and saves them to `dir/<tag>/`.
pub async fn fetch(dir: &Path, tag: &str) -> anyhow::Result<Vec<Measured>> {
    check_release_tag(tag)?;
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::limited(5))
        .timeout(TIMEOUT)
        .build()?;
    let mut assets = Vec::new();
    for name in ASSETS {
        let url = format!("https://github.com/{REPOSITORY}/releases/download/{tag}/{name}");
        assets.push(super::http::get_bounded(&client, &url, MAX_ASSET_LEN).await?);
    }
    keep(dir, tag, &assets)
}

/// Reads the assets of `tag` from the folder `from`, verifies them, and saves them to `dir/<tag>/`.
pub fn import(dir: &Path, tag: &str, from: &Path) -> anyhow::Result<Vec<Measured>> {
    check_release_tag(tag)?;
    let mut assets = Vec::new();
    for name in ASSETS {
        let path = from.join(name);
        let mut bytes = Vec::new();
        File::open(&path)
            .and_then(|f| f.take(MAX_ASSET_LEN as u64 + 1).read_to_end(&mut bytes))
            .with_context(|| format!("read {}", path.display()))?;
        ensure!(
            bytes.len() <= MAX_ASSET_LEN,
            "{} is larger than {MAX_ASSET_LEN} bytes",
            path.display()
        );
        assets.push(bytes);
    }
    keep(dir, tag, &assets)
}

/// Verifies the assets of `tag` and saves them to `dir/<tag>/`.
fn keep(dir: &Path, tag: &str, assets: &[Vec<u8>]) -> anyhow::Result<Vec<Measured>> {
    let root = sigstore::trusted_root()?;
    let measured = verify_assets(tag, &assets[0], &assets[1], &assets[2], &root)?;
    save(dir, tag, assets, |f| verifies(f, tag, &root))?;
    Ok(measured.into_iter().map(|(m, _)| m).collect())
}

/// Whether `folder` holds every release asset. A partial folder is a cache miss.
pub fn complete(folder: &Path) -> bool {
    ASSETS.iter().all(|name| folder.join(name).is_file())
}

/// Writes the assets to a private folder, then renames it to `dir/<tag>` under a per-tag lock.
/// An existing copy stays only if it is complete and `valid`; otherwise the new one replaces it.
pub fn save(
    dir: &Path,
    tag: &str,
    assets: &[Vec<u8>],
    valid: impl Fn(&Path) -> bool,
) -> anyhow::Result<()> {
    check_release_tag(tag)?;
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let tmp = tempfile::Builder::new()
        .prefix(&format!(".{tag}.new."))
        .tempdir_in(dir)
        .with_context(|| format!("create a folder in {}", dir.display()))?;
    for (name, bytes) in ASSETS.iter().zip(assets) {
        let path = tmp.path().join(name);
        std::fs::write(&path, bytes).with_context(|| format!("write {}", path.display()))?;
    }
    let lock_path = lock_path(dir, tag);
    let lock = open_lock(&lock_path)?;
    lock.lock()
        .with_context(|| format!("lock {}", lock_path.display()))?;
    let folder = dir.join(tag);
    if complete(&folder) && valid(&folder) {
        return Ok(());
    }
    // The old copy moves into a private folder that is deleted on drop.
    let old = tempfile::Builder::new()
        .prefix(&format!(".{tag}.old."))
        .tempdir_in(dir)
        .with_context(|| format!("create a folder in {}", dir.display()))?;
    if folder.exists() {
        std::fs::rename(&folder, old.path().join(tag))
            .with_context(|| format!("move the old {} aside", folder.display()))?;
    }
    std::fs::rename(tmp.path(), &folder).with_context(|| format!("save {}", folder.display()))?;
    let _ = tmp.keep();
    Ok(())
}

fn lock_path(dir: &Path, tag: &str) -> PathBuf {
    dir.join(format!(".{tag}.lock"))
}

fn open_lock(path: &Path) -> anyhow::Result<File> {
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("open {}", path.display()))
}

/// The verified files of `tag` from `dir/<tag>/`. A release that is not there is fetched first.
pub async fn signed_or_fetch(
    dir: &Path,
    tag: &str,
) -> anyhow::Result<triton_attest::handoff::chain::SignedRelease> {
    if !complete(&dir.join(tag)) {
        eprintln!("triton: fetching KBS release {tag} into {}", dir.display());
        fetch(dir, tag).await?;
    }
    Ok(load(dir, tag, &sigstore::trusted_root()?)?.signed)
}

/// Reads the assets of `dir/<tag>/` under a shared per-tag lock, so a repair by `save` is never seen half done.
fn read_assets(dir: &Path, tag: &str) -> anyhow::Result<[Vec<u8>; 3]> {
    let path = lock_path(dir, tag);
    // A cache this user cannot write is read unlocked. A mixed read then fails verification.
    let lock = match open_lock(&path) {
        Ok(f) => Some(f),
        Err(_) => File::open(&path).ok(),
    };
    if let Some(f) = &lock {
        f.lock_shared()
            .with_context(|| format!("lock {}", path.display()))?;
    }
    let folder = dir.join(tag);
    let read = |name: &str| {
        let path = folder.join(name);
        std::fs::read(&path).with_context(|| {
            format!(
                "read {}; run `triton kbs fetch-release {tag}` first",
                path.display()
            )
        })
    };
    Ok([read(ASSETS[0])?, read(ASSETS[1])?, read(ASSETS[2])?])
}

/// Whether the saved assets in `folder` verify for `tag`.
fn verifies(folder: &Path, tag: &str, root: &TrustedRoot) -> bool {
    let read = |name: &str| std::fs::read(folder.join(name)).ok();
    match (read(ASSETS[0]), read(ASSETS[1]), read(ASSETS[2])) {
        (Some(sums), Some(bundle), Some(json)) => {
            verify_assets(tag, &sums, &bundle, &json, root).is_ok()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_empty_folder_value_is_the_default_folder() {
        let default = default_dir().unwrap();
        assert_eq!(dir_or_default(None).unwrap(), default);
        assert_eq!(dir_or_default(Some(Path::new(""))).unwrap(), default);
        assert_eq!(
            dir_or_default(Some(Path::new("/m"))).unwrap(),
            Path::new("/m")
        );
    }

    use super::*;
    use sha2::Sha256;
    use triton_attest::testing;

    pub(crate) const TAG: &str = "kbs-v0.1.0";

    pub(crate) fn measurements_json(milan: [u8; 48]) -> String {
        format!(
            r#"{{"artifacts":{{}},"launch":{{"policy":"0x30000","vcpus":4}},"measurements":{{"EPYC-Milan":"{}","EPYC-Turin":"{}","EPYC-v4":"{}"}}}}"#,
            hex::encode(milan),
            hex::encode([0x33; 48]),
            hex::encode([0x44; 48])
        )
    }

    #[test]
    fn measurements_keep_their_product() {
        let m = testing::ReportFields::default().measurement;
        let parsed = parse_measurements(TAG, measurements_json(m).as_bytes()).unwrap();
        assert_eq!(parsed.len(), 2, "EPYC-v4 names no product");
        assert_eq!(parsed[0].0.product, Product::Milan);
        assert_eq!(parsed[0].0.measurement, m);
        assert_eq!(parsed[1].0.product, Product::Turin);
        assert!(parse_measurements("v0.1.0", measurements_json(m).as_bytes()).is_err());
        let debug = measurements_json(m).replace("0x30000", "0xb0000");
        assert!(parse_measurements(TAG, debug.as_bytes()).is_err());
        let none = r#"{"launch":{"policy":"0x30000"},"measurements":{"EPYC-v4":"00"}}"#;
        assert!(parse_measurements(TAG, none.as_bytes()).is_err());
    }

    #[test]
    fn unsigned_or_mismatched_assets_fail() {
        let root = sigstore::trusted_root().unwrap();
        let json = measurements_json(testing::ReportFields::default().measurement);
        let sums = format!(
            "{}  measurements.json\n",
            hex::encode(Sha256::digest(&json))
        );
        // A real GitHub Actions bundle from another repository and workflow.
        let bundle = include_bytes!(
            "../../../triton-release/testdata/goreleaser-checksums.txt.sigstore.json"
        );
        let err = verify_assets(TAG, sums.as_bytes(), bundle, json.as_bytes(), &root).unwrap_err();
        assert!(format!("{err:#}").contains("cosign bundle"), "{err:#}");
        let blob = include_bytes!("../../../triton-release/testdata/goreleaser-checksums.txt");
        assert!(verify_assets(TAG, blob, bundle, json.as_bytes(), &root).is_err());
        assert_eq!(
            signer(TAG).san(),
            "https://github.com/rpcpool/triton/.github/workflows/kbs-release.yml@refs/tags/kbs-v0.1.0"
        );
    }

    #[test]
    fn the_handoff_authority_descriptor_names_this_release_policy() {
        use triton_attest::authority::{self, Authority};
        // The descriptor is recomputed here from the files and constants that the checks use.
        let workflow = include_str!("../../../../.github/workflows/kbs-release.yml");
        let pipeline = authority::pipeline();
        assert_eq!(
            pipeline.trusted_root_sha256,
            hex::encode(sigstore::trusted_root_sha256())
        );
        assert!(workflow.contains(&format!("re='{}'\n", pipeline.tag_pattern)));
        assert_eq!(pipeline.issuer, GITHUB_ACTIONS_ISSUER);
        assert_eq!(pipeline.identity(TAG), signer(TAG).san());
        assert_eq!(pipeline.repository_id, signer(TAG).repository_id);
        assert_eq!(
            pipeline.workflow,
            format!(".github/workflows/{}", signer(TAG).workflow)
        );
        let descriptor = authority::descriptor();
        assert_eq!(
            descriptor.require[0],
            Authority::SigstoreGithubRelease(pipeline)
        );
        // An approval key adds one entry. Without it the sender refuses every upgrade.
        assert_eq!(
            descriptor.require.len(),
            1 + usize::from(authority::APPROVAL_KEY.is_some())
        );
        // The test genesis record carries the hash of this descriptor.
        let record =
            triton_attest::GenesisRecord::from_json(super::super::verify::tests::GENESIS).unwrap();
        assert_eq!(
            record.doc.handoff_authority,
            hex::encode(descriptor.hash().unwrap())
        );
    }

    /// The entries of `dir` other than lock files.
    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| !n.ends_with(".lock"))
            .collect();
        names.sort();
        names
    }

    /// A save whose validity check accepts only assets that are all `byte`.
    fn save_valid(dir: &Path, byte: u8, valid_byte: u8) -> anyhow::Result<()> {
        save(dir, TAG, &vec![vec![byte]; 3], move |f| {
            ASSETS
                .iter()
                .all(|n| std::fs::read(f.join(n)).is_ok_and(|b| b == [valid_byte]))
        })
    }

    fn read_all(folder: &Path) -> Vec<Vec<u8>> {
        ASSETS
            .iter()
            .map(|n| std::fs::read(folder.join(n)).unwrap())
            .collect()
    }

    #[test]
    fn saves_are_whole_and_replace_partial_or_bad_copies() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join(TAG);
        assert!(!complete(&folder));
        // A partial folder from an interrupted older run is a miss, and a save replaces it.
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join(ASSETS[0]), b"old").unwrap();
        assert!(!complete(&folder));
        save_valid(dir.path(), 1, 1).unwrap();
        assert_eq!(read_all(&folder), vec![vec![1u8]; 3]);
        // A complete copy that still verifies stays.
        save_valid(dir.path(), 2, 1).unwrap();
        assert_eq!(read_all(&folder), vec![vec![1u8]; 3]);
        // A complete copy that no longer verifies is replaced by the verified download.
        std::fs::write(folder.join(ASSETS[2]), b"corrupt").unwrap();
        assert!(complete(&folder));
        save_valid(dir.path(), 1, 1).unwrap();
        assert_eq!(read_all(&folder), vec![vec![1u8]; 3]);
        // No private folder is left behind.
        assert_eq!(entries(dir.path()), [TAG]);
        assert!(save(dir.path(), "../x", &[], |_| true).is_err());
    }

    #[test]
    fn concurrent_repairs_of_a_partial_copy_leave_one_complete_copy() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join(TAG);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join(ASSETS[1]), b"partial").unwrap();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let dir = dir.path();
                scope.spawn(move || save_valid(dir, 7, 7).unwrap());
            }
        });
        assert_eq!(read_all(&folder), vec![vec![7u8]; 3]);
        assert_eq!(entries(dir.path()), [TAG]);
    }

    #[test]
    fn readers_never_see_a_repair_half_done() {
        let dir = tempfile::tempdir().unwrap();
        save_valid(dir.path(), 1, 1).unwrap();
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for i in 0..300u32 {
                    // Each save finds the copy invalid and swaps in a new one.
                    save_valid(dir.path(), 1 + (i % 2) as u8, 0).unwrap();
                }
                done.store(true, std::sync::atomic::Ordering::SeqCst);
            });
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                let [a, b, c] = read_assets(dir.path(), TAG).unwrap();
                assert!(a == b && b == c, "assets from two copies");
            }
        });
    }

    #[test]
    fn load_needs_the_files_of_a_release_tag() {
        let dir = tempfile::tempdir().unwrap();
        let root = sigstore::trusted_root().unwrap();
        let err = load(dir.path(), TAG, &root).unwrap_err();
        assert!(format!("{err:#}").contains("fetch-release"), "{err:#}");
        assert!(load(dir.path(), "../x", &root).is_err());
    }

    /// The published kbs-v0.2.2 files: ECDSA P-384 with a SHA-384 Rekor entry.
    const PUBLISHED: &str = "../triton-release/testdata/kbs-v0.2.2";

    fn published() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(PUBLISHED)
    }

    #[test]
    fn a_folder_with_the_published_p384_release_imports() {
        let dir = tempfile::tempdir().unwrap();
        let measured = import(dir.path(), "kbs-v0.2.2", &published()).unwrap();
        let milan = measured
            .iter()
            .find(|m| m.product == Product::Milan)
            .unwrap();
        assert_eq!(
            hex::encode(milan.measurement),
            "06e2c1b85744af4258ff336d0b0534eb9f3b481b2ca8c0add96c492ef9a231b00b6532ac77d4ee550bfd68dd3dcb859b"
        );
        let root = sigstore::trusted_root().unwrap();
        assert!(complete(&dir.path().join("kbs-v0.2.2")));
        load(dir.path(), "kbs-v0.2.2", &root).unwrap();
    }

    #[test]
    fn an_imported_release_must_be_signed_for_its_tag() {
        let dir = tempfile::tempdir().unwrap();
        let err = import(dir.path(), "kbs-v0.2.3", &published()).unwrap_err();
        assert!(format!("{err:#}").contains("identity mismatch"), "{err:#}");
        let empty = tempfile::tempdir().unwrap();
        let err = import(dir.path(), "kbs-v0.2.2", empty.path()).unwrap_err();
        assert!(format!("{err:#}").contains("SHA256SUMS"), "{err:#}");
        assert!(!complete(&dir.path().join("kbs-v0.2.2")));
    }

    #[test]
    fn an_endless_local_file_is_read_only_to_the_bound() {
        let dir = tempfile::tempdir().unwrap();
        let from = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("/dev/zero", from.path().join(ASSETS[0])).unwrap();
        let err = import(dir.path(), "kbs-v0.2.2", from.path()).unwrap_err();
        assert!(format!("{err:#}").contains("larger than"), "{err:#}");
    }

    #[test]
    fn products_bind_to_measurements() {
        let m = testing::ReportFields::default().measurement;
        let measured: Vec<Measured> = parse_measurements(TAG, measurements_json(m).as_bytes())
            .unwrap()
            .into_iter()
            .map(|(m, _)| m)
            .collect();
        let r = Releases {
            allowlist: Allowlist {
                version: 1,
                releases: vec![],
            },
            measured,
        };
        r.check_product(TAG, &m, Product::Milan).unwrap();
        assert!(r.check_product(TAG, &m, Product::Turin).is_err());
        assert!(r.check_product("kbs-v0.2.0", &m, Product::Milan).is_err());
    }
}
