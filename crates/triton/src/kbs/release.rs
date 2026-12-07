//! KBS release measurements from signed release assets. `measurements.json` counts only when
//! `SHA256SUMS` lists its hash and the release workflow of this repository signed `SHA256SUMS`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, bail, ensure};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use triton_attest::allowlist::check_release_tag;
use triton_attest::{Allowlist, AllowlistEntry, GuestPolicy, Product};

use sigstore_verify::trust_root::TrustedRoot;

use super::sigstore::{self, GITHUB_ACTIONS_ISSUER, Signer};

/// The repository whose `kbs-release.yml` workflow signs KBS releases.
pub const REPOSITORY: &str = "rpcpool/triton";
/// GitHub's numeric ID of [`REPOSITORY`].
pub const REPOSITORY_ID: &str = "1482033464";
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

/// A release's `measurements.json`: one MEASUREMENT per vCPU type and the launch policy.
#[derive(Deserialize)]
struct ImageMeasurements {
    measurements: BTreeMap<String, String>,
    launch: Launch,
}

#[derive(Deserialize)]
struct Launch {
    policy: GuestPolicy,
}

/// The CPU product of a measured vCPU type. The launcher runs `EPYC-<product>` on each product.
fn product(vcpu_type: &str) -> Option<Product> {
    match vcpu_type {
        "EPYC-Milan" => Some(Product::Milan),
        "EPYC-Genoa" => Some(Product::Genoa),
        "EPYC-Turin" => Some(Product::Turin),
        _ => None,
    }
}

/// Parses a `measurements.json` that is already verified for `tag`.
pub fn parse_measurements(tag: &str, raw: &[u8]) -> anyhow::Result<Vec<(Measured, GuestPolicy)>> {
    check_release_tag(tag)?;
    let image: ImageMeasurements =
        serde_json::from_slice(raw).context("parse measurements.json")?;
    image.launch.policy.check_confidential()?;
    let mut out = Vec::new();
    for (cpu, m) in &image.measurements {
        let Some(product) = product(cpu) else {
            continue;
        };
        let mut measurement = [0u8; 48];
        if m.len() != 96 || m.bytes().any(|b| b.is_ascii_uppercase()) {
            bail!("the {cpu} MEASUREMENT is not 96 lowercase hex characters");
        }
        hex::decode_to_slice(m, &mut measurement)
            .with_context(|| format!("the {cpu} MEASUREMENT"))?;
        let measured = Measured {
            release: tag.to_owned(),
            product,
            measurement,
        };
        out.push((measured, image.launch.policy));
    }
    ensure!(
        !out.is_empty(),
        "measurements.json holds no MEASUREMENT for a known CPU"
    );
    Ok(out)
}

/// The hash that `SHA256SUMS` lists for `name`. It must list the name exactly once.
fn listed_sha256(sums: &[u8], name: &str) -> anyhow::Result<String> {
    let text = std::str::from_utf8(sums).context("SHA256SUMS is not text")?;
    let mut found = None;
    for line in text.lines() {
        let Some((hash, file)) = line.split_once("  ").or_else(|| line.split_once(" *")) else {
            continue;
        };
        if file == name {
            ensure!(found.is_none(), "SHA256SUMS lists {name} twice");
            ensure!(
                hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "SHA256SUMS has a bad hash for {name}"
            );
            found = Some(hash.to_owned());
        }
    }
    found.with_context(|| format!("SHA256SUMS does not list {name}"))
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
    let want = listed_sha256(sums, "measurements.json")?;
    ensure!(
        hex::encode(Sha256::digest(measurements)) == want,
        "the {tag} measurements.json does not match its signed SHA256SUMS"
    );
    parse_measurements(tag, measurements)
}

/// Reads and verifies the assets of every tag from `dir/<tag>/`. It never trusts an earlier check.
pub fn load(dir: &Path, tags: &[String]) -> anyhow::Result<Releases> {
    ensure!(
        !tags.is_empty(),
        "name the KBS releases to accept with --release, such as --release kbs-v0.1.0"
    );
    let root = sigstore::trusted_root()?;
    let mut releases = Vec::new();
    let mut measured = Vec::new();
    for tag in tags {
        check_release_tag(tag)?;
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
        let [sums, bundle, json] = [read(ASSETS[0])?, read(ASSETS[1])?, read(ASSETS[2])?];
        for (m, policy) in verify_assets(tag, &sums, &bundle, &json, &root)? {
            releases.push(AllowlistEntry {
                release: tag.clone(),
                measurement: m.measurement,
                policy,
            });
            measured.push(m);
        }
    }
    Ok(Releases {
        allowlist: Allowlist {
            version: 1,
            releases,
        },
        measured,
    })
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
    let measured = verify_assets(
        tag,
        &assets[0],
        &assets[1],
        &assets[2],
        &sigstore::trusted_root()?,
    )?;
    let folder = dir.join(tag);
    std::fs::create_dir_all(&folder).with_context(|| format!("create {}", folder.display()))?;
    for (name, bytes) in ASSETS.iter().zip(&assets) {
        let path = folder.join(name);
        std::fs::write(&path, bytes).with_context(|| format!("write {}", path.display()))?;
    }
    Ok(measured.into_iter().map(|(m, _)| m).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn sha256sums_must_list_the_file_once() {
        let h = "ab".repeat(32);
        let sums = format!("{h}  OVMF.fd\n{h}  measurements.json\n");
        assert_eq!(
            listed_sha256(sums.as_bytes(), "measurements.json").unwrap(),
            h
        );
        let twice = format!("{sums}{h}  measurements.json\n");
        assert!(listed_sha256(twice.as_bytes(), "measurements.json").is_err());
        assert!(listed_sha256(format!("{h}  x.json\n").as_bytes(), "measurements.json").is_err());
        let upper = format!("{}  measurements.json\n", h.to_uppercase());
        assert!(listed_sha256(upper.as_bytes(), "measurements.json").is_err());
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
        let bundle = include_bytes!("testdata/sigstore/goreleaser-checksums.txt.sigstore.json");
        let err = verify_assets(TAG, sums.as_bytes(), bundle, json.as_bytes(), &root).unwrap_err();
        assert!(format!("{err:#}").contains("cosign bundle"), "{err:#}");
        let blob = include_bytes!("testdata/sigstore/goreleaser-checksums.txt");
        assert!(verify_assets(TAG, blob, bundle, json.as_bytes(), &root).is_err());
        assert_eq!(
            signer(TAG).san(),
            "https://github.com/rpcpool/triton/.github/workflows/kbs-release.yml@refs/tags/kbs-v0.1.0"
        );
    }

    #[test]
    fn load_needs_a_release_and_its_files() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load(dir.path(), &[]).is_err());
        let err = load(dir.path(), &[TAG.into()]).unwrap_err();
        assert!(format!("{err:#}").contains("fetch-release"), "{err:#}");
        assert!(load(dir.path(), &["../x".into()]).is_err());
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
