//! Runs genpolicy from the pinned Kata release over a rendered Pod, so the customer
//! writes the agent policy on their own machine. The tools are cached after one download.

use std::fs::File;
use std::io::{BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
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

/// Files taken from the tarball, by their path under `opt/kata/`.
const FILES: [(&str, &str); 3] = [
    ("bin/genpolicy", "genpolicy"),
    ("share/defaults/kata-containers/rules.rego", "rules.rego"),
    (
        "share/defaults/kata-containers/genpolicy-settings.json",
        "genpolicy-settings.json",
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
        Self::at(FILES.map(|(src, _)| kata.join(src)))
    }

    fn from_cache(dir: &Path) -> anyhow::Result<Self> {
        Self::at(FILES.map(|(_, name)| dir.join(name)))
    }

    /// Returns the cached tools, or downloads and checks the pinned tarball first.
    pub async fn cached(cache: &Path) -> anyhow::Result<Self> {
        check_platform()?;
        let dir = cache.join(KATA_VERSION);
        if is_complete(&dir) {
            return Self::from_cache(&dir);
        }
        std::fs::create_dir_all(cache).with_context(|| format!("create {}", cache.display()))?;
        let url = format!(
            "https://github.com/kata-containers/kata-containers/releases/download/{KATA_VERSION}/{TARBALL}"
        );
        eprintln!("downloading genpolicy from Kata {KATA_VERSION} ({url})");
        let tarball = tempfile::NamedTempFile::new_in(cache)?;
        download(&url, tarball.path()).await?;
        let (cache, tar_path) = (cache.to_owned(), tarball.path().to_owned());
        tokio::task::spawn_blocking(move || extract(&tar_path, &cache)).await??;
        Self::from_cache(&dir)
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

fn is_complete(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join(".tarball-sha256")).is_ok_and(|s| s.trim() == TARBALL_SHA256)
        && FILES.iter().all(|(_, f)| dir.join(f).is_file())
}

async fn download(url: &str, to: &Path) -> anyhow::Result<()> {
    let client = reqwest::Client::builder()
        .user_agent(concat!("triton/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(std::time::Duration::from_secs(30))
        .build()?;
    let mut resp = client
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .with_context(|| format!("download {url}"))?;
    let mut file = File::create(to)?;
    let mut hasher = Sha256::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("download {url}"))?
    {
        hasher.update(&chunk);
        file.write_all(&chunk)?;
    }
    file.sync_all()?;
    let got = hex::encode(hasher.finalize());
    if got != TARBALL_SHA256 {
        bail!("{TARBALL} has sha256 {got}, want {TARBALL_SHA256}");
    }
    Ok(())
}

/// Checks the tarball hash again, then unpacks the needed files into `<cache>/<version>`.
fn extract(tarball: &Path, cache: &Path) -> anyhow::Result<()> {
    let mut hasher = Sha256::new();
    std::io::copy(&mut BufReader::new(File::open(tarball)?), &mut hasher)?;
    if hex::encode(hasher.finalize()) != TARBALL_SHA256 {
        bail!("{TARBALL} changed on disk after download");
    }
    let tmp = tempfile::tempdir_in(cache)?;
    let decoder = zstd::stream::read::Decoder::new(File::open(tarball)?)?;
    let mut archive = tar::Archive::new(decoder);
    let mut found = 0;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.to_string_lossy().into_owned();
        let Some((_, name)) = FILES
            .iter()
            .find(|(src, _)| path.trim_start_matches("./") == format!("opt/kata/{src}"))
        else {
            continue;
        };
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;
        write_file(&tmp.path().join(name), &data, *name == "genpolicy")?;
        found += 1;
    }
    if found != FILES.len() {
        bail!("{TARBALL} lacks genpolicy, rules.rego or genpolicy-settings.json");
    }
    std::fs::write(tmp.path().join(".tarball-sha256"), TARBALL_SHA256)?;
    let dir = cache.join(KATA_VERSION);
    if dir.exists() {
        std::fs::remove_dir_all(&dir)?;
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
        let err = download(&url, &tmp.path().join("t")).await.unwrap_err();
        assert!(err.to_string().contains(TARBALL_SHA256), "{err}");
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
        extract(Path::new(&tarball), cache.path()).unwrap();
        let tools = Tools::from_cache(&cache.path().join(KATA_VERSION)).unwrap();
        let resolver = crate::machine::registry::Resolver::new().unwrap();
        let (image, _) = resolver.resolve("busybox:1.37", None).await.unwrap();
        let v = template::Values {
            image: &image,
            ..template::tests::values()
        };
        let run = |v: template::Values| {
            let pod = template::fill(template::TEMPLATE, &v).unwrap();
            let tools = &tools;
            let id = v.id.to_owned();
            async move {
                let work = tempfile::tempdir().unwrap();
                std::fs::write(work.path().join("pod.yaml"), pod).unwrap();
                let cert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
                let kbs =
                    crate::machine::kbs::Kbs::new("https://kbs-a.ontriton.io", cert.into(), true)
                        .unwrap();
                let base =
                    crate::machine::kbs::initdata_toml(&id, Some("acct-1"), Some(&kbs), None)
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
        assert_eq!(data["triton.owner"].as_str(), Some("acct-1"));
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
