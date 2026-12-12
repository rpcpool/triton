//! Runs genpolicy of the pinned Kata release over a rendered Pod, so the customer writes the
//! agent policy on their own machine. genpolicy is part of this binary and runs as a child.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};

use anyhow::{Context as _, bail};

use super::initdata::{self, InitData};
use super::registry::GenpolicyAuth;

/// The Kata release of the genpolicy crate in `Cargo.toml` and of the files in `kata/`.
pub const KATA_VERSION: &str = "4.2.0";
const ANNOTATION: &str = "io.katacontainers.config.hypervisor.cc_init_data";
const INITDATA_FILE: &str = "initdata.toml";
const RULES_FILE: &str = "rules.rego";
/// The policy rules and the default settings of the pinned Kata release.
const RULES: &str = include_str!("kata/rules.rego");
const SETTINGS: &str = include_str!("kata/genpolicy-settings.json");
/// The genpolicy settings drop-in for the scheduler's k3s cluster.
const K3S_SETTINGS: &str = include_str!("k3s.json");
/// The name that this binary runs genpolicy under, as the first word of its arguments.
const CHILD_NAME: &str = "genpolicy";
/// The child gets no variable with this prefix: the API token and the other CLI settings.
const OWN_ENV_PREFIX: &str = "TRITON_";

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

/// True when this process is the genpolicy child that [`Tools::run`] starts.
pub fn invoked_as_child() -> bool {
    is_child_name(std::env::args_os().next().as_deref())
}

fn is_child_name(arg0: Option<&OsStr>) -> bool {
    arg0 == Some(OsStr::new(CHILD_NAME))
}

/// The genpolicy entry point: the upstream program over this process's arguments.
pub async fn child_main() -> ExitCode {
    let config = ::genpolicy::utils::Config::new();
    if config.version {
        println!("genpolicy from Kata {KATA_VERSION}");
        return ExitCode::SUCCESS;
    }
    match ::genpolicy::policy::AgentPolicy::from_files(&config).await {
        Ok(mut policy) => {
            policy.export_policy();
            config.layers_cache.persist();
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("genpolicy: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// The variables of `parent` that the genpolicy child gets: all but the CLI's own.
fn child_env(
    parent: impl Iterator<Item = (OsString, OsString)>,
) -> impl Iterator<Item = (OsString, OsString)> {
    parent.filter(|(name, _)| !name.to_string_lossy().starts_with(OWN_ENV_PREFIX))
}

/// The program that runs as genpolicy.
#[derive(Debug, Clone)]
pub struct Tools {
    program: PathBuf,
}

impl Tools {
    /// This binary. Linux starts the running file itself, whatever its path now holds.
    pub fn own() -> anyhow::Result<Self> {
        let program = if cfg!(target_os = "linux") {
            PathBuf::from("/proc/self/exe")
        } else {
            std::env::current_exe().context("find the triton binary")?
        };
        Ok(Self { program })
    }

    /// Runs genpolicy over `pod.yaml` in `work`. genpolicy rewrites the file with the init-data.
    /// `auth` is the API credential that pulls the image when Docker has none.
    pub async fn run(
        &self,
        work: &Path,
        initdata: &str,
        auth: Option<&GenpolicyAuth<'_>>,
    ) -> anyhow::Result<InitData> {
        self.run_with_env(work, initdata, auth, std::env::vars_os())
            .await
    }

    async fn run_with_env(
        &self,
        work: &Path,
        initdata: &str,
        auth: Option<&GenpolicyAuth<'_>>,
        parent_env: impl Iterator<Item = (OsString, OsString)>,
    ) -> anyhow::Result<InitData> {
        let settings = work.join("settings");
        std::fs::create_dir_all(settings.join("genpolicy-settings.d"))?;
        std::fs::write(settings.join("genpolicy-settings.json"), SETTINGS)?;
        std::fs::write(
            settings.join("genpolicy-settings.d").join("k3s.json"),
            K3S_SETTINGS,
        )?;
        let rules = work.join(RULES_FILE);
        std::fs::write(&rules, RULES)?;
        std::fs::write(work.join(INITDATA_FILE), initdata)?;
        let mut command = tokio::process::Command::new(&self.program);
        command
            .arg0(CHILD_NAME)
            .current_dir(work)
            .arg(format!("--initdata-path={INITDATA_FILE}"))
            .arg("-y")
            .arg("pod.yaml")
            .arg("-p")
            .arg(&rules)
            .arg("-j")
            .arg(&settings)
            .stdin(Stdio::null())
            .env_clear()
            .envs(child_env(parent_env));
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
    use sha2::{Digest as _, Sha384};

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

    #[test]
    fn the_kata_files_are_the_ones_of_the_pinned_release() {
        let sha384 = |text: &str| hex::encode(Sha384::digest(text.as_bytes()));
        assert_eq!(
            sha384(RULES),
            "b7589ec709de58cc0d489f06018f98e53918b67a8ddba1f416279bcfab24f32e\
             9142448e8cf8a10ae71e06d7c8f9bcc1"
        );
        assert_eq!(
            sha384(SETTINGS),
            "0999b5f0580d5452d0217d81462ec4c53527fa3633531f4d49f1a147ccd6b723\
             4b8d9719dc287f1dc925de752de23bfc"
        );
    }

    #[test]
    fn only_the_exact_name_genpolicy_is_the_child() {
        let child = |arg0: &str| is_child_name(Some(OsStr::new(arg0)));
        assert!(child("genpolicy"));
        for other in [
            "triton",
            "/usr/bin/genpolicy",
            "genpolicy ",
            "Genpolicy",
            "",
        ] {
            assert!(!child(other), "{other:?}");
        }
        assert!(!is_child_name(None));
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

    #[cfg(unix)]
    fn write_script(path: &Path, script: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(path, script).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn env(vars: &[(&str, &str)]) -> impl Iterator<Item = (OsString, OsString)> {
        let own = |(k, v): &(&str, &str)| (OsString::from(k), OsString::from(v));
        vars.iter().map(own).collect::<Vec<_>>().into_iter()
    }

    /// Runs a stand-in genpolicy that records its environment, its folder and its input files.
    #[cfg(unix)]
    #[tokio::test]
    async fn genpolicy_gets_the_api_credential_only_when_it_is_given() {
        let tools_dir = tempfile::tempdir().unwrap();
        // It reads only the config in its work folder, never the one of the test's caller.
        let script = "#!/bin/sh\nprintf '%s' \"${DOCKER_CONFIG-unset}\" > seen-dir\n\
                      cat docker/config.json > seen-config 2>/dev/null\n\
                      /usr/bin/env > seen-env\nprintf '%s\\n' \"$@\" > seen-args\n\
                      cat <&0 > seen-stdin\nexit 1\n";
        let bin = tools_dir.path().join("genpolicy");
        write_script(&bin, script);
        let tools = Tools { program: bin };
        let parent = [
            ("PATH", "/usr/bin:/bin"),
            ("HOME", "/home/someone"),
            ("DOCKER_CONFIG", "/home/someone/.docker-own"),
            ("TRITON_TOKEN", "api-token"),
            ("TRITON_API", "https://api.example"),
            ("TRITON_BROKER_KEY", "broker"),
        ];
        let run = async |auth: Option<&GenpolicyAuth<'_>>| {
            let work = tempfile::tempdir().unwrap();
            // The stand-in exits 1, so the run fails after it recorded its environment.
            let ran = tools.run_with_env(work.path(), "init", auth, env(&parent));
            assert!(ran.await.is_err());
            let read = |name: &str| std::fs::read_to_string(work.path().join(name)).unwrap();
            let seen = (read("seen-dir"), read("seen-config"), read("seen-env"));
            // The child starts in the work folder, with the compiled-in files and no input.
            let args = read("seen-args");
            let rules = work.path().join(RULES_FILE);
            let settings = work.path().join("settings");
            let want = format!(
                "--initdata-path=initdata.toml\n-y\npod.yaml\n-p\n{}\n-j\n{}\n",
                rules.display(),
                settings.display()
            );
            assert_eq!(args, want);
            assert_eq!(read(RULES_FILE), RULES);
            assert_eq!(read("settings/genpolicy-settings.json"), SETTINGS);
            assert_eq!(read("settings/genpolicy-settings.d/k3s.json"), K3S_SETTINGS);
            assert_eq!(
                (read("initdata.toml"), read("seen-stdin")),
                ("init".into(), String::new())
            );
            (seen, work)
        };
        let api = fallback();
        let ((dir, config, vars), work) = run(Some(&GenpolicyAuth::only(&api))).await;
        assert_eq!(Path::new(&dir), work.path().join("docker"));
        assert!(config.contains("registry.ontriton.io") && config.contains("YXBpOnM="));
        // The child keeps the caller's variables, but none of the CLI's own.
        assert!(vars.contains("HOME=/home/someone\n") && vars.contains("PATH=/usr/bin:/bin\n"));
        assert!(
            !vars.contains("TRITON_") && !vars.contains("api-token"),
            "{vars}"
        );
        // Without the credential genpolicy keeps the caller's Docker config.
        let ((dir, config, vars), _work) = run(None).await;
        assert_eq!(
            (dir.as_str(), config.as_str()),
            ("/home/someone/.docker-own", "")
        );
        assert!(!vars.contains("TRITON_"), "{vars}");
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

    /// The triton binary that `cargo build -p triton` puts in a folder above the test binary.
    fn built_cli() -> Tools {
        let test = std::env::current_exe().unwrap();
        let built = test.ancestors().map(|dir| dir.join("triton"));
        let program = built.take(6).find(|p| p.is_file());
        let program = program.expect("run `cargo build -p triton` first");
        Tools { program }
    }

    /// The base init-data and the Pod of one machine that runs `image`.
    fn machine(image: &str, owner: &str) -> (String, String) {
        use crate::machine::{kbs, template};
        let v = template::Values {
            image,
            owner,
            ..template::tests::values()
        };
        let cert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
        let kbs_at = kbs::Kbs::new("https://kbs-a.ontriton.io", cert.into(), true).unwrap();
        let base = kbs::initdata_toml(v.id, Some(OWNER), Some(&kbs_at)).unwrap();
        (base, template::fill(&v).unwrap())
    }

    const OWNER: &str = "6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10";

    async fn run_real(tools: &Tools, (base, pod): &(String, String)) -> InitData {
        let work = tempfile::tempdir().unwrap();
        std::fs::write(work.path().join("pod.yaml"), pod).unwrap();
        let init = tools.run(work.path(), base, None).await.unwrap();
        let out = std::fs::read_to_string(work.path().join("pod.yaml")).unwrap();
        assert!(out.contains("m-0123456789abcdef") && !out.contains("${INIT_DATA}"));
        init
    }

    async fn busybox() -> String {
        let resolver = crate::machine::registry::Resolver::new().unwrap();
        resolver.resolve("busybox:1.37", None).await.unwrap().0
    }

    /// Needs the built triton binary and network access to Docker Hub.
    #[tokio::test]
    #[ignore]
    async fn real_genpolicy_makes_init_data_the_scheduler_accepts() {
        use crate::machine::template;
        let (tools, image) = (built_cli(), busybox().await);
        let init = run_real(&tools, &machine(&image, "acct-1")).await;
        let doc: toml::Table = init.toml.parse().unwrap();
        let data = doc["data"].as_table().unwrap();
        assert!(data.contains_key("policy.rego"));
        assert_eq!(data["triton.owner"].as_str(), Some(OWNER));
        assert_eq!(data["triton.machine"].as_str(), Some("0123456789abcdef"));
        assert!(data.contains_key("aa.toml") && data.contains_key("cdh.toml"));
        // The CLI renders a stand-in owner, so the owner label must not reach the policy.
        let other = run_real(&tools, &machine(&image, template::OWNER_STAND_IN)).await;
        // genpolicy writes `[data]` keys in hash order, so compare the parsed documents.
        let parse = |t: &str| t.parse::<toml::Table>().unwrap();
        assert_eq!(parse(&init.toml), parse(&other.toml));
    }

    /// The Kata 4.2.0 tools tarball of the upstream release, by its SHA-384.
    const UPSTREAM_TARBALL_SHA384: &str = "1be7c04279d3947259d36c355819965f1156d49e3dda2a63c517e415b809de5f\
                                           7af3b0117b6d8ebdcaba8e2e4eafcc21";

    /// Unpacks the upstream genpolicy binary from the tarball at `tarball` into `dir`, and
    /// checks that the tarball's rules and settings are the compiled-in ones.
    #[cfg(unix)]
    fn upstream(tarball: &Path, dir: &Path) -> Tools {
        use std::io::Read as _;
        use std::os::unix::fs::PermissionsExt as _;
        let bytes = std::fs::read(tarball).unwrap();
        assert_eq!(hex::encode(Sha384::digest(&bytes)), UPSTREAM_TARBALL_SHA384);
        let decoder = zstd::stream::read::Decoder::new(bytes.as_slice()).unwrap();
        let mut found = std::collections::BTreeMap::new();
        for entry in tar::Archive::new(decoder).entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().to_string_lossy().into_owned();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            found.insert(path.trim_start_matches("./").to_owned(), data);
        }
        let share = "opt/kata/share/defaults/kata-containers";
        assert_eq!(found[&format!("{share}/rules.rego")], RULES.as_bytes());
        let settings = &found[&format!("{share}/genpolicy-settings.json")];
        assert_eq!(settings, SETTINGS.as_bytes());
        let program = dir.join("genpolicy");
        std::fs::write(&program, &found["opt/kata/bin/genpolicy"]).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        Tools { program }
    }

    /// Needs TRITON_KATA_TARBALL, the built triton binary and network access to Docker Hub.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[tokio::test]
    #[ignore]
    async fn genpolicy_in_this_binary_writes_the_policy_of_the_upstream_binary() {
        let tarball = std::env::var("TRITON_KATA_TARBALL").expect("TRITON_KATA_TARBALL");
        let dir = tempfile::tempdir().unwrap();
        let theirs = upstream(Path::new(&tarball), dir.path());
        let input = machine(&busybox().await, "acct-1");
        let (ours, theirs) = (
            run_real(&built_cli(), &input).await,
            run_real(&theirs, &input).await,
        );
        let parse = |t: &str| t.parse::<toml::Table>().unwrap();
        let (ours, theirs) = (parse(&ours.toml), parse(&theirs.toml));
        let policy = |doc: &toml::Table| doc["data"]["policy.rego"].as_str().unwrap().to_owned();
        assert_eq!(policy(&ours).as_bytes(), policy(&theirs).as_bytes());
        assert!(policy(&ours).len() > 50_000);
        assert_eq!(ours, theirs);
    }
}
