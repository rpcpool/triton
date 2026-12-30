//! Runs genpolicy of the pinned Kata release over a rendered Pod, so the customer writes the
//! agent policy on their own machine. genpolicy is part of this binary and runs as a child.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::ExitCode;

use anyhow::{Context as _, bail};

use super::initdata::{self, InitData};
use super::registry::GenpolicyAuth;

mod child;
#[cfg(unix)]
pub use child::invoked_as_child;

/// The Kata release of the genpolicy crate in `Cargo.toml` and of the files in `kata/`.
#[cfg(unix)]
pub const KATA_VERSION: &str = "4.2.0";
pub(super) const ANNOTATION: &str = "io.katacontainers.config.hypervisor.cc_init_data";
const INITDATA_FILE: &str = "initdata.toml";
const RULES_FILE: &str = "rules.rego";
/// The policy rules and the default settings of the pinned Kata release.
const RULES: &str = include_str!("kata/rules.rego");
const SETTINGS: &str = include_str!("kata/genpolicy-settings.json");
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

/// The genpolicy entry point: the upstream program over this process's arguments.
/// `RUST_LOG` selects what it logs to stderr, as upstream does.
#[cfg(unix)]
pub async fn child_main() -> ExitCode {
    env_logger::init();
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

/// The program that runs as genpolicy.
#[derive(Debug, Clone)]
pub struct Tools {
    program: PathBuf,
}

impl Tools {
    /// This binary, which starts as genpolicy under that name.
    pub fn own() -> anyhow::Result<Self> {
        let program = child::own_program().context("find the triton binary")?;
        Ok(Self { program })
    }

    /// Runs genpolicy over `pod.yaml` in `work`. genpolicy rewrites the file with the init-data.
    /// `auth` is the API credential that pulls the image when Docker has none.
    pub async fn run(
        &self,
        work: &Path,
        initdata: &str,
        auth: Option<&GenpolicyAuth<'_>>,
        scratch: bool,
    ) -> anyhow::Result<InitData> {
        self.run_with_env(work, initdata, auth, scratch, std::env::vars_os())
            .await
    }

    async fn run_with_env(
        &self,
        work: &Path,
        initdata: &str,
        auth: Option<&GenpolicyAuth<'_>>,
        scratch: bool,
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
        if scratch {
            // Kata checks incoming mounts against the allowed set. Require the scratch mount too.
            let anchor = r#"    i_cri_type == "container""#;
            if RULES.matches(anchor).count() != 1 {
                bail!("expected one Kata workload rule");
            }
            let guard = r#"
    count([m | m := i_oci.Mounts[_]; m.destination == "/scratch"]) == 1
    some scratch_mount in i_oci.Mounts
    scratch_mount.destination == "/scratch"
    scratch_mount.type_ == "bind"
    some scratch_disk in input.storages
    scratch_disk.mount_point == scratch_mount.source
    scratch_disk.driver in {"blk", "scsi"}
    scratch_disk.driver_options == ["encryption_key=ephemeral", "create_filesystem"]
    scratch_disk.fstype == "ext4""#;
            std::fs::write(&rules, RULES.replace(anchor, &format!("{anchor}{guard}")))?;
        } else {
            std::fs::write(&rules, RULES)?;
        }
        std::fs::write(work.join(INITDATA_FILE), initdata)?;
        let command = child::command(&self.program, work, parent_env)?;
        let mut command = tokio::process::Command::from(command);
        command
            .arg(format!("--initdata-path={INITDATA_FILE}"))
            .arg("-y")
            .arg("pod.yaml")
            .arg("-p")
            .arg(&rules)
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
        let pod_path = work.join("pod.yaml");
        let pod = std::fs::read_to_string(&pod_path)?;
        let written =
            initdata::check(&annotation(&pod)?).context("genpolicy wrote bad init-data")?;
        // The canonical form gives the same bytes, and so the same HOST_DATA, for the same content.
        let pinned = super::ssh::pin(initdata, &written.toml)?;
        let encoded = initdata::encode(&initdata::canonical(&pinned)?);
        std::fs::write(&pod_path, set_annotation(&pod, &encoded)?)?;
        initdata::check(&encoded)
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

/// `yaml` with the value of its one init-data annotation replaced by `encoded`.
fn set_annotation(yaml: &str, encoded: &str) -> anyhow::Result<String> {
    annotation(yaml)?;
    let key = format!("{ANNOTATION}:");
    let line = |l: &str| match l.trim_start().starts_with(&key) {
        true => format!("{}{key} {encoded}", &l[..l.len() - l.trim_start().len()]),
        false => l.to_owned(),
    };
    let mut out: Vec<String> = yaml.lines().map(line).collect();
    if yaml.ends_with('\n') {
        out.push(String::new());
    }
    Ok(out.join("\n"))
}

#[cfg(test)]
pub(crate) mod tests {
    #[cfg(unix)]
    use std::ffi::OsStr;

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
    fn sets_the_annotation_and_keeps_the_rest() {
        let yaml = format!(
            "kind: Pod\nmetadata:\n  annotations:\n    {ANNOTATION}: 'old'\n    other: x\n  name: m-x\n"
        );
        let want = format!(
            "kind: Pod\nmetadata:\n  annotations:\n    {ANNOTATION}: new\n    other: x\n  name: m-x\n"
        );
        assert_eq!(set_annotation(&yaml, "new").unwrap(), want);
        assert!(set_annotation("kind: Pod\n", "new").is_err());
        assert!(set_annotation(&format!("{yaml}{yaml}"), "new").is_err());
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

    #[cfg(unix)]
    #[test]
    fn only_the_exact_name_genpolicy_is_the_child() {
        let child = |arg0: &str| child::is_child_name(Some(OsStr::new(arg0)));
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
        assert!(!child::is_child_name(None));
    }

    #[test]
    fn the_program_that_starts_as_genpolicy_is_this_one() {
        let own = std::fs::canonicalize(Tools::own().unwrap().program).unwrap();
        let running = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(own, running);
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
                      [ /dev/stdin -ef /dev/null ] && echo none > seen-stdin\nexit 1\n";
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
            let ran = tools.run_with_env(work.path(), "[data]", auth, false, env(&parent));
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
                ("[data]".into(), "none\n".into())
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

    /// Init-data TOML with `[data]` in the order of `data`, as genpolicy writes it.
    #[cfg(unix)]
    pub(crate) fn doc(data: &[(&str, &str)]) -> String {
        let entries = data.iter().map(|(k, v)| {
            let v = toml::Value::String((*v).to_owned());
            format!("\"{k}\" = {v}\n")
        });
        let data: String = entries.collect();
        format!("version = \"0.1.0\"\nalgorithm = \"sha256\"\n\n[data]\n{data}")
    }

    /// A stand-in genpolicy that writes `toml` as the init-data annotation of the Pod.
    #[cfg(unix)]
    pub(crate) fn writes(dir: &Path, name: &str, toml: &str) -> Tools {
        let out = dir.join(format!("{name}.yaml"));
        let init = encode(toml.as_bytes());
        let yaml = format!(
            "apiVersion: v1\nkind: Pod\nmetadata:\n  annotations:\n    {ANNOTATION}: {init}\n  name: m-0123456789abcdef\n"
        );
        std::fs::write(&out, yaml).unwrap();
        let bin = dir.join(name);
        write_script(
            &bin,
            &format!("#!/bin/sh\ncp '{}' pod.yaml\n", out.display()),
        );
        Tools { program: bin }
    }

    /// Runs `tools` over a Pod in a fresh folder; returns the init-data and the Pod it wrote.
    #[cfg(unix)]
    pub(crate) async fn run_in_temp(tools: &Tools, base: &str) -> (InitData, String) {
        let work = tempfile::tempdir().unwrap();
        std::fs::write(work.path().join("pod.yaml"), "kind: Pod\n").unwrap();
        let init = tools.run(work.path(), base, None, false).await.unwrap();
        let pod = std::fs::read_to_string(work.path().join("pod.yaml")).unwrap();
        (init, pod)
    }

    /// genpolicy writes `[data]` in hash order, which differs from run to run.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_same_init_data_in_any_key_order_gives_the_same_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let data = [
            ("triton.machine", "0123456789abcdef"),
            ("triton.owner", "6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10"),
            (
                "aa.toml",
                "[token_configs.kbs]\nurl = \"https://kbs-a.ontriton.io\"\n",
            ),
            (
                "policy.rego",
                "package agent_policy\n\ndefault A := \"it's\"\n'''\n",
            ),
        ];
        let mut reversed = data;
        reversed.reverse();
        let (first, second) = (doc(&data), doc(&reversed));
        assert_ne!(first, second);
        let (a, pod_a) = run_in_temp(&writes(dir.path(), "a", &first), "").await;
        let (b, pod_b) = run_in_temp(&writes(dir.path(), "b", &second), "").await;
        assert_eq!(a.toml, b.toml);
        assert_eq!(a.host_data_hex(), b.host_data_hex());
        assert_eq!((&a.encoded, &pod_a), (&b.encoded, &pod_b));
        // The Pod carries the init-data that the run returns, with the same content.
        assert_eq!(annotation(&pod_a).unwrap(), a.encoded);
        let parse = |t: &str| t.parse::<toml::Table>().unwrap();
        assert_eq!(parse(&a.toml), parse(&first));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn scratch_policy_requires_the_encrypted_mount() {
        use ::genpolicy::{mount_and_storage, settings::Settings};
        use serde_json::{Value, json};

        // Generate the volume policy in process so this test needs no image pull.
        let work = tempfile::tempdir().unwrap();
        let dir = work.path();
        let tools = writes(dir, "genpolicy", TOML);
        tools.run(dir, TOML, None, true).await.unwrap();
        let settings = Settings::new(dir.join("settings").to_str().unwrap());
        let pod = crate::machine::template::tests::scratch_pod(8, |_| {}).unwrap();
        let pod: Value = serde_json::from_str(&pod).unwrap();
        let spec = &pod["spec"];
        let mut mounts = Vec::new();
        let mut storages = Vec::new();
        mount_and_storage::get_mount_and_storage(
            &settings,
            &mut mounts,
            &mut storages,
            &serde_json::from_value(spec["volumes"][0].clone()).unwrap(),
            &serde_json::from_value(spec["containers"][0]["volumeMounts"][0].clone()).unwrap(),
            &serde_json::from_value(spec["securityContext"].clone()).unwrap(),
        );

        let rules = std::fs::read_to_string(dir.join(RULES_FILE)).unwrap();
        let policy = rules
            + r#"
policy_data := input.policy
default scratch_test := false
scratch_test if {
    allow_by_container_types(input, input, "test", "default")
    every mount in input.Mounts {
        allow_mount(policy_data, mount, input.storages, "bundle", "sandbox") >= 0
    }
}
"#;
        let mut engine = regorus::Engine::new();
        engine.set_rego_v0(true);
        engine.add_policy("scratch.rego".into(), policy).unwrap();
        let mut allowed = |input: &Value| {
            engine.set_input_json(&input.to_string()).unwrap();
            engine
                .eval_rule("data.agent_policy.scratch_test".into())
                .unwrap()
                == regorus::Value::from(true)
        };
        let mut input = json!({
            "Annotations":{
                "io.kubernetes.cri.container-type":"container",
                "io.katacontainers.pkg.oci.container_type":"pod_container",
                "io.kubernetes.cri.container-name":"machine"
            },
            "policy":{"Mounts":mounts},
            "Mounts":mounts,
            "storages":storages
        });
        // The guest resolves the block device and the mount source at runtime.
        input["storages"][0]["driver"] = json!("blk");
        input["storages"][0]["mount_point"] = json!("/run/kata-containers/sandbox/storage/MDE=");
        input["Mounts"][0]["source"] = input["storages"][0]["mount_point"].clone();
        assert!(allowed(&input));
        let mut plain = input.clone();
        plain["storages"][0]["driver_options"] = json!(["create_filesystem"]);
        assert!(!allowed(&plain));
        input["Mounts"] = json!([]);
        assert!(!allowed(&input));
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
        (
            base,
            template::Template::new(&template::tests::served())
                .unwrap()
                .fill(&v)
                .unwrap(),
        )
    }

    const OWNER: &str = "6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10";

    async fn run_real(tools: &Tools, (base, pod): &(String, String)) -> InitData {
        let work = tempfile::tempdir().unwrap();
        std::fs::write(work.path().join("pod.yaml"), pod).unwrap();
        let init = tools.run(work.path(), base, None, false).await.unwrap();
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
        let (tools, image) = (built_cli(), busybox().await);
        let init = run_real(&tools, &machine(&image, "acct-1")).await;
        let doc: toml::Table = init.toml.parse().unwrap();
        let data = doc["data"].as_table().unwrap();
        assert!(data.contains_key("policy.rego"));
        assert_eq!(data["triton.owner"].as_str(), Some(OWNER));
        assert_eq!(data["triton.machine"].as_str(), Some("0123456789abcdef"));
        assert!(data.contains_key("aa.toml") && data.contains_key("cdh.toml"));
        // The owner label must not reach the policy, so `machine policy` needs no owner.
        let other = run_real(&tools, &machine(&image, "unknown")).await;
        assert_eq!(init.toml, other.toml);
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
