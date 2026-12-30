//! SSH public keys shared by machine preview, creation and policy verification.

use std::{io::Read as _, path::PathBuf};

use anyhow::{Context as _, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

use super::api::PodTemplate;

const CLAIM: &str = "triton.ssh-authorized-keys";
const ENV: &str = "TRITON_SSH_AUTHORIZED_KEYS";
const ED25519: &[u8] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";
const PREFIX: &[u8] = b"\0\0\0\x13ssh-mldsa44-ed25519\0\0\x05\x40";

#[derive(clap::Args, Default)]
pub struct SshArgs {
    /// Supply one ssh-ed25519 or ssh-mldsa44-ed25519 public key for an SSH-enabled image. Repeat for up to 16 keys.
    #[arg(long = "ssh-public-key", value_name = "FILE")]
    files: Vec<PathBuf>,
}

#[derive(Default)]
pub struct Keys(Option<String>);

impl SshArgs {
    pub fn load(&self) -> anyhow::Result<Keys> {
        ensure!(self.files.len() <= 16, "supply at most 16 SSH public keys");
        let mut keys = Vec::new();
        for path in &self.files {
            let mut text = String::new();
            std::fs::File::open(path)
                .and_then(|f| f.take(4097).read_to_string(&mut text))
                .with_context(|| format!("read SSH public key {}", path.display()))?;
            let key = canonical(&text)
                .with_context(|| format!("invalid SSH public key in {}", path.display()))?;
            ensure!(!keys.contains(&key), "duplicate SSH public key");
            keys.push(key);
        }
        Ok(Keys((!keys.is_empty()).then(|| keys.join("\n"))))
    }
}

pub(super) fn canonical(text: &str) -> anyhow::Result<String> {
    ensure!(
        text.len() <= 4096 && text.lines().count() == 1 && !text.contains('\0'),
        "expected one public key line up to 4096 bytes"
    );
    let mut fields = text.split_ascii_whitespace();
    let kind = fields.next().context("missing public key type")?;
    let (prefix, size) = match kind {
        "ssh-ed25519" => (ED25519, 32),
        "ssh-mldsa44-ed25519" => (PREFIX, 1344),
        _ => anyhow::bail!("expected an ssh-ed25519 or ssh-mldsa44-ed25519 public key"),
    };
    let blob = fields.next().context("missing public key data")?;
    let raw = STANDARD
        .decode(blob)
        .context("invalid public key encoding")?;
    ensure!(
        raw.len() == prefix.len() + size && raw.starts_with(prefix),
        "invalid SSH public key structure"
    );
    Ok(format!("{kind} {}", STANDARD.encode(raw)))
}

impl Keys {
    pub fn pod(&self, served: &PodTemplate, pod: String) -> anyhow::Result<String> {
        let mut parsed: Value = serde_json::from_str(&pod)?;
        let container = &mut parsed["spec"]["containers"][0];
        ensure!(
            !container["env"]
                .as_array()
                .is_some_and(|env| env.iter().any(|v| v["name"] == ENV)),
            "the template already sets {ENV}"
        );
        let Some(keys) = &self.0 else { return Ok(pod) };
        ensure!(
            served.ssh_authorized_keys.as_deref() == Some("ssh-v1"),
            "the machine API lacks SSH public key support"
        );
        ensure!(
            container["envFrom"].is_null(),
            "SSH keys require an explicit environment"
        );
        let env = container
            .as_object_mut()
            .context("expected a container")?
            .entry("env")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .context("expected an environment array")?;
        env.push(json!({"name": ENV, "value": keys}));
        Ok(serde_json::to_string_pretty(&parsed)?)
    }

    pub fn init_data(&self, base: String) -> anyhow::Result<String> {
        let Some(keys) = &self.0 else { return Ok(base) };
        let mut doc: toml::Table = base.parse()?;
        doc["data"]
            .as_table_mut()
            .context("missing init-data table")?
            .insert(CLAIM.into(), keys.clone().into());
        Ok(toml::to_string(&doc)?)
    }
}

// Kata allows a subset of the expected environment. Require one exact key list on the workload.
pub fn pin(base: &str, generated: &str) -> anyhow::Result<String> {
    let doc: toml::Table = base.parse()?;
    let Some(keys) = doc.get("data").and_then(|d| d.get(CLAIM)) else {
        return Ok(generated.to_owned());
    };
    let keys = keys.as_str().context("expected SSH keys in init-data")?;
    let mut rendered: toml::Table = generated.parse()?;
    let data = rendered
        .get_mut("data")
        .and_then(toml::Value::as_table_mut)
        .context("missing generated init-data")?;
    ensure!(
        data.get(CLAIM).and_then(toml::Value::as_str) == Some(keys),
        "genpolicy changed the SSH key list"
    );
    let source = data
        .get("policy.rego")
        .and_then(toml::Value::as_str)
        .context("missing Kata policy")?;
    let anchor = r#"    i_cri_type == "container""#;
    ensure!(
        source.matches(anchor).count() == 1,
        "expected one Kata workload rule"
    );
    let entry = format!("{ENV}={keys}");
    let literal = serde_json::to_string(&entry)?;
    ensure!(
        source.matches(&literal).count() == 1,
        "expected one SSH key list in the Kata policy"
    );
    // Regorus limits source lines to 1024 columns. Join short strings inside the policy.
    let parts = entry
        .as_bytes()
        .chunks(512)
        .map(|chunk| Ok(serde_json::to_string(std::str::from_utf8(chunk)?)?))
        .collect::<anyhow::Result<Vec<_>>>()?
        .join(",\n");
    let check = format!(
        r#"{anchor}
    [v | v := i_oci.Process.Env[_]; startswith(v, "{ENV}=")] == [triton_ssh_keys]"#
    );
    let policy = source
        .replace(&literal, "triton_ssh_keys")
        .replace(anchor, &check);
    data.insert(
        "policy.rego".into(),
        format!("{policy}\ntriton_ssh_keys := concat(\"\", [\n{parts}\n])\n").into(),
    );
    Ok(toml::to_string(&rendered)?)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::machine::template;
    pub fn key(byte: u8) -> String {
        let mut wire = PREFIX.to_vec();
        wire.extend([byte; 1344]);
        format!("ssh-mldsa44-ed25519 {}", STANDARD.encode(wire))
    }
    const PLAIN: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
    const RULES: &str = include_str!("kata/rules.rego");

    #[test]
    fn only_public_key_files_are_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("key.pub");
        let mut args = SshArgs {
            files: vec![file.clone()],
        };
        assert!(args.load().is_err());
        let (first, second_key) = (key(1), key(2));
        for bad in [
            String::new(),
            first.replace("ssh-mldsa44-ed25519", "ssh-ed25519"),
            PLAIN.replace("ssh-ed25519", "ssh-mldsa44-ed25519"),
            PLAIN.replace("ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"),
            "ssh-mldsa44-ed25519 AAAA".into(),
            first.replacen("ed25519", "ed25519-cert", 1),
            "ssh-ed25519 ?".into(),
            "-----BEGIN OPENSSH PRIVATE KEY-----".into(),
            format!("restrict {first}"),
            format!("{first}\n{second_key}"),
            format!("{first} {}", "x".repeat(4096)),
            first.replacen("AAAA", "AAAB", 1),
            first[..first.len() - 4].into(),
        ] {
            std::fs::write(&file, &bad).unwrap();
            assert!(args.load().is_err());
        }
        std::fs::write(&file, format!("{first} user@example.org\r\n")).unwrap();
        assert_eq!(args.load().unwrap().0.as_deref(), Some(first.as_str()));
        let second = dir.path().join("second.pub");
        std::fs::write(&second, second_key.as_str()).unwrap();
        args.files.push(second);
        assert_eq!(
            args.load().unwrap().0.unwrap(),
            format!("{first}\n{second_key}")
        );
        std::fs::write(&args.files[1], format!("{PLAIN} comment\n")).unwrap();
        assert_eq!(args.load().unwrap().0.unwrap(), format!("{first}\n{PLAIN}"));
        std::fs::write(&file, PLAIN).unwrap();
        assert!(args.load().is_err());
        args.files[1] = file.clone();
        assert!(args.load().is_err());
        args.files = (0..16)
            .map(|i| {
                let path = dir.path().join(format!("{i}.pub"));
                std::fs::write(&path, key(i)).unwrap();
                path
            })
            .collect();
        assert_eq!(args.load().unwrap().0.unwrap().len(), 29583);
        args.files.push(file);
        assert!(args.load().is_err());
    }

    #[test]
    fn preview_and_measured_keys_agree_and_old_servers_fail_closed() {
        let mut served = template::tests::served();
        let pod = template::Template::new(&served)
            .unwrap()
            .fill(&template::tests::values())
            .unwrap();
        let (first, second_key) = (key(1), key(2));
        let value = format!("{first}\n{PLAIN}\n{second_key}");
        let keys = Keys(Some(value.clone()));
        let updated = keys.pod(&served, pod.clone()).unwrap();
        let parsed: Value = serde_json::from_str(&updated).unwrap();
        assert_eq!(
            parsed["spec"]["containers"][0]["env"],
            json!([{"name":ENV,"value":value}])
        );
        assert!(Keys::default().pod(&served, updated.clone()).is_err());
        assert!(keys.pod(&served, updated).is_err());
        let init = keys.init_data("[data]".into()).unwrap();
        assert_eq!(
            init.parse::<toml::Table>().unwrap()["data"][CLAIM].as_str(),
            Some(value.as_str())
        );
        served.ssh_authorized_keys = Some("mldsa44-ed25519-v1".into());
        assert!(keys.pod(&served, pod.clone()).is_err());
        served.ssh_authorized_keys = None;
        assert!(keys.pod(&served, pod.clone()).is_err());
        let off = SshArgs::default().load().unwrap();
        assert_eq!(off.pod(&served, pod.clone()).unwrap(), pod);
        assert_eq!(off.init_data("[data]".into()).unwrap(), "[data]");
        assert_eq!(pin("[data]", RULES).unwrap(), RULES);
    }

    #[test]
    fn workload_policy_requires_one_exact_key_list() {
        let (first, second_key) = (key(1), key(2));
        let value = (0..16).map(key).collect::<Vec<_>>().join("\n");
        let init = Keys(Some(value.clone()))
            .init_data("[data]".into())
            .unwrap();
        let mut generated: toml::Table = init.parse().unwrap();
        let data = json!({"Env":[format!("{ENV}={value}")]});
        generated["data"].as_table_mut().unwrap().insert(
            "policy.rego".into(),
            format!("{RULES}\npolicy_data := {data}").into(),
        );
        let pinned = pin(&init, &toml::to_string(&generated).unwrap()).unwrap();
        let parsed: toml::Table = pinned.parse().unwrap();
        let policy = parsed["data"]["policy.rego"].as_str().unwrap().to_owned();
        let mut engine = regorus::Engine::new();
        engine.set_rego_v0(true);
        let policy = policy
            + r#"
default ssh_test := false
ssh_test if {
    policy_data.Env[0] == triton_ssh_keys
    allow_by_container_types(input, input, "test", "default")
}
"#;
        engine.add_policy("keys.rego".into(), policy).unwrap();
        let mut allowed = |env: Value| {
            let input = json!({
                "Annotations":{
                    "io.kubernetes.cri.container-type":"container",
                    "io.katacontainers.pkg.oci.container_type":"pod_container",
                    "io.kubernetes.cri.container-name":"machine"
                },
                "Process":{"Env":env}
            });
            engine.set_input_json(&input.to_string()).unwrap();
            engine
                .eval_rule("data.agent_policy.ssh_test".into())
                .unwrap()
                == regorus::Value::from(true)
        };
        let entry = format!("{ENV}={value}");
        assert!(allowed(json!(["PATH=/bin", entry])));
        assert!(!allowed(json!([])));
        assert!(!allowed(json!([entry, entry])));
        assert!(!allowed(json!([format!("{ENV}={first}")])));
        assert!(!allowed(json!([entry, format!("{ENV}={second_key}")])));
    }
}
