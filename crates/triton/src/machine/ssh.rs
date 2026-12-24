//! SSH public keys shared by machine preview, creation and policy verification.

use std::{io::Read as _, path::PathBuf};

use anyhow::{Context as _, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

use super::api::PodTemplate;

const CLAIM: &str = "triton.ssh-authorized-keys";
const ENV: &str = "TRITON_SSH_AUTHORIZED_KEYS";
const PREFIX: &[u8] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";

#[derive(clap::Args, Default)]
pub struct SshArgs {
    /// Supply one Ed25519 public key for an SSH-enabled image. Repeat for up to 16 keys.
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

fn canonical(text: &str) -> anyhow::Result<String> {
    ensure!(
        text.len() <= 4096 && text.lines().count() == 1 && !text.contains('\0'),
        "expected one public key line up to 4096 bytes"
    );
    let mut fields = text.split_ascii_whitespace();
    ensure!(
        fields.next() == Some("ssh-ed25519"),
        "expected a plain ssh-ed25519 public key"
    );
    let blob = fields.next().context("missing public key data")?;
    let raw = STANDARD
        .decode(blob)
        .context("invalid public key encoding")?;
    ensure!(
        raw.len() == PREFIX.len() + 32 && raw.starts_with(PREFIX),
        "invalid Ed25519 public key structure"
    );
    Ok(format!("ssh-ed25519 {}", STANDARD.encode(raw)))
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
            served.ssh_authorized_keys.as_deref() == Some("ed25519-v1"),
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

// Kata allows a subset of the expected environment. Require exactly one matching entry on the workload.
pub fn rules(source: &str, init: &str) -> anyhow::Result<String> {
    let doc: toml::Table = init.parse()?;
    let Some(keys) = doc.get("data").and_then(|d| d.get(CLAIM)) else {
        return Ok(source.to_owned());
    };
    let keys = keys.as_str().context("expected SSH keys in init-data")?;
    let anchor = r#"    i_cri_type == "container""#;
    ensure!(
        source.matches(anchor).count() == 1,
        "expected one Kata workload rule"
    );
    let expected = serde_json::to_string(&format!("{ENV}={keys}"))?;
    let check = format!(
        r#"{anchor}
    [v | v := i_oci.Process.Env[_]; startswith(v, "{ENV}=")] == [{expected}]"#
    );
    Ok(source.replace(anchor, &check))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::machine::template;
    pub const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
    const OTHER: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g";
    const RULES: &str = include_str!("kata/rules.rego");

    #[test]
    fn only_public_key_files_are_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("key.pub");
        let mut args = SshArgs {
            files: vec![file.clone()],
        };
        assert!(args.load().is_err());
        for bad in [
            String::new(),
            "ssh-ed25519 AAAA".into(),
            "ssh-ed25519 ?".into(),
            "-----BEGIN OPENSSH PRIVATE KEY-----".into(),
            format!("restrict {KEY}"),
            format!("{KEY}\n{OTHER}"),
            format!("{KEY} {}", "x".repeat(4096)),
            KEY.replace("AAAAC3", "AAAAC4"),
        ] {
            std::fs::write(&file, &bad).unwrap();
            assert!(args.load().is_err());
        }
        std::fs::write(&file, format!("{KEY} user@example.org\r\n")).unwrap();
        assert_eq!(args.load().unwrap().0.as_deref(), Some(KEY));
        let second = dir.path().join("second.pub");
        std::fs::write(&second, OTHER).unwrap();
        args.files.push(second);
        assert_eq!(args.load().unwrap().0.unwrap(), format!("{KEY}\n{OTHER}"));
        args.files[1] = file.clone();
        assert!(args.load().is_err());
        args.files = vec![file; 17];
        assert!(args.load().is_err());
    }

    #[test]
    fn preview_and_measured_keys_agree_and_old_servers_fail_closed() {
        let mut served = template::tests::served();
        let pod = template::Template::new(&served)
            .unwrap()
            .fill(&template::tests::values())
            .unwrap();
        let value = format!("{KEY}\n{OTHER}");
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
        served.ssh_authorized_keys = None;
        assert!(keys.pod(&served, pod.clone()).is_err());
        let off = SshArgs::default().load().unwrap();
        assert_eq!(off.pod(&served, pod.clone()).unwrap(), pod);
        assert_eq!(off.init_data("[data]".into()).unwrap(), "[data]");
        assert_eq!(rules(RULES, "[data]").unwrap(), RULES);
    }

    #[test]
    fn workload_policy_requires_one_exact_key_list() {
        let value = format!("{KEY}\n{OTHER}");
        let init = Keys(Some(value.clone()))
            .init_data("[data]".into())
            .unwrap();
        let policy = rules(RULES, &init).unwrap();
        let mut engine = regorus::Engine::new();
        engine.set_rego_v0(true);
        let policy = policy
            + r#"
policy_data := {}
default ssh_test := false
ssh_test if {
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
        assert!(!allowed(json!([format!("{ENV}={KEY}")])));
        assert!(!allowed(json!([entry, format!("{ENV}={OTHER}")])));
    }
}
