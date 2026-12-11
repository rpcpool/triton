//! `measurements.json`: the expected launch MEASUREMENT for each vCPU type in `launch.json`,
//! with the sha256 of every file that enters it.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use triton_attest::measure::{Launch, launch_measurement_hex};

/// The fields of `launch.json` that enter the MEASUREMENT.
#[derive(Deserialize)]
pub struct LaunchConfig {
    pub cmdline: String,
    pub guest_features: String,
    pub mode: String,
    pub vcpu_types: Vec<String>,
    pub vcpus: u32,
    pub vmm_type: String,
}

/// The inputs of one `measurements.json`.
pub struct Inputs<'a> {
    pub launch: &'a Path,
    pub ovmf: &'a Path,
    pub kernel: &'a Path,
    pub initrd: &'a Path,
    /// The label that the document records for the init.
    pub init: &'a str,
    pub trustee_tag: &'a str,
    pub trustee_commit: &'a str,
    /// The name and version of the reference tool that reproduces the values.
    pub reference_tool: &'a str,
    /// The measured initrd files, as `(path in the initrd, file)`.
    pub files: &'a [(String, String)],
}

#[derive(Serialize)]
struct Artifacts {
    #[serde(rename = "OVMF.fd")]
    ovmf: String,
    #[serde(rename = "bzImage")]
    kernel: String,
    #[serde(rename = "initrd.cpio")]
    initrd: String,
}

#[derive(Serialize)]
struct Trustee<'a> {
    commit: &'a str,
    tag: &'a str,
}

/// The document. The fields are in key order, which is the order of the file.
#[derive(Serialize)]
struct Document<'a> {
    artifacts: Artifacts,
    init: &'a str,
    initrd_files: BTreeMap<&'a str, String>,
    launch: serde_json::Value,
    measurements: BTreeMap<&'a str, String>,
    tool: &'a str,
    trustee: Trustee<'a>,
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut hash = Sha256::new();
    let mut chunk = vec![0u8; 1 << 16];
    loop {
        let n = std::io::Read::read(&mut file, &mut chunk)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            return Ok(hex::encode(hash.finalize()));
        }
        hash.update(&chunk[..n]);
    }
}

/// A `0x` hex or decimal number, as `launch.json` writes `guest_features`.
fn number(s: &str) -> Result<u64, String> {
    match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16),
        None => s.parse(),
    }
    .map_err(|e| format!("{s}: {e}"))
}

/// Sorts the keys of every object, whatever map `serde_json` was built with.
fn sorted(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<_> = map.into_iter().map(|(k, v)| (k, sorted(v))).collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            serde_json::Value::Object(entries.into_iter().collect())
        }
        serde_json::Value::Array(items) => items.into_iter().map(sorted).collect(),
        other => other,
    }
}

/// The MEASUREMENT of the launch in `config` for one vCPU type and command line.
pub fn digest(
    config: &LaunchConfig,
    vcpu_type: &str,
    cmdline: &str,
    ovmf: &Path,
    kernel: &Path,
    initrd: &Path,
) -> Result<String, String> {
    if config.mode != "snp" {
        return Err(format!("launch mode {} is not snp", config.mode));
    }
    launch_measurement_hex(&Launch {
        ovmf,
        kernel,
        initrd,
        cmdline,
        vcpus: config.vcpus,
        vcpu_type,
        guest_features: number(&config.guest_features)?,
        vmm_type: &config.vmm_type,
    })
    .map_err(|e| e.to_string())
}

pub fn read_launch(path: &Path) -> Result<(LaunchConfig, serde_json::Value), String> {
    let raw = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let err = |e| format!("{}: {e}", path.display());
    let value: serde_json::Value = serde_json::from_slice(&raw).map_err(err)?;
    let config = serde_json::from_slice(&raw).map_err(err)?;
    Ok((config, value))
}

/// The text of `measurements.json`: two-space indent, sorted keys and a final newline.
pub fn document(inputs: &Inputs<'_>) -> Result<String, String> {
    let (config, launch) = read_launch(inputs.launch)?;
    let mut measurements = BTreeMap::new();
    for t in &config.vcpu_types {
        let m = digest(
            &config,
            t,
            &config.cmdline,
            inputs.ovmf,
            inputs.kernel,
            inputs.initrd,
        )?;
        measurements.insert(t.as_str(), m);
    }
    let mut initrd_files = BTreeMap::new();
    for (path, file) in inputs.files {
        initrd_files.insert(path.as_str(), sha256_file(Path::new(file))?);
    }
    let doc = Document {
        artifacts: Artifacts {
            ovmf: sha256_file(inputs.ovmf)?,
            kernel: sha256_file(inputs.kernel)?,
            initrd: sha256_file(inputs.initrd)?,
        },
        init: inputs.init,
        initrd_files,
        launch: sorted(launch),
        measurements,
        tool: inputs.reference_tool,
        trustee: Trustee {
            commit: inputs.trustee_commit,
            tag: inputs.trustee_tag,
        },
    };
    render(&doc)
}

/// The text of the document: two-space indent, sorted keys, ASCII and a final newline.
fn render(doc: &Document<'_>) -> Result<String, String> {
    let text = serde_json::to_string_pretty(doc).map_err(|e| e.to_string())?;
    if !text.is_ascii() {
        return Err("measurements.json must be ASCII".into());
    }
    Ok(text + "\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_document_has_sorted_keys_and_the_layout_of_the_reference_file() {
        let launch = serde_json::json!({"vcpus": 4, "net": {"port": 443, "address": "10.0.2.15"}, "cmdline": "a -- b", "vcpu_types": ["EPYC-Milan", "EPYC-Genoa"]});
        let doc = Document {
            artifacts: Artifacts {
                ovmf: "01".into(),
                kernel: "02".into(),
                initrd: "03".into(),
            },
            init: "triton-kbs-keyd",
            initrd_files: [
                ("/sbin/tini", "05".to_owned()),
                ("/etc/trustee/as.json", "04".to_owned()),
            ]
            .into(),
            launch: sorted(launch),
            measurements: [
                ("EPYC-Milan", "07".to_owned()),
                ("EPYC-Genoa", "06".to_owned()),
            ]
            .into(),
            tool: "sev-snp-measure 0.0.13",
            trustee: Trustee {
                commit: "abc",
                tag: "v0.23.0",
            },
        };
        let want = r#"{
  "artifacts": {
    "OVMF.fd": "01",
    "bzImage": "02",
    "initrd.cpio": "03"
  },
  "init": "triton-kbs-keyd",
  "initrd_files": {
    "/etc/trustee/as.json": "04",
    "/sbin/tini": "05"
  },
  "launch": {
    "cmdline": "a -- b",
    "net": {
      "address": "10.0.2.15",
      "port": 443
    },
    "vcpu_types": [
      "EPYC-Milan",
      "EPYC-Genoa"
    ],
    "vcpus": 4
  },
  "measurements": {
    "EPYC-Genoa": "06",
    "EPYC-Milan": "07"
  },
  "tool": "sev-snp-measure 0.0.13",
  "trustee": {
    "commit": "abc",
    "tag": "v0.23.0"
  }
}
"#;
        assert_eq!(render(&doc).unwrap(), want);
        let doc = Document {
            init: "clé", ..doc
        };
        assert!(render(&doc).is_err());
    }

    #[test]
    fn launch_fields() {
        assert_eq!(
            (number("0x1"), number("33"), number("0x21")),
            (Ok(1), Ok(33), Ok(0x21))
        );
        assert!(number("one").is_err() && number("0xg").is_err());
        let config: LaunchConfig = serde_json::from_str(
            r#"{"cmdline": "c", "guest_features": "0x1", "mode": "sev", "vcpu_types": [], "vcpus": 4, "vmm_type": "QEMU", "policy": "0x30000"}"#,
        )
        .unwrap();
        let none = Path::new("/nonexistent");
        assert_eq!(
            digest(&config, "EPYC-Milan", "c", none, none, none).unwrap_err(),
            "launch mode sev is not snp"
        );
        let config = LaunchConfig {
            mode: "snp".into(),
            ..config
        };
        for (vcpu, vmm) in [
            ("EPYC-Milan", "QEMU"),
            ("Xeon", "QEMU"),
            ("EPYC-Milan", "bhyve"),
        ] {
            let config = LaunchConfig {
                vmm_type: vmm.into(),
                mode: "snp".into(),
                cmdline: String::new(),
                guest_features: "0x1".into(),
                vcpu_types: vec![],
                vcpus: config.vcpus,
            };
            assert!(
                digest(&config, vcpu, "c", none, none, none)
                    .unwrap_err()
                    .starts_with("launch measurement: "),
                "{vcpu} {vmm}"
            );
        }
        assert!(sha256_file(none).is_err());
    }
}
