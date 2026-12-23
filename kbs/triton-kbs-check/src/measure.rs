//! `measurements.json`: the expected launch MEASUREMENT for each vCPU type in `launch.json`,
//! with the sha256 of every file that enters it.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use triton_attest::handoff::ReleaseTag;
use triton_attest::measure::{Launch, launch_measurement_hex};
use triton_attest::predecessors::Predecessors;
use triton_attest::release::MAX_MEASUREMENTS_LEN;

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
    /// The predecessor list that the key holder compiles in.
    pub predecessors: &'a Path,
    /// The regular files of the initrd, as `(path in the initrd, the file that the build put there)`.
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
    predecessors: serde_json::Value,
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

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// One entry of a cpio archive.
struct Entry<'a> {
    name: &'a str,
    mode: u32,
    data: &'a [u8],
}

/// The entries of an uncompressed `newc` cpio archive, as the kernel unpacks them.
/// It refuses a second spelling of a path, a hard link and bytes after the trailer, so each path has one content.
fn cpio_entries(raw: &[u8]) -> Result<Vec<Entry<'_>>, String> {
    const HEADER: usize = 110;
    let bad = |at: usize, why: &str| format!("initrd: {why} at byte {at}");
    let mut entries: Vec<Entry<'_>> = Vec::new();
    let mut at = 0;
    loop {
        let header = raw
            .get(at..at + HEADER)
            .ok_or_else(|| bad(at, "no header"))?;
        if &header[..6] != b"070701" {
            return Err(bad(at, "no newc header"));
        }
        let field = |n: usize| {
            std::str::from_utf8(&header[6 + 8 * n..14 + 8 * n])
                .ok()
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .ok_or_else(|| bad(at, "a header field that is not hex"))
        };
        let (mode, links, size, name_len) = (field(1)?, field(4)?, field(6)?, field(11)?);
        let name_end = at + HEADER + name_len as usize;
        let name = raw
            .get(at + HEADER..name_end)
            .and_then(|n| n.strip_suffix(b"\0"))
            .and_then(|n| std::str::from_utf8(n).ok())
            .ok_or_else(|| bad(at, "no name"))?;
        let data_at = name_end.next_multiple_of(4);
        let data = raw
            .get(data_at..data_at + size as usize)
            .ok_or_else(|| bad(at, "data past the end"))?;
        at = (data_at + size as usize).next_multiple_of(4);
        if name == "TRAILER!!!" {
            break;
        }
        // The kernel reads a name up to its first NUL and resolves empty, `.` and `..` parts.
        if name.contains('\0') || name.split('/').any(|part| matches!(part, "" | "." | "..")) {
            return Err(format!("initrd: {name:?} is not a canonical path"));
        }
        if mode & 0o170000 != 0o040000 && links != 1 {
            return Err(bad(at, "a hard link"));
        }
        if entries.iter().any(|e| e.name == name) {
            return Err(format!("initrd: {name} is in the archive twice"));
        }
        entries.push(Entry { name, mode, data });
    }
    if raw[at.min(raw.len())..].iter().any(|b| *b != 0) {
        return Err(bad(at, "bytes after the trailer"));
    }
    Ok(entries)
}

/// The sha256 of every regular file in the initrd archive. `files` must name each of them and no
/// other path, and each named file must hold the bytes that the archive holds.
fn initrd_files<'a>(
    initrd: &[u8],
    files: &'a [(String, String)],
) -> Result<BTreeMap<&'a str, String>, String> {
    let mut held = BTreeMap::new();
    for Entry { name, mode, data } in cpio_entries(initrd)? {
        match mode & 0o170000 {
            0o100000 => {
                held.insert(format!("/{name}"), sha256(data));
            }
            // A folder or a character device holds no content.
            0o040000 | 0o020000 => {}
            _ => return Err(format!("initrd: /{name} has the file type {mode:o}")),
        }
    }
    let mut hashes = BTreeMap::new();
    for (path, file) in files {
        let hash = held
            .remove(path)
            .ok_or_else(|| format!("initrd: no file {path}, or it is named twice"))?;
        if hash != sha256_file(Path::new(file))? {
            return Err(format!("initrd: {path} does not hold the bytes of {file}"));
        }
        hashes.insert(path.as_str(), hash);
    }
    match held.keys().next() {
        Some(path) => Err(format!("initrd: {path} is not a named file")),
        None => Ok(hashes),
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

/// The releases of the predecessor list with their MEASUREMENTs, as the list file holds them.
fn predecessors(path: &Path) -> Result<serde_json::Value, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Predecessors::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut list: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    Ok(sorted(list["predecessors"].take()))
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
    let initrd = std::fs::read(inputs.initrd)
        .map_err(|e| format!("read {}: {e}", inputs.initrd.display()))?;
    let initrd_files = initrd_files(&initrd, inputs.files)?;
    let doc = Document {
        artifacts: Artifacts {
            ovmf: sha256_file(inputs.ovmf)?,
            kernel: sha256_file(inputs.kernel)?,
            initrd: sha256(&initrd),
        },
        init: inputs.init,
        initrd_files,
        launch: sorted(launch),
        measurements,
        predecessors: predecessors(inputs.predecessors)?,
        tool: inputs.reference_tool,
        trustee: Trustee {
            commit: inputs.trustee_commit,
            tag: inputs.trustee_tag,
        },
    };
    render(&doc)
}

/// The newest release whose sender reads only [`EARLY_LEN`] bytes of `measurements.json`.
const LAST_EARLY: &str = "kbs-v0.2.3";
const EARLY_LEN: usize = 4 * 1024;

/// The longest document that every listed predecessor reads when it sends.
fn longest(predecessors: &serde_json::Value) -> Result<usize, String> {
    let last = ReleaseTag::parse(LAST_EARLY).map_err(|e| e.to_string())?;
    for tag in predecessors.as_object().into_iter().flat_map(|p| p.keys()) {
        let tag = ReleaseTag::parse(tag).map_err(|e| e.to_string())?;
        if tag.precedence(&last).is_le() {
            return Ok(EARLY_LEN);
        }
    }
    Ok(MAX_MEASUREMENTS_LEN)
}

/// The text of the document: two-space indent, sorted keys, ASCII and a final newline.
fn render(doc: &Document<'_>) -> Result<String, String> {
    let text = serde_json::to_string_pretty(doc).map_err(|e| e.to_string())?;
    if !text.is_ascii() {
        return Err("measurements.json must be ASCII".into());
    }
    let text = text + "\n";
    let longest = longest(&doc.predecessors)?;
    if text.len() > longest {
        return Err(format!(
            "measurements.json has {} bytes, and a listed predecessor reads at most {longest} \
             when it sends: drop the oldest predecessors",
            text.len()
        ));
    }
    Ok(text)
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
            predecessors: serde_json::json!({"kbs-v0.0.1": {"milan": "08"}}),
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
  "predecessors": {
    "kbs-v0.0.1": {
      "milan": "08"
    }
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
        // A list that no sender would read fails the build.
        let long = "0".repeat(MAX_MEASUREMENTS_LEN);
        let doc = Document {
            init: "triton-kbs-keyd",
            predecessors: serde_json::json!({"kbs-v0.0.1": {"milan": long}}),
            ..doc
        };
        assert!(render(&doc).unwrap_err().contains("drop the oldest"));
        // The senders up to kbs-v0.2.3 read 4 KiB, and later ones 32 KiB.
        let sized = |tag: &str, len: usize| {
            let mut doc = Document {
                init: "triton-kbs-keyd",
                predecessors: serde_json::json!({tag: {"milan": ""}}),
                artifacts: Artifacts {
                    ovmf: String::new(),
                    kernel: String::new(),
                    initrd: String::new(),
                },
                initrd_files: BTreeMap::new(),
                launch: serde_json::Value::Null,
                measurements: BTreeMap::new(),
                tool: "",
                trustee: Trustee {
                    commit: "",
                    tag: "",
                },
            };
            let empty = render(&doc).unwrap().len();
            doc.predecessors = serde_json::json!({tag: {"milan": "0".repeat(len - empty)}});
            render(&doc).map(|text| text.len())
        };
        assert_eq!(sized("kbs-v0.2.3", 4096), Ok(4096));
        assert!(sized("kbs-v0.2.3", 4097).unwrap_err().contains("4096"));
        assert_eq!(sized("kbs-v0.2.4", 4097), Ok(4097));
    }

    /// One `newc` entry, as `gen_init_cpio` writes it.
    fn entry(name: &str, mode: u32, links: u32, data: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "070701{:08X}{mode:08X}{:08X}{:08X}{links:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{name}\0",
            1, 0, 0, 1, data.len(), 3, 1, 0, 0, name.len() + 1, 0
        )
        .into_bytes();
        out.resize(out.len().next_multiple_of(4), 0);
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    fn archive(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = entries.concat();
        out.extend(entry("TRAILER!!!", 0, 1, b""));
        out.resize(out.len().next_multiple_of(512), 0);
        out
    }

    #[test]
    fn the_initrd_file_hashes_come_from_the_archive() {
        let dir = std::env::temp_dir().join(format!("triton-kbs-measure-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let outside = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            std::fs::write(&path, bytes).unwrap();
            path.display().to_string()
        };
        let files = [
            ("/sbin/init".to_owned(), outside("init", b"the init")),
            ("/etc/a.json".to_owned(), outside("a.json", b"{}")),
        ];
        let folders = || {
            vec![
                entry("sbin", 0o040755, 2, b""),
                entry("dev/null", 0o020666, 1, b""),
            ]
        };
        let with = |more: &[Vec<u8>]| archive(&[folders(), more.to_vec()].concat());
        let init = entry("sbin/init", 0o100555, 1, b"the init");
        let json = entry("etc/a.json", 0o100444, 1, b"{}");

        let good = with(&[init.clone(), json.clone()]);
        let hashes = initrd_files(&good, &files).unwrap();
        assert_eq!(hashes["/sbin/init"], sha256(b"the init"));
        assert_eq!(hashes["/etc/a.json"], sha256(b"{}"));
        assert_eq!(hashes.len(), 2);

        let refused = |raw: &[u8], want: &str| {
            let e = initrd_files(raw, &files).unwrap_err();
            assert!(e.contains(want), "{e}");
        };
        // The archive holds other bytes than the file that the build names.
        let other = entry("sbin/init", 0o100555, 1, b"another init");
        refused(
            &with(&[other.clone(), json.clone()]),
            "/sbin/init does not hold the bytes of",
        );
        // The kernel unpacks the last entry of a path, so a path has one entry.
        refused(
            &with(&[init.clone(), json.clone(), other]),
            "sbin/init is in the archive twice",
        );
        refused(&with(std::slice::from_ref(&init)), "no file /etc/a.json");
        let extra = entry("sbin/extra", 0o100555, 1, b"x");
        refused(
            &with(&[init.clone(), json.clone(), extra]),
            "/sbin/extra is not a named file",
        );
        let link = entry("sbin/tool", 0o120777, 1, b"init");
        refused(
            &with(&[init.clone(), json.clone(), link]),
            "/sbin/tool has the file type",
        );
        let linked = entry("sbin/init", 0o100555, 2, b"the init");
        refused(&with(&[linked, json.clone()]), "a hard link");
        // The kernel unpacks each of these spellings to /sbin/init, after the entry that was hashed.
        for name in [
            "sbin//init",
            "./sbin/init",
            "sbin/./init",
            "sbin/../sbin/init",
            "/sbin/init",
            "sbin/init\0x",
            "sbin/init/",
        ] {
            let again = entry(name, 0o100555, 1, b"another init");
            let named = [
                files.to_vec(),
                vec![(format!("/{name}"), outside("other", b"another init"))],
            ]
            .concat();
            let e = initrd_files(&with(&[init.clone(), json.clone(), again]), &named).unwrap_err();
            assert!(e.contains("is not a canonical path"), "{name:?}: {e}");
        }
        // The kernel unpacks every archive of the file, so nothing follows the trailer.
        let mut two = good.clone();
        two.extend(archive(&[entry("sbin/late", 0o100555, 1, b"x")]));
        refused(&two, "bytes after the trailer");
        refused(&good[..good.len() - 600], "initrd: ");
        refused(b"\x1f\x8b compressed", "no header");
        let mut magic = good.clone();
        magic[5] = b'2';
        refused(&magic, "no newc header");
        std::fs::remove_dir_all(&dir).unwrap();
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
