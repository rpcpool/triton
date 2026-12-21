//! Checks Kata init-data the way the scheduler does: base64 of a gzipped TOML
//! document with a string `version` and a `[data]` table.

use std::io::Read as _;

use anyhow::{Context as _, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use flate2::read::GzDecoder;
use sha2::{Digest as _, Sha256};

/// The scheduler's limits for the encoded and the gunzipped size.
const MAX_ENCODED_LEN: usize = 240 * 1024;
const MAX_DECODED_LEN: usize = 4 * 1024 * 1024;

/// The checked init-data and the HOST_DATA it gives: sha256 of the gunzipped TOML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitData {
    pub encoded: String,
    pub toml: String,
    pub host_data: [u8; 32],
}

impl InitData {
    pub fn host_data_hex(&self) -> String {
        hex::encode(self.host_data)
    }
}

/// The one form of an init-data document: `version`, `algorithm`, then `[data]` sorted by key.
/// genpolicy writes `[data]` in hash order, so the same content can hash to another HOST_DATA.
#[cfg(unix)]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Canonical {
    version: String,
    algorithm: String,
    data: std::collections::BTreeMap<String, String>,
}

/// Rewrites init-data TOML in the canonical form, with the TOML writer of genpolicy.
#[cfg(unix)]
pub fn canonical(toml: &str) -> anyhow::Result<String> {
    let doc: Canonical =
        toml::from_str(toml).context("init-data is not version, algorithm and string [data]")?;
    Ok(genpolicy_toml::to_string_pretty(&doc)?)
}

/// Gzips and base64-encodes init-data TOML, as the Pod annotation holds it.
pub fn encode(toml: &str) -> String {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write as _;
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(toml.as_bytes()).expect("write to memory");
    STANDARD.encode(gz.finish().expect("write to memory"))
}

pub fn check(encoded: &str) -> anyhow::Result<InitData> {
    if encoded.len() > MAX_ENCODED_LEN {
        bail!("init-data is longer than {MAX_ENCODED_LEN} bytes");
    }
    let gz = STANDARD
        .decode(encoded)
        .context("init-data is not standard base64")?;
    let mut raw = Vec::new();
    GzDecoder::new(gz.as_slice())
        .take(MAX_DECODED_LEN as u64 + 1)
        .read_to_end(&mut raw)
        .context("init-data is not gzip")?;
    if raw.len() > MAX_DECODED_LEN {
        bail!("init-data is larger than {MAX_DECODED_LEN} bytes gunzipped");
    }
    let toml = String::from_utf8(raw).context("init-data is not UTF-8")?;
    let doc: toml::Table = toml.parse().context("init-data is not TOML")?;
    if !doc.get("version").is_some_and(toml::Value::is_str) {
        bail!("init-data has no string `version`");
    }
    if !doc.get("data").is_some_and(toml::Value::is_table) {
        bail!("init-data has no [data] table");
    }
    Ok(InitData {
        encoded: encoded.to_owned(),
        host_data: Sha256::digest(toml.as_bytes()).into(),
        toml,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const TOML: &str = "version = \"0.1.0\"\nalgorithm = \"sha256\"\n\n[data]\n\"policy.rego\" = '''\npackage agent_policy\n'''\n";

    pub fn encode(toml: &[u8]) -> String {
        super::encode(std::str::from_utf8(toml).unwrap())
    }

    #[test]
    fn host_data_is_sha256_of_the_toml() {
        let got = check(&encode(TOML.as_bytes())).unwrap();
        assert_eq!(got.host_data, <[u8; 32]>::from(Sha256::digest(TOML)));
        assert_eq!(got.toml, TOML);
    }

    #[cfg(unix)]
    #[test]
    fn the_canonical_form_is_fixed() {
        let doc = "algorithm = \"sha256\"\nversion = \"0.1.0\"\n[data]\n\"z\" = \"1\"\n\
                   \"policy.rego\" = \"\"\"\na\nb\n\"\"\"\n\"a.toml\" = '''\nurl = \"x\"\n'''\n";
        let want = "version = \"0.1.0\"\nalgorithm = \"sha256\"\n\n[data]\n\
                    \"a.toml\" = \"\"\"\nurl = \"x\"\n\"\"\"\n\"policy.rego\" = \"\"\"\na\nb\n\"\"\"\nz = \"1\"\n";
        assert_eq!(canonical(doc).unwrap(), want);
        assert_eq!(canonical(want).unwrap(), want);
        // Content that the form cannot hold is refused, never dropped.
        let head = "version = \"0.1.0\"\nalgorithm = \"sha256\"\n";
        for bad in [
            format!("{head}other = 1\n[data]\n"),
            format!("{head}[data]\nn = 1\n"),
        ] {
            assert!(canonical(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_bad_init_data() {
        for bad in [
            "${INIT_DATA}".to_owned(),
            STANDARD.encode(TOML),
            encode(b"[data]\n"),
            encode(b"version = \"0.1.0\"\n"),
        ] {
            assert!(check(&bad).is_err(), "{bad}");
        }
    }
}
