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
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write as _;

    pub const TOML: &str = "version = \"0.1.0\"\nalgorithm = \"sha256\"\n\n[data]\n\"policy.rego\" = '''\npackage agent_policy\n'''\n";

    pub fn encode(toml: &[u8]) -> String {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(toml).unwrap();
        STANDARD.encode(enc.finish().unwrap())
    }

    #[test]
    fn host_data_is_sha256_of_the_toml() {
        let got = check(&encode(TOML.as_bytes())).unwrap();
        assert_eq!(got.host_data, <[u8; 32]>::from(Sha256::digest(TOML)));
        assert_eq!(got.toml, TOML);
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
