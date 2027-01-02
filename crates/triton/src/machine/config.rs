//! The API address, the token, the KBS series and the image key store. The token comes from `TRITON_TOKEN` or the
//! config file. A KBS genesis pin comes only from the signed trust document.

use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use serde::Deserialize;

pub const DEFAULT_API: &str = "https://api.ontriton.io";

/// An API token. Debug and Display never show it.
#[derive(Clone)]
pub struct Token(String);

impl Token {
    pub fn new(s: impl Into<String>) -> anyhow::Result<Self> {
        let s = s.into().trim().to_owned();
        if s.is_empty() {
            bail!("the API token is empty");
        }
        if !s.bytes().all(|b| b.is_ascii_graphic()) {
            bail!("the API token must be printable ASCII without spaces");
        }
        Ok(Self(s))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub api: Option<String>,
    pub token: Option<String>,
    /// The region that `triton machine` uses without `--region`.
    pub region: Option<String>,
    /// The KBS series label that commands use without `--series`.
    pub kbs_series: Option<String>,
    /// Where this computer keeps image keys when neither the flag nor the variable names a store.
    pub image_key_store: Option<super::imagekey::Mode>,
}

/// The message after the path of a config file that still holds a genesis pin.
const OLD_PIN: &str = " holds kbs_genesis, and triton takes a KBS genesis pin only from the signed \
    trust document. Remove kbs_genesis from the file";

/// `$XDG_CONFIG_HOME/triton/config.toml`, or `~/.config/triton/config.toml`.
pub fn path() -> anyhow::Result<PathBuf> {
    Ok(xdg_dir("XDG_CONFIG_HOME", ".config")?
        .join("triton")
        .join("config.toml"))
}

/// Maximum config file size: 64 KiB. Config files hold only a few short strings.
const MAX_CONFIG: usize = 64 * 1024;

/// Reads a small private file. None when it is missing. A file others can read is an error.
pub fn read_private(path: &Path) -> anyhow::Result<Option<String>> {
    use std::io::Read as _;

    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    let meta = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    check_mode(path, &meta)?;
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", path.display()))?;
    if bytes.len() > MAX_CONFIG {
        bail!("{} is larger than {MAX_CONFIG} bytes", path.display());
    }
    let text = String::from_utf8(bytes)
        .with_context(|| format!("read {}: invalid UTF-8", path.display()))?;
    Ok(Some(text))
}

/// Reads the config file. A missing file is empty.
pub fn load(path: &Path) -> anyhow::Result<File> {
    let Some(text) = read_private(path)? else {
        return Ok(File::default());
    };
    // The message leaves out the source line, so a malformed token never reaches the terminal.
    toml::from_str(&text).map_err(|e| {
        let old = toml::from_str::<toml::Table>(&text).is_ok_and(|t| t.contains_key("kbs_genesis"));
        if old {
            anyhow::anyhow!("{}{OLD_PIN}", path.display())
        } else {
            anyhow::anyhow!("parse {}: {}", path.display(), e.message())
        }
    })
}

#[cfg(unix)]
fn check_mode(path: &Path, meta: &std::fs::Metadata) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        bail!(
            "{} must not be readable by others; run chmod 600 on it",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_mode(_: &Path, _: &std::fs::Metadata) -> anyhow::Result<()> {
    Ok(())
}

/// Picks the API base URL: the flag or `TRITON_API`, then the config file, then the default.
pub fn api(flag: Option<String>, file: &File) -> String {
    flag.or_else(|| file.api.clone())
        .unwrap_or_else(|| DEFAULT_API.to_owned())
        .trim_end_matches('/')
        .to_owned()
}

/// Picks the region: the flag or `TRITON_REGION`, then the config file. `None` means all regions.
pub fn region(flag: Option<String>, file: &File) -> anyhow::Result<Option<String>> {
    flag.or_else(|| file.region.clone())
        .map(|r| parse_region(&r).map_err(anyhow::Error::msg))
        .transpose()
}

/// A region label, such as `ams`. The API decides which regions exist.
pub fn parse_region(region: &str) -> Result<String, String> {
    let label = region.len() <= 8
        && region.starts_with(|c: char| c.is_ascii_lowercase())
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if label {
        return Ok(region.to_owned());
    }
    Err(format!(
        "the region {region:?} must be a lowercase letter, then at most 7 lowercase letters or digits"
    ))
}

/// Picks the token: `TRITON_TOKEN`, then the config file. The scheduler finds the account from it.
pub fn token(env: Option<String>, file: &File, path: &Path) -> anyhow::Result<Token> {
    match env.filter(|t| !t.is_empty()).or_else(|| file.token.clone()) {
        Some(t) => Token::new(t),
        None => bail!(
            "no API token: set TRITON_TOKEN or put token = \"...\" in {} (mode 0600)",
            path.display()
        ),
    }
}

pub(crate) fn xdg_dir(var: &str, fallback: &str) -> anyhow::Result<PathBuf> {
    if let Some(dir) = std::env::var_os(var).filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .context("HOME is not set")?;
    Ok(PathBuf::from(home).join(fallback))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_never_prints() {
        let t = Token::new("s3cret").unwrap();
        assert!(!format!("{t:?}").contains("s3cret"));
        assert!(Token::new(" ").is_err());
        assert!(Token::new("a b").is_err());
    }

    #[test]
    fn a_file_with_a_genesis_pin_is_refused_with_the_key_named() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let pin = "aa".repeat(64);
        for text in [
            format!("token = \"s3cret\"\n[kbs_genesis]\na = \"{pin}\"\n"),
            format!("token = \"s3cret\"\nkbs_genesis = \"{pin}\"\n"),
        ] {
            std::fs::write(&path, &text).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = std::fs::Permissions::from_mode(0o600);
                std::fs::set_permissions(&path, mode).unwrap();
            }
            let err = load(&path).unwrap_err().to_string();
            assert_eq!(err, format!("{}{OLD_PIN}", path.display()));
            assert!(!err.contains("s3cret"), "{err}");
        }
        // Another unknown key keeps the parse message.
        std::fs::write(&path, "kbs_pin = \"x\"\n").unwrap();
        let err = load(&path).unwrap_err().to_string();
        assert!(err.starts_with("parse "), "{err}");
        assert!(err.contains("unknown field `kbs_pin`"), "{err}");
    }

    #[test]
    fn region_precedence() {
        let file: File = toml::from_str("region = \"abc\"\n").unwrap();
        let pick = |flag: Option<&str>, file: &File| region(flag.map(Into::into), file);
        assert_eq!(pick(Some("xyz"), &file).unwrap().as_deref(), Some("xyz"));
        assert_eq!(pick(None, &file).unwrap().as_deref(), Some("abc"));
        assert_eq!(pick(None, &File::default()).unwrap(), None);
        for bad in ["", "Abc", "1a", "../x", "abc-1", "abcdefghi"] {
            assert!(pick(Some(bad), &file).is_err(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn config_file_must_be_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.toml");
        std::fs::write(&p, "token = \"abc\"\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load(&p).unwrap_err().to_string();
        assert!(err.contains("chmod 600") && !err.contains("abc"), "{err}");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load(&p).unwrap().token.as_deref(), Some("abc"));
        assert!(load(&dir.path().join("missing")).unwrap().token.is_none());

        // Directories and oversized config files are refused.
        assert!(load(dir.path()).is_err());
        let big = dir.path().join("big.toml");
        std::fs::write(&big, " ".repeat(MAX_CONFIG + 1)).unwrap();
        std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o600)).unwrap();
        let err = load(&big).unwrap_err().to_string();
        assert!(err.contains("larger than"), "{err}");
    }
}
