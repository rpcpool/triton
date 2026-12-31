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

/// Reads the config file. A missing file is empty. A file others can read is an error.
pub fn load(path: &Path) -> anyhow::Result<File> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(File::default()),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    check_mode(path)?;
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
fn check_mode(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(path)?.permissions().mode();
    if mode & 0o077 != 0 {
        bail!(
            "{} holds the API token and must not be readable by others; run chmod 600 on it",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_mode(_: &Path) -> anyhow::Result<()> {
    Ok(())
}

/// Picks the API base URL: the flag or `TRITON_API`, then the config file, then the default.
pub fn api(flag: Option<String>, file: &File) -> String {
    flag.or_else(|| file.api.clone())
        .unwrap_or_else(|| DEFAULT_API.to_owned())
        .trim_end_matches('/')
        .to_owned()
}

/// Picks the region: the flag or `TRITON_REGION`, then the config file. `None` leaves it to the API.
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
    fn the_file_names_the_image_key_store() {
        let file: File = toml::from_str("image_key_store = \"file\"\n").unwrap();
        assert_eq!(
            file.image_key_store,
            Some(super::super::imagekey::Mode::File)
        );
        let file: File = toml::from_str("image_key_store = \"keyring\"\n").unwrap();
        assert_eq!(
            file.image_key_store,
            Some(super::super::imagekey::Mode::Keyring)
        );
        assert!(toml::from_str::<File>("image_key_store = \"auto\"\n").is_err());
    }

    #[test]
    fn token_never_prints() {
        let t = Token::new("s3cret").unwrap();
        assert!(!format!("{t:?}").contains("s3cret"));
        assert!(Token::new(" ").is_err());
        assert!(Token::new("a b").is_err());
    }

    #[test]
    fn env_token_wins_over_file() {
        let file = File {
            api: None,
            token: Some("from-file".into()),
            ..File::default()
        };
        let p = Path::new("/x");
        assert_eq!(
            token(Some("from-env".into()), &file, p).unwrap().expose(),
            "from-env"
        );
        assert_eq!(token(None, &file, p).unwrap().expose(), "from-file");
        let err = token(None, &File::default(), p).unwrap_err().to_string();
        assert!(err.contains("TRITON_TOKEN"), "{err}");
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
    fn api_precedence() {
        let file = File {
            api: Some("https://file.example/".into()),
            token: None,
            ..File::default()
        };
        assert_eq!(api(Some("http://flag".into()), &file), "http://flag");
        assert_eq!(api(None, &file), "https://file.example");
        assert_eq!(api(None, &File::default()), DEFAULT_API);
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
    }
}
