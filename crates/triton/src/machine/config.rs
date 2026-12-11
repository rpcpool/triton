//! The API address, the token, the KBS series and the KBS genesis pins. The token comes from `TRITON_TOKEN` or
//! the config file.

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
    /// The KBS series label that commands use without `--series`.
    pub kbs_series: Option<String>,
    /// The pinned KBS genesis hashes that `triton kbs verify` requires, by series label.
    pub kbs_genesis: Option<crate::kbs::series::Pins>,
}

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
    toml::from_str(&text).map_err(|e| anyhow::anyhow!("parse {}: {}", path.display(), e.message()))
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

/// Picks the token: `TRITON_TOKEN`, then the config file. With an internal owner it is optional.
pub fn token(
    env: Option<String>,
    file: &File,
    path: &Path,
    owner_set: bool,
) -> anyhow::Result<Option<Token>> {
    match env.filter(|t| !t.is_empty()).or_else(|| file.token.clone()) {
        Some(t) => Token::new(t).map(Some),
        None if owner_set => Ok(None),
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
    fn env_token_wins_over_file() {
        let file = File {
            api: None,
            token: Some("from-file".into()),
            ..File::default()
        };
        let p = Path::new("/x");
        assert_eq!(
            token(Some("from-env".into()), &file, p, false)
                .unwrap()
                .unwrap()
                .expose(),
            "from-env"
        );
        let t = token(None, &file, p, true).unwrap().unwrap();
        assert_eq!(t.expose(), "from-file");
        let err = token(None, &File::default(), p, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("TRITON_TOKEN"), "{err}");
        assert!(token(None, &File::default(), p, true).unwrap().is_none());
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
