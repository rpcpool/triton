//! `triton secret`: store, list and delete your secrets in the confidential KBS. A machine reads a
//! secret at `kbs:///<owner>/secret/<name>`. Values travel over TLS that ends inside the KBS VM.

use std::collections::BTreeSet;
use std::io::{IsTerminal as _, Read as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::kbs::verify::{self, TrustArgs};
use crate::kbs::write::{self, Kind, MAX_VALUE, Writer};
use crate::machine::api::Client;
use crate::machine::{self, config};

pub const EXAMPLES: &str = "\
Examples:
  # Store a secret from a file, then from stdin
  triton secret put db-password --from-file ./db-password.txt --no-revocations
  printf '%s' \"$API_KEY\" | triton secret put api-key --no-revocations

  # List and delete secrets
  triton secret ls --no-revocations
  triton secret rm api-key --no-revocations

  # Inside a machine, read a secret through the Confidential Data Hub
  curl http://127.0.0.1:8006/cdh/resource/<account>/secret/db-password";

#[derive(clap::Args)]
pub struct Args {
    #[command(flatten)]
    pub opts: machine::Opts,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(clap::Subcommand)]
pub enum Command {
    /// Store a secret, or replace its value. The value comes from --from-file or stdin.
    #[command(after_help = EXAMPLES)]
    Put(PutArgs),
    /// List the names of your secrets. The KBS never returns a value.
    #[command(visible_alias = "list", after_help = EXAMPLES)]
    Ls(LsArgs),
    /// Delete a secret.
    #[command(visible_alias = "delete", after_help = EXAMPLES)]
    Rm(RmArgs),
}

#[derive(clap::Args)]
pub struct PutArgs {
    /// Secret name: [a-z0-9][a-z0-9._-]{0,62}.
    name: String,
    /// Read the value from this file instead of stdin. At most 64 KiB.
    #[arg(long, value_name = "PATH")]
    from_file: Option<PathBuf>,
    #[command(flatten)]
    trust: TrustArgs,
}

#[derive(clap::Args)]
pub struct LsArgs {
    #[command(flatten)]
    trust: TrustArgs,
}

#[derive(clap::Args)]
pub struct RmArgs {
    /// Secret name.
    name: String,
    #[command(flatten)]
    trust: TrustArgs,
}

/// A verified KBS connection with a write ticket for the caller's account.
pub struct Session {
    pub owner: String,
    pub url: String,
    /// The genesis hash of the KBS identity.
    pub genesis: String,
    pub ticket: String,
    pub writer: Writer,
}

impl Session {
    /// Looks up the account, verifies the KBS and gets a write ticket.
    pub async fn open(client: &Client, trust: &TrustArgs) -> anyhow::Result<Self> {
        let owner = client.account().await.context("look up your account")?;
        let checked = verify::establish(trust).await?;
        let writer = Writer::connect(&checked)?;
        let ticket = client
            .kbs_ticket()
            .await
            .context("get a KBS write ticket")?;
        Ok(Self {
            owner,
            url: checked.url,
            genesis: checked.genesis,
            ticket: ticket.ticket,
            writer,
        })
    }
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let json = args.opts.json;
    let root = names_root()?;
    match args.command {
        Command::Put(a) => {
            check_name(&a.name)?;
            let value = read_value(a.from_file.as_deref())?;
            let client = machine::client(&args.opts)?;
            let s = Session::open(&client, &a.trust).await?;
            let missing = put(&s, &root, &a.name, value).await?;
            let uri = write::uri(&s.owner, Kind::Secret, &a.name);
            if json {
                print_json(&json!({ "name": a.name, "uri": uri, "genesis": s.genesis }))?;
            } else {
                println!("stored secret {} at {uri}", a.name);
            }
            note_missing(&missing);
        }
        Command::Ls(a) => {
            let client = machine::client(&args.opts)?;
            let s = Session::open(&client, &a.trust).await?;
            let (names, missing) = ls(&s, &root).await?;
            if json {
                print_json(&json!({
                    "genesis": s.genesis,
                    "secrets": names,
                    "missing_since_identity_change": missing,
                }))?;
            } else if names.is_empty() {
                println!("no secrets");
            } else {
                for n in &names {
                    println!("{n}");
                }
            }
            note_missing(&missing);
        }
        Command::Rm(a) => {
            check_name(&a.name)?;
            let client = machine::client(&args.opts)?;
            let s = Session::open(&client, &a.trust).await?;
            if !rm(&s, &root, &a.name).await? {
                bail!("secret {} does not exist", a.name);
            }
            if json {
                print_json(&json!({ "name": a.name, "deleted": true }))?;
            } else {
                println!("deleted secret {}", a.name);
            }
        }
    }
    Ok(())
}

fn check_name(name: &str) -> anyhow::Result<()> {
    ensure!(
        write::valid_name(name),
        "the secret name {name:?} must match [a-z0-9][a-z0-9._-]{{0,62}}"
    );
    Ok(())
}

/// Reads the value from `file` or stdin. It must hold 1 to 64 KiB.
fn read_value(file: Option<&Path>) -> anyhow::Result<Vec<u8>> {
    let mut value = Vec::new();
    let limit = MAX_VALUE as u64 + 1;
    match file {
        Some(p) => {
            std::fs::File::open(p)
                .with_context(|| format!("open {}", p.display()))?
                .take(limit)
                .read_to_end(&mut value)
                .with_context(|| format!("read {}", p.display()))?;
        }
        None => {
            let stdin = std::io::stdin();
            if stdin.is_terminal() {
                eprintln!("triton: reading the secret from stdin; end it with Ctrl-D");
            }
            stdin
                .lock()
                .take(limit)
                .read_to_end(&mut value)
                .context("read stdin")?;
        }
    }
    check_value(&value)?;
    Ok(value)
}

fn check_value(value: &[u8]) -> anyhow::Result<()> {
    ensure!(!value.is_empty(), "the secret value is empty");
    ensure!(
        value.len() <= MAX_VALUE,
        "the secret value is larger than {MAX_VALUE} bytes"
    );
    Ok(())
}

/// Stores the secret and records its name. Returns the names to put again after an identity change.
pub async fn put(
    s: &Session,
    root: &Path,
    name: &str,
    value: Vec<u8>,
) -> anyhow::Result<BTreeSet<String>> {
    s.writer
        .put(&s.ticket, &s.owner, Kind::Secret, name, value)
        .await?;
    let mut names = Names::load(root, &s.genesis)?;
    names.bind(&s.url, &s.owner);
    names.secrets.insert(name.to_owned());
    names.save(root, &s.genesis)?;
    Names::missing(root, s, &names.secrets)
}

/// The secret names in the KBS, and the names to put again after an identity change.
pub async fn ls(s: &Session, root: &Path) -> anyhow::Result<(BTreeSet<String>, BTreeSet<String>)> {
    let names: BTreeSet<String> = s
        .writer
        .list(&s.ticket, &s.owner)
        .await?
        .into_iter()
        .filter(|r| r.kind == Kind::Secret.as_str())
        .map(|r| r.tag)
        .collect();
    let mut local = Names::load(root, &s.genesis)?;
    local.bind(&s.url, &s.owner);
    local.secrets = names.clone();
    local.save(root, &s.genesis)?;
    let missing = Names::missing(root, s, &names)?;
    Ok((names, missing))
}

/// Deletes the secret and forgets its name. False when the KBS had no such secret.
pub async fn rm(s: &Session, root: &Path, name: &str) -> anyhow::Result<bool> {
    let existed = s
        .writer
        .delete(&s.ticket, &s.owner, Kind::Secret, name)
        .await?;
    let mut names = Names::load(root, &s.genesis)?;
    if names.secrets.remove(name) {
        names.save(root, &s.genesis)?;
    }
    Ok(existed)
}

fn note_missing(missing: &BTreeSet<String>) {
    if missing.is_empty() {
        return;
    }
    let list: Vec<_> = missing.iter().map(String::as_str).collect();
    eprintln!(
        "triton: the KBS has a new identity since you stored these secrets: {}. \
         Run `triton secret put` for each of them again.",
        list.join(", ")
    );
}

fn print_json(v: &impl Serialize) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

/// `$XDG_DATA_HOME/triton/kbs`, or `~/.local/share/triton/kbs`.
fn names_root() -> anyhow::Result<PathBuf> {
    Ok(config::xdg_dir("XDG_DATA_HOME", ".local/share")?
        .join("triton")
        .join("kbs"))
}

/// The secret names stored under one KBS identity, at `<root>/<genesis>/secrets.json`.
/// It holds names only, never values.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Names {
    url: String,
    owner: String,
    secrets: BTreeSet<String>,
}

impl Names {
    fn path(root: &Path, genesis: &str) -> anyhow::Result<PathBuf> {
        ensure!(
            !genesis.is_empty() && genesis.bytes().all(|b| b.is_ascii_hexdigit()),
            "the genesis hash {genesis:?} is not hex"
        );
        Ok(root.join(genesis).join("secrets.json"))
    }

    fn load(root: &Path, genesis: &str) -> anyhow::Result<Self> {
        let path = Self::path(root, genesis)?;
        match std::fs::read(&path) {
            Ok(b) => {
                serde_json::from_slice(&b).with_context(|| format!("parse {}", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
        }
    }

    fn bind(&mut self, url: &str, owner: &str) {
        url.clone_into(&mut self.url);
        owner.clone_into(&mut self.owner);
    }

    fn save(&self, root: &Path, genesis: &str) -> anyhow::Result<()> {
        let path = Self::path(root, genesis)?;
        let dir = path.parent().context("the names file has no folder")?;
        machine::store::create_private_dir(dir)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer_pretty(&mut tmp, self)?;
        tmp.persist(&path)
            .with_context(|| format!("write {}", path.display()))?;
        Ok(())
    }

    /// Names stored for the same KBS URL and account under another identity, and absent from
    /// `current`.
    fn missing(
        root: &Path,
        s: &Session,
        current: &BTreeSet<String>,
    ) -> anyhow::Result<BTreeSet<String>> {
        let mut missing = BTreeSet::new();
        let entries = match std::fs::read_dir(root) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(missing),
            Err(e) => return Err(e).with_context(|| format!("read {}", root.display())),
        };
        for entry in entries {
            let name = entry?.file_name();
            let Some(genesis) = name.to_str() else {
                continue;
            };
            if genesis == s.genesis || Self::path(root, genesis).is_err() {
                continue;
            }
            let Ok(other) = Self::load(root, genesis) else {
                continue;
            };
            if other.url == s.url && other.owner == s.owner {
                missing.extend(other.secrets.difference(current).cloned());
            }
        }
        Ok(missing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kbs::write::double;
    use crate::machine::api::mock;

    const G1: &str = "aa";
    const G2: &str = "bb";

    async fn session(genesis: &str) -> (Session, double::Store) {
        let (writer, store) = double::writer().await;
        let (api, _) = mock::serve("registry.ontriton.io").await;
        let owner = api.account().await.unwrap();
        let ticket = api.kbs_ticket().await.unwrap().ticket;
        let s = Session {
            owner,
            url: verify::DEFAULT_URL.into(),
            genesis: genesis.into(),
            ticket,
            writer,
        };
        (s, store)
    }

    #[tokio::test]
    async fn put_ls_rm_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let (s, store) = session(G1).await;
        assert!(
            put(&s, dir.path(), "db", b"pw".to_vec())
                .await
                .unwrap()
                .is_empty()
        );
        put(&s, dir.path(), "api-key", b"k".to_vec()).await.unwrap();
        // The registry credentials are not a secret and stay out of the list.
        s.writer
            .put(&s.ticket, &s.owner, Kind::Registry, "auth", b"{}".to_vec())
            .await
            .unwrap();
        assert_eq!(
            store.lock().unwrap()[&(s.owner.clone(), "secret".into(), "db".into())],
            b"pw"
        );
        let (names, missing) = ls(&s, dir.path()).await.unwrap();
        assert_eq!(names, BTreeSet::from(["api-key".into(), "db".into()]));
        assert!(missing.is_empty());
        assert!(rm(&s, dir.path(), "db").await.unwrap());
        assert!(!rm(&s, dir.path(), "db").await.unwrap());
        let local = Names::load(dir.path(), G1).unwrap();
        assert_eq!(local.secrets, BTreeSet::from(["api-key".into()]));
        assert_eq!(local.owner, mock::OWNER);
        let text = std::fs::read_to_string(dir.path().join(G1).join("secrets.json")).unwrap();
        assert!(!text.contains("pw"));
    }

    #[tokio::test]
    async fn a_new_identity_lists_the_names_to_put_again() {
        let dir = tempfile::tempdir().unwrap();
        let (old, _) = session(G1).await;
        put(&old, dir.path(), "db", b"pw".to_vec()).await.unwrap();
        put(&old, dir.path(), "api-key", b"k".to_vec())
            .await
            .unwrap();
        let (new, _) = session(G2).await;
        let (names, missing) = ls(&new, dir.path()).await.unwrap();
        assert!(names.is_empty());
        assert_eq!(missing, BTreeSet::from(["api-key".into(), "db".into()]));
        let missing = put(&new, dir.path(), "db", b"pw".to_vec()).await.unwrap();
        assert_eq!(missing, BTreeSet::from(["api-key".into()]));
        // Another KBS URL is not an identity change of this one.
        let mut other = Names::load(dir.path(), G1).unwrap();
        other.url = "https://kbs.example.org".into();
        other.save(dir.path(), G1).unwrap();
        assert!(ls(&new, dir.path()).await.unwrap().1.is_empty());
    }

    #[test]
    fn values_and_names_are_checked_before_any_call() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v");
        std::fs::write(&p, vec![b'x'; MAX_VALUE]).unwrap();
        assert_eq!(read_value(Some(&p)).unwrap().len(), MAX_VALUE);
        std::fs::write(&p, vec![b'x'; MAX_VALUE + 1]).unwrap();
        assert!(
            read_value(Some(&p))
                .unwrap_err()
                .to_string()
                .contains("larger")
        );
        std::fs::write(&p, b"").unwrap();
        assert!(
            read_value(Some(&p))
                .unwrap_err()
                .to_string()
                .contains("empty")
        );
        assert!(check_name("db.password").is_ok());
        assert!(check_name("DB").is_err());
        assert!(Names::path(dir.path(), "../x").is_err());
    }

    #[test]
    fn the_flags_parse() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: Args,
        }
        let cli = Cli::try_parse_from(["t", "put", "db", "--from-file", "x", "--no-revocations"])
            .unwrap();
        assert!(matches!(cli.args.command, Command::Put(_)));
        assert!(Cli::try_parse_from(["t", "list", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["t", "delete", "db"]).is_ok());
        assert!(Cli::try_parse_from(["t", "put"]).is_err());
    }
}
