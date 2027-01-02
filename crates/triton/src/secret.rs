//! `triton secret`: store, list and delete your secrets in the confidential KBS. A machine reads a
//! secret when its create named it with `--secret`. A protected secret also needs the signature
//! of your hardware key. Values travel over TLS that ends inside the KBS VM.

mod guest;

use std::collections::BTreeSet;
use std::io::{IsTerminal as _, Read as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256, Sha384};
use triton_approval::{Scope, Statement};
use triton_attest::handoff::ReleaseTag;
use zeroize::Zeroizing;

use crate::kbs::protect::FIRST_RELEASE;
use crate::kbs::verify::{self, Checked, TrustArgs};
use crate::kbs::write::{self, Kind, MAX_VALUE, Writer};
use crate::key::group::{Desk, Group, Groups};
use crate::machine;
use crate::machine::api::Client;

pub const EXAMPLES: &str = "\
Examples:
  # Store a secret in KBS series a from a file, then from stdin
  triton secret put db-password --series a --from-file ./db-password.txt
  printf '%s' \"$API_KEY\" | triton secret put api-key

  # Store it so that only a machine you approve with your hardware key can read it
  triton key add yubikey --fido2
  triton secret put db-password --protect --from-file ./db-password.txt

  # List and delete secrets
  triton secret ls
  triton secret rm api-key

  # Let a machine read the secret
  triton machine create --region <region> --secret db-password --image <image>@sha256:<digest>

  # Let it also read every unprotected secret that starts with myapp-
  triton machine create --region <region> --secret db-password --secret 'myapp-*' --image <image>@sha256:<digest>

  # Inside a machine with TRITON_ACCOUNT_ID set: store a secret that only this machine can read
  triton secret put session-key --attested --from-file ./session-key

  # Inside a machine, read both through the Confidential Data Hub
  curl --fail --noproxy '*' http://127.0.0.1:8006/cdh/resource/$TRITON_ACCOUNT_ID/secret/db-password | my-app
  curl --fail --noproxy '*' http://127.0.0.1:8006/cdh/resource/$TRITON_ACCOUNT_ID/_machine.self/session-key | my-app";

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
    /// Read the value from this file instead of stdin. At most 256 KiB.
    #[arg(long, value_name = "PATH")]
    from_file: Option<PathBuf>,
    /// Inside a machine: store a secret that only this machine can read.
    #[arg(long, requires = "account", conflicts_with = "protect")]
    attested: bool,
    /// Sign the value with your hardware key. Only a machine that you approve can read it.
    #[arg(long)]
    protect: bool,
    /// With --protect: a key of the group, by its name in `triton key ls`. Repeat it for each key
    /// of the group. Without it: your group, or a new one from all your keys.
    #[arg(
        long = "key",
        value_name = "NAME",
        requires = "protect",
        verbatim_doc_comment
    )]
    keys: Vec<String>,
    /// Expected account UUID. Required with --attested.
    #[arg(long, env = "TRITON_ACCOUNT_ID")]
    account: Option<String>,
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
    /// Secret name. A name in full, as `triton secret ls` shows it, selects a protected secret or
    /// one that a machine stored.
    #[arg(verbatim_doc_comment)]
    name: String,
    #[command(flatten)]
    trust: TrustArgs,
}

/// A verified KBS connection with a write ticket for the caller's account.
pub struct Session {
    pub owner: String,
    pub url: String,
    /// The series label in the pinned genesis doc.
    pub series: String,
    /// The genesis hash of the KBS identity.
    pub genesis: String,
    pub ticket: Zeroizing<String>,
    pub writer: Writer,
    /// A release behind this KBS that is older than the first one with protected secrets.
    pub too_old: Option<String>,
}

/// The release in `checked` that is too old for protected secrets. Every report counts, because
/// the writer connects to any of them.
pub fn too_old(checked: &Checked) -> Option<String> {
    let first = ReleaseTag::parse(FIRST_RELEASE).expect("a release tag");
    let reports = checked.live.iter().chain([&checked.evidence]);
    let old = |tag: &str| ReleaseTag::parse(tag).map_or(true, |t| t.precedence(&first).is_lt());
    reports
        .map(|r| r.release.as_str())
        .find(|tag| old(tag))
        .map(str::to_owned)
}

/// The error for a KBS without protected secrets.
pub fn require(too_old: Option<&str>) -> anyhow::Result<()> {
    match too_old {
        None => Ok(()),
        Some(tag) => bail!("this KBS runs {tag}, which does not support protected secrets yet"),
    }
}

impl Session {
    /// Looks up the account, verifies the KBS and gets a write ticket.
    pub async fn open(client: &Client, trust: &TrustArgs) -> anyhow::Result<Self> {
        let owner = client.account().await.context("look up your account")?;
        Self::with(client, owner, &verify::establish(trust).await?).await
    }

    /// A session with the KBS that `checked` describes.
    pub async fn with(client: &Client, owner: String, checked: &Checked) -> anyhow::Result<Self> {
        let writer = Writer::connect(checked)?;
        let mut session = Self {
            owner,
            url: checked.url.clone(),
            series: checked.series.clone(),
            genesis: checked.genesis.clone(),
            ticket: Zeroizing::default(),
            writer,
            too_old: too_old(checked),
        };
        session.renew(client).await?;
        Ok(session)
    }

    /// Gets a new ticket. One lasts five minutes, and a person can need longer for a signature.
    pub async fn renew(&mut self, client: &Client) -> anyhow::Result<()> {
        let ticket = client
            .kbs_ticket(self.writer.series())
            .await
            .context("get a KBS write ticket")?;
        write::check_ticket(&ticket.ticket, self.writer.audience())?;
        self.ticket = ticket.ticket.into();
        Ok(())
    }

    /// Fails when this KBS has no protected secrets.
    pub fn require_protection(&self) -> anyhow::Result<()> {
        require(self.too_old.as_deref())
    }

    /// Runs `f` with what every signed statement names: the KBS identity and the account.
    pub fn scoped<T>(
        &self,
        f: impl FnOnce(Scope<'_>) -> triton_approval::Result<T>,
    ) -> anyhow::Result<T> {
        let mut genesis = [0; 64];
        hex::decode_to_slice(&self.genesis, &mut genesis)
            .context("the genesis hash is not SHA-512")?;
        Ok(f(Scope {
            genesis: &genesis,
            account: &self.owner,
        })?)
    }
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let json = args.opts.json;
    match args.command {
        Command::Put(a) => {
            check_name(&a.name)?;
            let mut desk = match a.protect {
                true => Some(Desk::open()?),
                false => None,
            };
            if let Some(desk) = &desk {
                desk.device.ready()?;
            }
            let value = read_value(a.from_file.as_deref())?;
            if a.attested {
                return guest::put(a, value, json).await;
            }
            let root = names_root()?;
            let client = machine::client(&args.opts)?;
            let mut s = Session::open(&client, &a.trust).await?;
            ensure!(
                a.account.as_ref().is_none_or(|id| id == &s.owner),
                "the authenticated account differs from the expected account"
            );
            if let Some(desk) = &mut desk {
                let group = protect(&client, &mut s, desk, &a.name, value, &a.keys).await?;
                let kind = Kind::ProtectedSecret(group.id.clone());
                let uri = write::uri(&s.owner, &kind, &a.name);
                if json {
                    print_json(&json!({
                        "name": a.name, "uri": uri, "series": s.series, "genesis": s.genesis,
                        "group": group.id.as_str(),
                    }))?;
                } else {
                    println!("stored protected secret {} at {uri}", a.name);
                    println!("keys: {}", desk.ring.names(&group.keys));
                }
                return Ok(());
            }
            let missing = put(&s, &root, &a.name, value).await?;
            let uri = write::uri(&s.owner, &Kind::Secret, &a.name);
            if json {
                print_json(&json!({
                    "name": a.name, "uri": uri, "series": s.series, "genesis": s.genesis,
                }))?;
            } else {
                println!("stored secret {} at {uri}", a.name);
            }
            note_missing(&missing);
        }
        Command::Ls(a) => {
            let root = names_root()?;
            let client = machine::client(&args.opts)?;
            let s = Session::open(&client, &a.trust).await?;
            let (names, missing) = ls(&s, &root).await?;
            let full = full_names(&s).await?;
            if json {
                print_json(&json!({
                    "series": s.series,
                    "genesis": s.genesis,
                    "secrets": names,
                    "full_names": full,
                    "missing_since_identity_change": missing,
                }))?;
            } else if names.is_empty() && full.is_empty() {
                println!("no secrets");
            } else {
                for n in names.iter().chain(&full) {
                    println!("{n}");
                }
            }
            note_missing(&missing);
        }
        Command::Rm(a) => {
            let full = match a.name.contains('/') {
                true => Some(parse_full(&a.name)?),
                false => check_name(&a.name).map(|()| None)?,
            };
            let root = names_root()?;
            let client = machine::client(&args.opts)?;
            let s = Session::open(&client, &a.trust).await?;
            match full {
                Some((Kind::Secret, name)) => rm(&s, &root, &name).await?,
                Some((kind, name)) => rm_full(&s, kind, &name).await?,
                None => rm(&s, &root, &a.name).await?,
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

/// Stores a protected secret: one signature, then the value.
async fn protect(
    client: &Client,
    s: &mut Session,
    desk: &mut Desk,
    name: &str,
    value: Zeroizing<Vec<u8>>,
    named: &[String],
) -> anyhow::Result<Group> {
    s.require_protection()?;
    let groups = Groups::read(s, &desk.ring).await?;
    let listed = s.writer.list(&s.ticket, &s.owner).await?;
    let mut holding = Vec::new();
    for r in listed.iter().filter(|r| r.tag == name) {
        match r.kind.parse() {
            Ok(Kind::ProtectedSecret(g)) => holding.push(g),
            Ok(Kind::Secret) => eprintln!(
                "note: an unprotected secret named {name} exists too. Delete it with `triton \
                 secret rm {name}`, or name this one in full when you create a machine"
            ),
            _ => {}
        }
    }
    let group = groups.choose(&desk.ring, named, &holding)?;
    group.warn_single();
    let hash = Sha384::digest(&value).into();
    let statement = s.scoped(|scope| Statement::store(scope, &group.id, name, &hash))?;
    eprintln!("store secret {name} for key group {}", group.id);
    let by = desk.sign_for(&statement, &[&group.keys])?.remove(0);
    s.renew(client).await?;
    group.start(s).await?;
    let (ticket, keys) = (&s.ticket, &group.keys);
    s.writer
        .put_protected(ticket, &s.owner, &group.id, name, value, keys, &by)
        .await?;
    Ok(group)
}

/// Splits `<type>/<name>` of a protected secret, an own secret of a machine or a plain secret.
pub fn parse_full(text: &str) -> anyhow::Result<(Kind, String)> {
    let parsed = text
        .split_once('/')
        .and_then(|(kind, name)| Some((kind.parse::<Kind>().ok()?, name)))
        .filter(|(kind, name)| !kind.is_image_key() && write::valid_name(name));
    let (kind, name) = parsed.with_context(|| {
        format!("{text:?} is not a secret name in full. `triton secret ls` shows the names")
    })?;
    Ok((kind, name.to_owned()))
}

/// The full names of the protected secrets and of the secrets that machines stored.
async fn full_names(s: &Session) -> anyhow::Result<BTreeSet<String>> {
    let listed = s.writer.list(&s.ticket, &s.owner).await?;
    let special = |kind: &str| matches!(kind.parse(), Ok(Kind::ProtectedSecret(_) | Kind::Own(_)));
    Ok(listed
        .iter()
        .filter(|r| special(&r.kind))
        .map(|r| format!("{}/{}", r.kind, r.tag))
        .collect())
}

/// Deletes the secret that `kind` and `name` name in full.
async fn rm_full(s: &Session, kind: Kind, name: &str) -> anyhow::Result<()> {
    let full = format!("{kind}/{name}");
    let listed = s.writer.list(&s.ticket, &s.owner).await?;
    ensure!(
        listed
            .iter()
            .any(|r| format!("{}/{}", r.kind, r.tag) == full),
        "no secret named {full} in the KBS"
    );
    let deleted = s.writer.delete(&s.ticket, &s.owner, kind, name);
    deleted.await.map_err(hint_unknown)
}

fn check_name(name: &str) -> anyhow::Result<()> {
    ensure!(
        write::valid_name(name),
        "the secret name {name:?} must match [a-z0-9][a-z0-9._-]{{0,62}}"
    );
    Ok(())
}

/// Reads a value of 1 byte to 256 KiB from `file` or stdin.
fn read_value(file: Option<&Path>) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut value = Zeroizing::new(Vec::new());
    let limit = MAX_VALUE as u64 + 1;
    match file {
        Some(p) => {
            let file = std::fs::File::open(p).with_context(|| format!("open {}", p.display()))?;
            // A path such as /dev/stdin can name the terminal too.
            refuse_terminal(file.is_terminal())?;
            file.take(limit)
                .read_to_end(&mut value)
                .with_context(|| format!("read {}", p.display()))?;
        }
        None => {
            let stdin = std::io::stdin();
            refuse_terminal(stdin.is_terminal())?;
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

/// A terminal shows what you type and keeps it in its scrollback, so it never gives the value.
fn refuse_terminal(is_terminal: bool) -> anyhow::Result<()> {
    ensure!(
        !is_terminal,
        "the value would come from a terminal, which shows the secret as you type it: pass \
         --from-file with a regular file, or pipe the value into this command"
    );
    Ok(())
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
    value: impl Into<Zeroizing<Vec<u8>>>,
) -> anyhow::Result<BTreeSet<String>> {
    let value = value.into();
    // The lock covers the write and the record of its name, so runs record in the KBS order.
    let _lock = lock(root).await?;
    let stored = s.writer.put(&s.ticket, &s.owner, Kind::Secret, name, value);
    stored.await.map_err(hint_unknown)?;
    // The KBS holds the value now, so a local names error is a warning and never the result.
    let recorded = record_put(s, root, name).await;
    // The reminders of other identities go only after this identity has recorded the name.
    Ok(noted(recorded.and_then(|missing| {
        Names::restored(root, s, name)?;
        Ok(missing)
    })))
}

/// Records the names after a put and returns the names to put again.
async fn record_put(s: &Session, root: &Path, name: &str) -> anyhow::Result<BTreeSet<String>> {
    // Only the names in the KBS now show what is missing; names from other computers count.
    match remote_names(s).await {
        Ok(names) => {
            record(root, s, names.clone())?;
            Names::missing(root, s, &names)
        }
        Err(_) => {
            let mut names = Names::load(root, &s.genesis, s)?;
            names.secrets.insert(name.to_owned());
            names.save(root, &s.genesis)?;
            Ok(BTreeSet::new())
        }
    }
}

/// Says what to do after a change with an unknown outcome: repeat it.
fn hint_unknown(e: anyhow::Error) -> anyhow::Error {
    match e.is::<write::UnknownOutcome>() || e.is::<write::Unconfirmed>() {
        true => e.context(
            "run this command again: a repeated put or rm is safe. `triton secret ls` shows \
             the names that the KBS holds, not their values, so it cannot confirm an overwrite",
        ),
        false => e,
    }
}

/// The value of a local names update. An error becomes a warning and the default value.
fn noted<T: Default>(updated: anyhow::Result<T>) -> T {
    updated.unwrap_or_else(|e| {
        eprintln!(
            "triton: WARNING: the KBS holds the change, and the local list of secret names \
             was not updated: {e:#}. Run `triton secret ls` to refresh it."
        );
        T::default()
    })
}

/// The secret names that the KBS holds for the account now.
async fn remote_names(s: &Session) -> anyhow::Result<BTreeSet<String>> {
    let listed = s.writer.list(&s.ticket, &s.owner).await?;
    Ok(listed
        .into_iter()
        .filter(|r| r.kind == Kind::Secret.to_string())
        .map(|r| r.tag)
        .collect())
}

/// Saves `secrets` as the names under the session's identity.
fn record(root: &Path, s: &Session, secrets: BTreeSet<String>) -> anyhow::Result<()> {
    // The file is replaced and never read, so a damaged one heals here.
    let local = Names {
        url: s.url.clone(),
        owner: s.owner.clone(),
        secrets,
    };
    local.save(root, &s.genesis)
}

/// The secret names in the KBS, and the names to put again after an identity change.
pub async fn ls(s: &Session, root: &Path) -> anyhow::Result<(BTreeSet<String>, BTreeSet<String>)> {
    // The lock covers the remote list, so a concurrent `put` lands after this snapshot.
    let _lock = lock(root).await?;
    let names = remote_names(s).await?;
    record(root, s, names.clone())?;
    let missing = Names::missing(root, s, &names)?;
    Ok((names, missing))
}

/// Deletes the secret and forgets its name under every identity of this KBS URL and account.
/// A name that the KBS does not list is an error, and no DELETE goes out. The local record of
/// that name goes either way.
pub async fn rm(s: &Session, root: &Path, name: &str) -> anyhow::Result<()> {
    let _lock = lock(root).await?;
    if !remote_names(s).await?.contains(name) {
        noted(Names::forget(root, s, name));
        let full = full_names(s).await?;
        let end = format!("/{name}");
        if let Some(full) = full.iter().find(|f| f.ends_with(&end)) {
            bail!(
                "no unprotected secret named {name} in the KBS. Delete this one by its name in full: {full}"
            );
        }
        bail!("no secret named {name} in the KBS");
    }
    let deleted = s.writer.delete(&s.ticket, &s.owner, Kind::Secret, name);
    deleted.await.map_err(hint_unknown)?;
    noted(Names::forget(root, s, name));
    Ok(())
}

/// Takes the exclusive lock that serialises every change of the secret names under `root`.
async fn lock(root: &Path) -> anyhow::Result<std::fs::File> {
    let path = root.join(LOCK);
    machine::store::create_private_dir(root)?;
    tokio::task::spawn_blocking(move || {
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            ensure!(
                meta.file_type().is_file(),
                "{} is not a regular file",
                path.display()
            );
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let file = opts
            .open(&path)
            .with_context(|| format!("open {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let lmeta = std::fs::symlink_metadata(&path)
                .with_context(|| format!("stat {}", path.display()))?;
            let fmeta = file
                .metadata()
                .with_context(|| format!("fstat {}", path.display()))?;
            ensure!(
                lmeta.file_type().is_file()
                    && fmeta.file_type().is_file()
                    && lmeta.dev() == fmeta.dev()
                    && lmeta.ino() == fmeta.ino(),
                "{} is not a regular file",
                path.display()
            );
        }
        file.lock()
            .with_context(|| format!("lock {}", path.display()))?;
        Ok(file)
    })
    .await?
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
    crate::kbs::data_root()
}

const LOCK: &str = "secrets.lock";
const MAX_NAMES_FILE: usize = 1024 * 1024;

/// The secret names of one account at one KBS URL under one KBS identity, at
/// `<root>/<genesis>/secrets/<owner>/<sha256 of the URL>.json`. It holds names only, never values.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Names {
    url: String,
    owner: String,
    secrets: BTreeSet<String>,
}

impl Names {
    fn path(root: &Path, genesis: &str, url: &str, owner: &str) -> anyhow::Result<PathBuf> {
        ensure!(
            !genesis.is_empty() && genesis.bytes().all(|b| b.is_ascii_hexdigit()),
            "the genesis hash {genesis:?} is not hex"
        );
        ensure!(
            machine::api::valid_account(owner),
            "owner {owner:?} is not a valid account ID"
        );
        let file = format!("{}.json", hex::encode(Sha256::digest(url.as_bytes())));
        Ok(root.join(genesis).join("secrets").join(owner).join(file))
    }

    /// The names for the session's URL and account under `genesis`. Empty when none are stored.
    fn load(root: &Path, genesis: &str, s: &Session) -> anyhow::Result<Self> {
        let path = Self::path(root, genesis, &s.url, &s.owner)?;
        let names: Self = match std::fs::symlink_metadata(&path) {
            Ok(lmeta) => {
                ensure!(
                    lmeta.file_type().is_file(),
                    "{} is not a regular file",
                    path.display()
                );
                let file = std::fs::File::open(&path)
                    .with_context(|| format!("read {}", path.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    let fmeta = file
                        .metadata()
                        .with_context(|| format!("read {}", path.display()))?;
                    ensure!(
                        fmeta.file_type().is_file()
                            && lmeta.dev() == fmeta.dev()
                            && lmeta.ino() == fmeta.ino(),
                        "{} is not a regular file",
                        path.display()
                    );
                }
                let mut bytes = Vec::new();
                file.take(MAX_NAMES_FILE as u64 + 1)
                    .read_to_end(&mut bytes)
                    .with_context(|| format!("read {}", path.display()))?;
                ensure!(
                    bytes.len() <= MAX_NAMES_FILE,
                    "{} is larger than {MAX_NAMES_FILE} bytes",
                    path.display()
                );
                serde_json::from_slice(&bytes)
                    .with_context(|| format!("parse {}", path.display()))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self {
                url: s.url.clone(),
                owner: s.owner.clone(),
                secrets: BTreeSet::new(),
            },
            Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
        };
        ensure!(
            names.url == s.url && names.owner == s.owner,
            "{} names another KBS URL or account",
            path.display()
        );
        Ok(names)
    }

    fn save(&self, root: &Path, genesis: &str) -> anyhow::Result<()> {
        let path = Self::path(root, genesis, &self.url, &self.owner)?;
        let dir = path.parent().context("the names file has no folder")?;
        machine::store::create_private_dir(dir)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer_pretty(&mut tmp, self)?;
        tmp.persist(&path)
            .with_context(|| format!("write {}", path.display()))?;
        Ok(())
    }

    /// Every KBS identity with a folder under `root`.
    fn identities(root: &Path) -> anyhow::Result<Vec<String>> {
        let entries = match std::fs::read_dir(root) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e).with_context(|| format!("read {}", root.display())),
        };
        let mut found = Vec::new();
        for entry in entries {
            let entry = entry.with_context(|| format!("read {}", root.display()))?;
            if !entry
                .file_type()
                .with_context(|| format!("read {}", root.display()))?
                .is_dir()
            {
                continue;
            }
            if let Some(genesis) = entry.file_name().to_str()
                && genesis.bytes().all(|b| b.is_ascii_hexdigit())
            {
                found.push(genesis.to_owned());
            }
        }
        Ok(found)
    }

    /// Names stored for the same KBS URL and account under another identity, and absent from
    /// `current`.
    fn missing(
        root: &Path,
        s: &Session,
        current: &BTreeSet<String>,
    ) -> anyhow::Result<BTreeSet<String>> {
        let mut missing = BTreeSet::new();
        for genesis in Self::identities(root)? {
            if genesis == s.genesis {
                continue;
            }
            if let Ok(other) = Self::load(root, &genesis, s) {
                missing.extend(other.secrets.difference(current).cloned());
            }
        }
        Ok(missing)
    }

    /// Removes `name` for the session's URL and account under every identity, so a deleted
    /// secret is never listed as missing.
    fn forget(root: &Path, s: &Session, name: &str) -> anyhow::Result<()> {
        let mut names = Self::load(root, &s.genesis, s)?;
        if names.secrets.remove(name) {
            names.save(root, &s.genesis)?;
        }
        Self::restored(root, s, name)
    }

    /// Removes `name` under every other identity: this identity holds it now, so a later
    /// delete from any computer brings no reminder back.
    fn restored(root: &Path, s: &Session, name: &str) -> anyhow::Result<()> {
        for genesis in Self::identities(root)? {
            if genesis == s.genesis {
                continue;
            }
            if let Ok(mut other) = Self::load(root, &genesis, s)
                && other.secrets.remove(name)
            {
                other.save(root, &genesis)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kbs::write::double;
    use crate::test_support::{TEST_OWNER as OWNER, silent_listener};

    const G1: &str = "aa";
    const G2: &str = "bb";
    const URL: &str = "https://kbs-a.ontriton.io";
    const OTHER: &str = "0b7d3c2a-1e4f-4a8b-9c6d-5e2f1a0b3c4d";

    async fn session(genesis: &str) -> (Session, double::Store) {
        let (writer, store) = double::writer().await;
        let s = Session {
            owner: OWNER.into(),
            url: URL.into(),
            series: writer.series().into(),
            genesis: genesis.into(),
            ticket: double::ticket(OWNER).into(),
            writer,
            too_old: None,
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
        // An image key is not a secret and stays out of the list.
        s.writer
            .put(&s.ticket, &s.owner, Kind::ImageKey, "wrap", vec![0; 32])
            .await
            .unwrap();
        assert_eq!(
            store.lock().unwrap()[&(s.owner.clone(), "secret".into(), "db".into())],
            b"pw"
        );
        let (names, missing) = ls(&s, dir.path()).await.unwrap();
        assert_eq!(names, BTreeSet::from(["api-key".into(), "db".into()]));
        assert!(missing.is_empty());
        rm(&s, dir.path(), "db").await.unwrap();
        let e = rm(&s, dir.path(), "db").await.unwrap_err();
        assert_eq!(e.to_string(), "no secret named db in the KBS");
        let local = Names::load(dir.path(), G1, &s).unwrap();
        assert_eq!(local.secrets, BTreeSet::from(["api-key".into()]));
        assert_eq!(local.owner, OWNER);
        let path = Names::path(dir.path(), G1, &s.url, &s.owner).unwrap();
        assert!(path.starts_with(dir.path().join(G1).join("secrets").join(OWNER)));
        let text = std::fs::read_to_string(path).unwrap();
        assert!(!text.contains("pw"));
    }

    #[tokio::test]
    async fn identity_change_reminders_follow_live_and_deleted_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let (old, _) = session(G1).await;
        put(&old, dir.path(), "db", b"pw".to_vec()).await.unwrap();
        put(&old, dir.path(), "api-key", b"k".to_vec())
            .await
            .unwrap();
        let (new, store) = session(G2).await;
        let (names, missing) = ls(&new, dir.path()).await.unwrap();
        assert!(names.is_empty());
        assert_eq!(missing, BTreeSet::from(["api-key".into(), "db".into()]));

        // Another KBS URL is not an identity change of this one, nor is a copied file from it.
        let (mut elsewhere, _) = session(G2).await;
        elsewhere.url = "https://kbs.example.org".into();
        assert!(ls(&elsewhere, dir.path()).await.unwrap().1.is_empty());
        let path = Names::path(dir.path(), G1, &elsewhere.url, &elsewhere.owner).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::copy(
            Names::path(dir.path(), G1, &old.url, &old.owner).unwrap(),
            path,
        )
        .unwrap();
        assert!(Names::load(dir.path(), G1, &elsewhere).is_err());
        assert!(ls(&elsewhere, dir.path()).await.unwrap().1.is_empty());

        // A secret restored by another computer clears its reminder without being overwritten.
        let db_key = (new.owner.clone(), "secret".to_owned(), "db".to_owned());
        store
            .lock()
            .unwrap()
            .insert(db_key.clone(), b"live".to_vec());
        let missing = put(&new, dir.path(), "cache", b"c".to_vec()).await.unwrap();
        assert_eq!(missing, BTreeSet::from(["api-key".into()]));
        assert_eq!(store.lock().unwrap()[&db_key], b"live");
        assert_eq!(
            Names::load(dir.path(), G2, &new).unwrap().secrets,
            BTreeSet::from(["cache".into(), "db".into()])
        );

        // Deleting a restored secret does not resurrect its reminder.
        rm(&new, dir.path(), "db").await.unwrap();
        rm(&new, dir.path(), "cache").await.unwrap();
        let (names, missing) = ls(&new, dir.path()).await.unwrap();
        assert!(names.is_empty());
        assert_eq!(missing, BTreeSet::from(["api-key".into()]));

        // Deleting a name that only an earlier identity held fails and clears its reminder.
        assert!(rm(&new, dir.path(), "api-key").await.is_err());
        assert!(ls(&new, dir.path()).await.unwrap().1.is_empty());
    }

    #[tokio::test]
    async fn each_account_keeps_its_own_names() {
        let dir = tempfile::tempdir().unwrap();
        let (a, _) = session(G1).await;
        let (mut b, _) = session(G1).await;
        b.owner = OTHER.into();
        b.ticket = double::ticket(OTHER).into();
        put(&a, dir.path(), "db", b"pw".to_vec()).await.unwrap();
        put(&b, dir.path(), "api-key", b"k".to_vec()).await.unwrap();
        // B's list replaces only B's names, and B's delete leaves A's name alone.
        ls(&b, dir.path()).await.unwrap();
        assert!(rm(&b, dir.path(), "db").await.is_err());
        let names = |s: &Session| Names::load(dir.path(), G1, s).unwrap().secrets;
        assert_eq!(names(&a), BTreeSet::from(["db".into()]));
        assert_eq!(names(&b), BTreeSet::from(["api-key".into()]));
        // After an identity change each account is reminded of its own names only.
        let (mut b2, _) = session(G2).await;
        b2.owner = OTHER.into();
        b2.ticket = double::ticket(OTHER).into();
        let (_, missing) = ls(&b2, dir.path()).await.unwrap();
        assert_eq!(missing, BTreeSet::from(["api-key".into()]));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_puts_keep_every_name() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _) = session(G1).await;
        let s = std::sync::Arc::new(s);
        let want: BTreeSet<String> = (0..16).map(|i| format!("name-{i}")).collect();
        let mut tasks = tokio::task::JoinSet::new();
        for name in want.clone() {
            let (s, root) = (s.clone(), dir.path().to_owned());
            tasks.spawn(async move { put(&s, &root, &name, b"v".to_vec()).await.map(drop) });
        }
        while let Some(done) = tasks.join_next().await {
            done.unwrap().unwrap();
        }
        assert_eq!(Names::load(dir.path(), G1, &s).unwrap().secrets, want);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn put_and_rm_wait_for_the_names_lock_before_they_change_the_kbs() {
        let dir = tempfile::tempdir().unwrap();
        let (s, store) = session(G1).await;
        put(&s, dir.path(), "old", b"v".to_vec()).await.unwrap();
        let s = std::sync::Arc::new(s);
        let held = lock(dir.path()).await.unwrap();
        let (s1, s2) = (s.clone(), s.clone());
        let (r1, r2) = (dir.path().to_owned(), dir.path().to_owned());
        let putting =
            tokio::spawn(async move { put(&s1, &r1, "new", b"v".to_vec()).await.map(drop) });
        let removing = tokio::spawn(async move { rm(&s2, &r2, "old").await });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let names = |store: &double::Store| -> Vec<String> {
            let store = store.lock().unwrap();
            store.keys().map(|(_, _, tag)| tag.clone()).collect()
        };
        // Neither request left while another run held the lock.
        assert_eq!(names(&store), ["old"]);
        drop(held);
        putting.await.unwrap().unwrap();
        removing.await.unwrap().unwrap();
        assert_eq!(names(&store), ["new"]);
        let local = Names::load(dir.path(), G1, &s).unwrap().secrets;
        assert_eq!(local, BTreeSet::from(["new".into()]));
    }

    #[tokio::test]
    async fn a_local_names_error_does_not_change_the_result_of_a_kbs_change() {
        let dir = tempfile::tempdir().unwrap();
        let (s, store) = session(G1).await;
        put(&s, dir.path(), "old", b"v".to_vec()).await.unwrap();
        // The names folder of this identity becomes a file, so no names file can be written.
        std::fs::remove_dir_all(dir.path().join(G1)).unwrap();
        std::fs::write(dir.path().join(G1), b"").unwrap();
        let missing = put(&s, dir.path(), "db", b"pw".to_vec()).await.unwrap();
        assert!(missing.is_empty());
        let key = |name: &str| (s.owner.clone(), "secret".to_owned(), name.to_owned());
        assert_eq!(store.lock().unwrap()[&key("db")], b"pw");
        rm(&s, dir.path(), "old").await.unwrap();
        assert!(!store.lock().unwrap().contains_key(&key("old")));
        assert!(rm(&s, dir.path(), "old").await.is_err());
        // A KBS error is still the result.
        let big = vec![0u8; MAX_VALUE + 1];
        assert!(put(&s, dir.path(), "db", big).await.is_err());
    }

    /// The pty multiplexer is a terminal that every Linux has. A read from it would block.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_that_is_a_terminal_never_gives_the_value() {
        let tty = Path::new("/dev/ptmx");
        if !std::fs::File::open(tty).is_ok_and(|f| f.is_terminal()) {
            return;
        }
        let err = read_value(Some(tty)).unwrap_err().to_string();
        assert!(err.contains("terminal"), "{err}");
    }

    #[tokio::test]
    async fn unknown_and_busy_outcomes_give_the_right_hint() {
        use std::sync::atomic::Ordering;
        let unknown = hint_unknown(anyhow::anyhow!("timed out").context(write::UnknownOutcome));
        let text = format!("{unknown:#}");
        assert!(text.contains("run this command again"), "{text}");
        assert!(text.contains("`triton secret ls`") && text.contains("not their values"));
        assert!(text.contains("outcome is unknown"), "{text}");
        assert_eq!(
            format!("{:#}", hint_unknown(anyhow::anyhow!("connection refused"))),
            "connection refused"
        );

        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = session(G1).await;
        // A KBS that takes the request and never answers gives the unknown-outcome hint.
        let silent = silent_listener().await;
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(300))
            .build()
            .unwrap();
        s.writer = Writer::with_client(&silent, http);
        let e = put(&s, dir.path(), "db", b"pw".to_vec()).await.unwrap_err();
        assert!(format!("{e:#}").contains("`triton secret ls`"), "{e:#}");

        // A 502 (unconfirmed) gives the retry hint; a 503 (busy) does not.
        for (busy, want, stored) in [
            (false, ["run this command again", "may or may not"], 1usize),
            (true, ["busy and stored nothing", ""], 0usize),
        ] {
            let (writer, store, faults) = double::faulty_writer().await;
            s.writer = writer;
            if busy {
                faults.busy.store(1, Ordering::Release);
            } else {
                faults.bad_gateway.store(1, Ordering::Release);
                faults.lands.store(true, Ordering::Release);
            }
            let e = format!(
                "{:#}",
                put(&s, dir.path(), "db", b"pw".to_vec()).await.unwrap_err()
            );
            for needle in want {
                assert!(e.contains(needle), "{busy}: {e}");
            }
            if busy {
                assert!(
                    !e.contains("triton secret ls") && !e.contains("unknown"),
                    "{e}"
                );
            }
            assert_eq!(store.lock().unwrap().len(), stored);
        }
    }

    #[tokio::test]
    async fn rm_of_a_name_the_kbs_does_not_hold_fails_and_clears_the_local_record() {
        let dir = tempfile::tempdir().unwrap();
        let (s, store) = session(G1).await;
        put(&s, dir.path(), "db", b"pw".to_vec()).await.unwrap();
        // Another computer deleted `db`, so the local record is stale.
        store.lock().unwrap().clear();
        let e = rm(&s, dir.path(), "dbb").await.unwrap_err();
        assert_eq!(e.to_string(), "no secret named dbb in the KBS");
        assert!(
            Names::load(dir.path(), G1, &s)
                .unwrap()
                .secrets
                .contains("db")
        );
        assert!(rm(&s, dir.path(), "db").await.is_err());
        assert!(Names::load(dir.path(), G1, &s).unwrap().secrets.is_empty());
    }

    #[tokio::test]
    async fn a_reminder_stays_until_the_restore_is_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let (old, _) = session(G1).await;
        put(&old, dir.path(), "db", b"pw".to_vec()).await.unwrap();
        // The folder of the new identity is a file, so its names cannot be saved.
        std::fs::write(dir.path().join(G2), b"").unwrap();
        let (new, store) = session(G2).await;
        put(&new, dir.path(), "db", b"pw".to_vec()).await.unwrap();
        let key = (new.owner.clone(), "secret".to_owned(), "db".to_owned());
        assert_eq!(store.lock().unwrap()[&key], b"pw");
        let kept = Names::load(dir.path(), G1, &old).unwrap().secrets;
        assert_eq!(kept, BTreeSet::from(["db".into()]));
    }

    #[tokio::test]
    async fn a_damaged_names_file_is_replaced_by_the_kbs_list() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _) = session(G1).await;
        put(&s, dir.path(), "db", b"pw".to_vec()).await.unwrap();
        let path = Names::path(dir.path(), G1, &s.url, &s.owner).unwrap();
        for damaged in [
            &b"{"[..],
            br#"{"url":"https://kbs.example.org","owner":"x","secrets":[]}"#,
        ] {
            std::fs::write(&path, damaged).unwrap();
            assert!(Names::load(dir.path(), G1, &s).is_err());
            let (names, missing) = ls(&s, dir.path()).await.unwrap();
            assert_eq!(names, BTreeSet::from(["db".into()]));
            assert!(missing.is_empty());
            assert_eq!(Names::load(dir.path(), G1, &s).unwrap().secrets, names);
        }
        // A put heals it too.
        std::fs::write(&path, b"{").unwrap();
        put(&s, dir.path(), "api-key", b"k".to_vec()).await.unwrap();
        let want = BTreeSet::from(["api-key".into(), "db".into()]);
        assert_eq!(Names::load(dir.path(), G1, &s).unwrap().secrets, want);
    }

    #[tokio::test]
    async fn the_names_lock_is_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let held = lock(dir.path()).await.unwrap();
        let second = std::fs::File::create(dir.path().join(LOCK)).unwrap();
        assert!(matches!(
            second.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(held);
        // A child that another test forks can hold a copy of the descriptor until its exec.
        let mut free = second.try_lock();
        for _ in 0..100 {
            if free.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            free = second.try_lock();
        }
        free.unwrap();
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
        assert!(Names::path(dir.path(), "../x", URL, OWNER).is_err());
        assert!(Names::path(dir.path(), G1, URL, "../x").is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn lock_identities_and_load_reject_symlinks_and_oversize_files() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"keep").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join(LOCK)).unwrap();
        assert!(lock(dir.path()).await.is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");

        // Fresh lock file is created with mode 0600.
        std::fs::remove_file(dir.path().join(LOCK)).unwrap();
        let _guard = lock(dir.path()).await.unwrap();
        let mode = std::fs::symlink_metadata(dir.path().join(LOCK))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        // Symlinked identity directory is ignored by Names::identities().
        let real = dir.path().join("real-dir");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, dir.path().join("cc")).unwrap();
        assert!(Names::identities(dir.path()).unwrap().is_empty());

        // Oversize and symlinked names files are rejected by Names::load().
        let (s, _) = session(G1).await;
        let path = Names::path(dir.path(), G1, &s.url, &s.owner).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, vec![b' '; MAX_NAMES_FILE + 1]).unwrap();
        let err = Names::load(dir.path(), G1, &s).unwrap_err().to_string();
        assert!(err.contains("larger than"), "{err}");
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let err = Names::load(dir.path(), G1, &s).unwrap_err().to_string();
        assert!(err.contains("not a regular file"), "{err}");
    }

    #[tokio::test]
    async fn a_protected_secret_needs_a_signature_and_a_refused_touch_sends_nothing() {
        use crate::kbs::protect::book::GENESIS;
        use crate::key::device::software::Software;
        use crate::machine::api::mock;
        let (mut s, store) = session(&hex::encode(GENESIS)).await;
        let (api, _) = mock::serve("registry.ontriton.io").await;
        let mut desk = Desk::software(&[1, 2]);
        desk.device = Box::new(Software {
            refuse: true,
            ..Software::default()
        });
        let value = || b"v".to_vec().into();
        let refused = protect(&api, &mut s, &mut desk, "db", value(), &[]).await;
        assert!(refused.is_err());
        assert!(
            s.writer
                .groups(&s.ticket, &s.owner)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(store.lock().unwrap().is_empty());
        desk.device = Box::new(Software::default());
        let group = protect(&api, &mut s, &mut desk, "db", value(), &[])
            .await
            .unwrap();
        let names: Vec<_> = store.lock().unwrap().keys().cloned().collect();
        let kind = format!("_secret.{}", group.id);
        assert_eq!(names, [(s.owner.clone(), kind, "db".to_owned())]);

        // Without the keys of that group, the new value does not go to another group.
        let mut other = Desk::software(&[3]);
        let err = protect(&api, &mut s, &mut other, "db", value(), &[]).await;
        assert!(err.unwrap_err().to_string().contains(group.id.as_str()));
        assert_eq!(store.lock().unwrap().len(), 1);
    }
}
