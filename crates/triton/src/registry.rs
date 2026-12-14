//! `triton registry`: registry tokens, Docker login, and the `docker-credential-triton` helper.
//! The helper mints a short-lived push token on each Docker request and never stores it.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context as _, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::{Method, Url};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::machine::api::{
    Client, MAX_PULL_TTL_SECONDS as MAX_PULL_TTL, MAX_PUSH_TTL_SECONDS as MAX_PUSH_TTL,
    RegistryScope, RegistryToken,
};
use crate::machine::apicred::{ApiCredential, authority, same_host};
use crate::machine::registry::{docker_config_path, read_capped};
use crate::machine::store::create_private_dir;
use crate::machine::{self};

/// The registry host before the API names one.
pub const DEFAULT_REGISTRY: &str = "registry.ontriton.io";
/// The `credHelpers` value. Docker runs `docker-credential-<value>`.
const HELPER: &str = "triton";
const HELPER_BIN: &str = "docker-credential-triton";
/// Docker treats this exact message as "no credentials".
const NOT_FOUND: &str = "credentials not found in native keychain";
/// The pull token for a usage request lives five minutes.
const USAGE_TOKEN_TTL: u64 = 300;
/// The usage answer is one small JSON object.
const MAX_USAGE_ANSWER: usize = 1024 * 1024;

const EXAMPLES: &str = "\
Examples:
  # Let Docker get registry credentials from triton, then read a manifest
  triton registry login
  docker manifest inspect registry.ontriton.io/<account>/app:v1

  # Push an image: triton encrypts it first
  triton machine image push app:v1

  # Print a pull token for CI
  triton registry token --scope pull --ttl 7d

  # Show stored size and this month's activity
  triton registry usage";

#[derive(clap::Args)]
#[command(after_help = EXAMPLES)]
pub struct Args {
    #[command(flatten)]
    pub opts: machine::Opts,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(clap::Subcommand)]
pub enum Command {
    /// Print a registry token. Only the token goes to stdout; --json prints the whole answer.
    Token(TokenArgs),
    /// Configure Docker to get registry credentials from docker-credential-triton.
    Login(LoginArgs),
    /// Remove the registry credentials and helper from the Docker config.
    Logout(LogoutArgs),
    /// Show the account's stored size and month-to-date activity. --json prints the registry's answer.
    Usage,
}

#[derive(clap::Args)]
pub struct TokenArgs {
    /// What the token allows.
    #[arg(long, value_enum, default_value = "push")]
    scope: RegistryScope,
    /// Token lifetime, such as 30m, 12h or 7d. At most 12h for push and 30d for pull.
    #[arg(long, value_parser = parse_ttl)]
    ttl: Option<u64>,
}

#[derive(clap::Args)]
pub struct LoginArgs {
    /// Store a 12-hour push token in the Docker config instead of using the credential helper.
    #[arg(long = "static")]
    static_auth: bool,
}

#[derive(clap::Args)]
pub struct LogoutArgs {
    /// The registry host to remove, when the API names one other than the default.
    #[arg(long, default_value = DEFAULT_REGISTRY, value_parser = parse_registry)]
    registry: String,
}

/// The registry's answer to `GET /usage/v1/account`. Unknown fields are ignored.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Usage {
    account_id: String,
    storage: Storage,
    month_to_date: MonthToDate,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Storage {
    bytes: u64,
    objects: u64,
    updated_at: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct MonthToDate {
    from: Option<String>,
    to: Option<String>,
    requests: u64,
    class_a_ops: u64,
    class_b_ops: u64,
    manifest_pushes: u64,
    manifest_pulls: u64,
}

/// Fetches the account's usage with a short-lived pull token. `scheme` is `https` outside tests.
async fn fetch_usage(client: &Client, scheme: &str) -> anyhow::Result<Value> {
    let t = client
        .registry_token(RegistryScope::Pull, Some(USAGE_TOKEN_TTL))
        .await
        .context("mint a registry token")?;
    let cred = bind(&t, scheme)?;
    let resp = cred
        .request(Method::GET, cred.url("/usage/v1/account")?, None)?
        .send()
        .await
        .map_err(|e| anyhow::Error::new(e.without_url()))
        .with_context(|| format!("reach {}", t.registry))?;
    let status = resp.status();
    match status.as_u16() {
        200 => {}
        401 => bail!("the registry rejected the token (401)"),
        403 => bail!("the token lacks the capability to read usage (403)"),
        404 => bail!("usage metering is not enabled on {} (404)", t.registry),
        503 => bail!("the usage store is unavailable; try again later (503)"),
        n => bail!("the registry answered HTTP {n} for the usage request"),
    }
    let body = read_capped(resp, MAX_USAGE_ANSWER, "the usage answer")
        .await
        .context("read the registry's usage answer")?;
    serde_json::from_slice(&body).context("read the registry's usage answer")
}

/// `registry` as its HTTPS origin writes it: lower case, without `:443`. It must be `host` or
/// `host:port`, in any case, with nothing else.
fn registry_host(registry: &str) -> anyhow::Result<String> {
    Url::parse(&format!("https://{registry}"))
        .ok()
        .filter(|u| u.path() == "/")
        .and_then(|u| authority(&u))
        .filter(|a| same_host(a, registry))
        .with_context(|| format!("{registry:?} is not a registry host (host or host:port)"))
}

/// The token as a credential bound to the HTTPS origin of its registry. Tests may use `http`.
fn bind(t: &RegistryToken, scheme: &str) -> anyhow::Result<ApiCredential> {
    let host = registry_host(&t.registry)?;
    match scheme {
        "https" => ApiCredential::new(&host, &t.username, &t.token),
        #[cfg(test)]
        "http" => Ok(ApiCredential::at(
            &format!("http://{host}"),
            &t.username,
            &t.token,
        )),
        _ => bail!("the registry scheme {scheme} is not supported"),
    }
}

fn parse_registry(s: &str) -> Result<String, String> {
    registry_host(s)
        .map(|_| s.to_owned())
        .map_err(|e| e.to_string())
}

fn format_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64 / 1024.0;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", UNITS[i])
}

fn render_usage(u: &Usage) -> String {
    let m = &u.month_to_date;
    let mut out = format!(
        "Account {}\nStored:      {} in {} objects",
        u.account_id,
        format_bytes(u.storage.bytes),
        u.storage.objects
    );
    if let Some(t) = &u.storage.updated_at {
        out += &format!(" (as of {t})");
    }
    out += "\nMonth to date";
    if let (Some(from), Some(to)) = (&m.from, &m.to) {
        out += &format!(" ({from} to {to})");
    }
    out += &format!(
        ":\n  Requests:  {}\n  Class A operations (storage writes and lists): {}\n  Class B operations (storage reads): {}\n  Manifest pushes: {}\n  Manifest pulls:  {}",
        m.requests, m.class_a_ops, m.class_b_ops, m.manifest_pushes, m.manifest_pulls
    );
    out
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let json = args.opts.json;
    match args.command {
        Command::Token(a) => {
            if let Some(ttl) = a.ttl {
                check_ttl(a.scope, ttl)?;
            }
            let client = machine::client(&args.opts)?;
            let t = client
                .registry_token(a.scope, a.ttl)
                .await
                .context("mint a registry token")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&t)?);
            } else {
                println!("{}", t.token);
            }
        }
        Command::Login(a) => {
            if !a.static_auth {
                let file = machine::config::load(&machine::config::path()?)?;
                let helper = helper_api(std::env::var("TRITON_API").ok(), &file);
                check_helper_api(args.opts.api.as_deref(), &helper)?;
            }
            let client = machine::client(&args.opts)?;
            let path = config_path()?;
            let out = if a.static_auth {
                login_static(&client, &path).await?
            } else {
                let exe = std::env::current_exe().context("find the triton binary")?;
                login_helper(&client, &path, std::env::var_os("PATH"), &exe).await?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else if a.static_auth {
                println!(
                    "stored a push token for {} in {}",
                    out["registry"],
                    path.display()
                );
            } else {
                println!(
                    "Docker now gets {} credentials from {HELPER_BIN} ({})",
                    out["registry"],
                    path.display()
                );
            }
        }
        Command::Usage => {
            let client = machine::client(&args.opts)?;
            let v = fetch_usage(&client, "https").await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                let u: Usage = serde_json::from_value(v)
                    .context("the registry's usage answer has an unexpected shape")?;
                println!("{}", render_usage(&u));
            }
        }
        Command::Logout(a) => {
            let path = config_path()?;
            let host = a.registry;
            let removed = logout(&path, &host)?;
            if json {
                println!("{}", json!({ "registry": host, "removed": removed }));
            } else if removed {
                println!("removed {host} from {}", path.display());
            } else {
                println!("{} has no entry for {host}", path.display());
            }
        }
    }
    Ok(())
}

/// Parses `30m`, `12h`, `7d` or plain seconds into whole seconds.
fn parse_ttl(s: &str) -> Result<u64, String> {
    let secs = match s.parse::<u64>() {
        Ok(n) => n,
        Err(_) => {
            let d = humantime::parse_duration(s).map_err(|e| e.to_string())?;
            if d.subsec_nanos() != 0 {
                return Err("use whole seconds".into());
            }
            d.as_secs()
        }
    };
    if secs == 0 {
        return Err("the TTL must be at least 1s".into());
    }
    Ok(secs)
}

fn check_ttl(scope: RegistryScope, ttl: u64) -> anyhow::Result<()> {
    let (max, name) = match scope {
        RegistryScope::Push => (MAX_PUSH_TTL, "12h maximum for push"),
        RegistryScope::Pull => (MAX_PULL_TTL, "30d maximum for pull"),
    };
    if ttl > max {
        bail!(
            "--ttl {} is longer than the {name} tokens",
            humantime::format_duration(std::time::Duration::from_secs(ttl))
        );
    }
    Ok(())
}

/// Login installs credentials only for the default registry, the one the CLI binds by name.
fn triton_registry(registry: &str) -> anyhow::Result<()> {
    registry_host(registry)?;
    if !same_host(registry, DEFAULT_REGISTRY) {
        bail!(
            "the API issues tokens for {registry:?}; triton registry login supports \
             {DEFAULT_REGISTRY} only. The Docker config is unchanged"
        );
    }
    Ok(())
}

/// The API the helper uses: `TRITON_API`, then `api` in the config file, then the default.
fn helper_api(env: Option<String>, file: &machine::config::File) -> String {
    machine::config::api(env.filter(|a| !a.is_empty()), file)
}

/// Docker starts the helper without flags, so the helper finds the API only through
/// `TRITON_API` or the config file. A different `--api` would mint tokens elsewhere.
fn check_helper_api(api: Option<&str>, helper: &str) -> anyhow::Result<()> {
    let norm = |s: &str| s.trim_end_matches('/').to_owned();
    match api {
        Some(a) if norm(a) != norm(helper) => bail!(
            "{HELPER_BIN} runs without --api; set TRITON_API or `api` in the triton config \
             file instead, or use --static. The Docker config is unchanged"
        ),
        _ => Ok(()),
    }
}

fn config_path() -> anyhow::Result<PathBuf> {
    docker_config_path().context("set DOCKER_CONFIG or HOME to find the Docker config")
}

async fn login_helper(
    client: &Client,
    path: &Path,
    path_env: Option<OsString>,
    exe: &Path,
) -> anyhow::Result<Value> {
    let t = client
        .registry_push_token()
        .await
        .context("mint a registry token")?;
    triton_registry(&t.registry)?;
    if find_in_path(HELPER_BIN, path_env).is_none() {
        let dir = exe.parent().unwrap_or(Path::new("."));
        eprintln!(
            "{HELPER_BIN} is not on PATH. Create it next to triton:\n  ln -s {} {}",
            sh_quote(&exe.display().to_string()),
            sh_quote(&dir.join(HELPER_BIN).display().to_string()),
        );
        bail!("{HELPER_BIN} is not on PATH; the Docker config is unchanged");
    }
    let lock = ConfigLock::take(path).await?;
    let mut hosts = Vec::new();
    edit_config(path, &lock, false, |c| {
        hosts = install(c, &t.registry, Entry::Helper)?;
        Ok(())
    })?;
    Ok(json!({
        "registry": t.registry, "hosts": hosts, "docker_config": path, "credential_helper": HELPER,
    }))
}

/// Checks `credsStore` before the mint and again under the config lock at the write.
async fn login_static(client: &Client, path: &Path) -> anyhow::Result<Value> {
    if let (_, Some((c, _))) = load_config(path)? {
        refuse_creds_store(&c, path)?;
    }
    let t = client
        .registry_token(RegistryScope::Push, Some(MAX_PUSH_TTL))
        .await
        .context("mint a registry token")?;
    triton_registry(&t.registry)?;
    let auth = STANDARD.encode(format!("{}:{}", t.username, t.token));
    let lock = ConfigLock::take(path).await?;
    let mut hosts = Vec::new();
    edit_config(path, &lock, true, |c| {
        refuse_creds_store(c, path)?;
        hosts = install(c, &t.registry, Entry::Auth(&auth))?;
        Ok(())
    })?;
    eprintln!("the token expires at {}", t.expires_at);
    Ok(json!({
        "registry": t.registry, "hosts": hosts, "docker_config": path, "expires_at": t.expires_at,
    }))
}

enum Entry<'a> {
    Helper,
    Auth(&'a str),
}

/// Replaces every `credHelpers` and `auths` entry that names `host` with `entry`, under `host`,
/// its lower-case form without `:443`, and each spelling the config had. Returns those spellings.
fn install(c: &mut Map<String, Value>, host: &str, entry: Entry) -> anyhow::Result<Vec<String>> {
    let mut hosts = std::collections::BTreeSet::from([host.to_owned(), registry_host(host)?]);
    for key in ["credHelpers", "auths"] {
        if let Some(m) = c.get(key).filter(|v| !v.is_null()) {
            let m = m
                .as_object()
                .with_context(|| format!("the Docker config key {key:?} is not an object"))?;
            let named = m.keys().map(|k| key_host(k)).filter(|k| same_host(k, host));
            hosts.extend(named.map(str::to_owned));
        }
    }
    remove_host(c, "credHelpers", host)?;
    remove_host(c, "auths", host)?;
    for h in &hosts {
        match entry {
            Entry::Helper => object(c, "credHelpers")?.insert(h.clone(), HELPER.into()),
            Entry::Auth(a) => object(c, "auths")?.insert(h.clone(), json!({ "auth": a })),
        };
    }
    Ok(hosts.into_iter().collect())
}

/// Docker ignores `auths` passwords when `credsStore` is set, so a static token would not work.
fn refuse_creds_store(c: &Map<String, Value>, path: &Path) -> anyhow::Result<()> {
    if c.get("credsStore")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        bail!(
            "{} sets credsStore, so Docker ignores a token in auths; run triton registry login \
             without --static. The Docker config is unchanged",
            path.display()
        );
    }
    Ok(())
}

/// Removes the registry's `credHelpers` and `auths` entries, and every helper entry for triton.
fn logout(path: &Path, host: &str) -> anyhow::Result<bool> {
    let mut removed = false;
    let lock = ConfigLock::take_blocking(path)?;
    edit_config(path, &lock, false, |c| {
        removed |= remove_host(c, "credHelpers", host)?;
        removed |= remove_host(c, "auths", host)?;
        if let Some(Value::Object(h)) = c.get_mut("credHelpers") {
            let n = h.len();
            h.retain(|_, v| v.as_str() != Some(HELPER));
            removed |= h.len() != n;
        }
        Ok(())
    })?;
    Ok(removed)
}

/// An exclusive lock on `<config>.lock` next to the real Docker config. Every edit holds it
/// from load to write. The lock file stays empty and owner-only.
struct ConfigLock {
    _file: std::fs::File,
}

impl ConfigLock {
    async fn take(path: &Path) -> anyhow::Result<Self> {
        let path = path.to_owned();
        tokio::task::spawn_blocking(move || Self::take_blocking(&path)).await?
    }

    fn take_blocking(path: &Path) -> anyhow::Result<Self> {
        let name = path
            .file_name()
            .context("the Docker config path has no file name")?;
        let real = match std::fs::canonicalize(path) {
            Ok(real) => real,
            Err(_) => {
                let dir = path
                    .parent()
                    .context("the Docker config path has no folder")?;
                create_private_dir(dir)?;
                std::fs::canonicalize(dir)?.join(name)
            }
        };
        let mut lock = real.into_os_string();
        lock.push(".lock");
        let lock = PathBuf::from(lock);
        let mut o = std::fs::OpenOptions::new();
        o.create(true).truncate(false).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let file = o
            .open(&lock)
            .with_context(|| format!("create {}", lock.display()))?;
        file.lock()
            .with_context(|| format!("lock {}", lock.display()))?;
        Ok(Self { _file: file })
    }
}

type Loaded = (PathBuf, Option<(Map<String, Value>, std::fs::Permissions)>);

/// The real path of the Docker config, and its content and mode when it exists.
/// A link to a missing file is an error, so a write never replaces the link.
fn load_config(path: &Path) -> anyhow::Result<Loaded> {
    Ok(match std::fs::canonicalize(path) {
        Ok(real) => {
            let text = std::fs::read(&real).with_context(|| format!("read {}", real.display()))?;
            let v: Value = serde_json::from_slice(&text)
                .map_err(|_| anyhow::anyhow!("{} is not valid JSON", real.display()))?;
            let Value::Object(m) = v else {
                bail!("{} is not a JSON object", real.display());
            };
            let perm = std::fs::metadata(&real)?.permissions();
            (real, Some((m, perm)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
                bail!(
                    "{} is a link to a missing file; create its target or remove the link",
                    path.display()
                );
            }
            (path.to_owned(), None)
        }
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    })
}

/// Applies `f` to the Docker config and writes it back atomically if it changed. A new file
/// gets mode 0600. An existing file keeps its mode, without group and other access if `secret`.
fn edit_config(
    path: &Path,
    _lock: &ConfigLock,
    secret: bool,
    f: impl FnOnce(&mut Map<String, Value>) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let (path, old) = load_config(path)?;
    let before = old.as_ref().map(|(m, _)| m.clone()).unwrap_or_default();
    let mut cfg = before.clone();
    f(&mut cfg)?;
    if cfg == before {
        if let (true, Some((_, perm))) = (secret, old) {
            std::fs::set_permissions(&path, private(perm))?;
        }
        return Ok(());
    }
    let dir = path
        .parent()
        .context("the Docker config path has no folder")?;
    create_private_dir(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)
        .with_context(|| format!("create a temporary file in {}", dir.display()))?;
    let mut text = serde_json::to_vec_pretty(&cfg)?;
    text.push(b'\n');
    std::io::Write::write_all(&mut tmp, &text)?;
    if let Some((_, perm)) = old {
        tmp.as_file()
            .set_permissions(if secret { private(perm) } else { perm })?;
    }
    tmp.as_file().sync_all()?;
    tmp.persist(&path)
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

#[cfg(unix)]
fn private(mut p: std::fs::Permissions) -> std::fs::Permissions {
    use std::os::unix::fs::PermissionsExt as _;
    p.set_mode(p.mode() & 0o700);
    p
}

#[cfg(not(unix))]
fn private(p: std::fs::Permissions) -> std::fs::Permissions {
    p
}

/// The object at `key`, created when it is missing or null.
fn object<'a>(
    c: &'a mut Map<String, Value>,
    key: &str,
) -> anyhow::Result<&'a mut Map<String, Value>> {
    let v = c.entry(key).or_insert_with(|| Value::Object(Map::new()));
    if v.is_null() {
        *v = Value::Object(Map::new());
    }
    v.as_object_mut()
        .with_context(|| format!("the Docker config key {key:?} is not an object"))
}

/// Removes every entry under `key` that names `host` as [`same_host`] does, with any scheme or path.
fn remove_host(c: &mut Map<String, Value>, key: &str, host: &str) -> anyhow::Result<bool> {
    let Some(v) = c.get_mut(key).filter(|v| !v.is_null()) else {
        return Ok(false);
    };
    let m = v
        .as_object_mut()
        .with_context(|| format!("the Docker config key {key:?} is not an object"))?;
    let n = m.len();
    m.retain(|k, _| !same_host(key_host(k), host));
    Ok(m.len() != n)
}

fn key_host(k: &str) -> &str {
    let k = k
        .strip_prefix("https://")
        .or_else(|| k.strip_prefix("http://"))
        .unwrap_or(k);
    k.split('/').next().unwrap_or(k)
}

fn find_in_path(name: &str, path_env: Option<OsString>) -> Option<PathBuf> {
    std::env::split_paths(&path_env?)
        .map(|d| d.join(name))
        .find(|p| is_executable(p))
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    p.is_file()
}

fn sh_quote(s: &str) -> String {
    if s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-+".contains(&b))
    {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// True when this process runs as `docker-credential-triton`.
pub fn invoked_as_helper() -> bool {
    std::env::args_os()
        .next()
        .as_deref()
        .and_then(|a| Path::new(a).file_stem())
        .is_some_and(|n| n == HELPER_BIN)
}

/// The Docker credential helper entry point. Docker reads answers and errors from stdout.
pub async fn helper_main() -> ExitCode {
    let action = std::env::args().nth(1).unwrap_or_default();
    let mut input = String::new();
    if matches!(action.as_str(), "get" | "store" | "erase")
        && let Err(e) = std::io::Read::read_to_string(&mut std::io::stdin(), &mut input)
    {
        println!("read stdin: {e}");
        return ExitCode::FAILURE;
    }
    let client = || {
        machine::client(&machine::Opts {
            api: std::env::var("TRITON_API").ok().filter(|a| !a.is_empty()),
            json: false,
        })
    };
    match helper(&action, &input, client).await {
        Ok(out) => {
            if !out.is_empty() {
                println!("{out}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// Runs one helper action. `get` mints a push token; `store` and `erase` do nothing.
async fn helper(
    action: &str,
    input: &str,
    client: impl FnOnce() -> anyhow::Result<Client>,
) -> Result<String, String> {
    match action {
        "get" => {
            let server = input.trim();
            let Some(host) = helper_host(server) else {
                return Err(NOT_FOUND.into());
            };
            // Only the default registry is bound by name, so no token is minted for another.
            if !same_host(host, DEFAULT_REGISTRY) {
                return Err(NOT_FOUND.into());
            }
            let t = match async { client()?.registry_push_token().await }.await {
                Ok(t) => t,
                Err(e) => return Err(format!("triton: {e:#}")),
            };
            if !same_host(&t.registry, host) {
                return Err(NOT_FOUND.into());
            }
            Ok(
                json!({ "ServerURL": server, "Username": t.username, "Secret": t.token })
                    .to_string(),
            )
        }
        "store" | "erase" => Ok(String::new()),
        "list" => Ok("{}".into()),
        "version" => Ok(format!("{HELPER_BIN} {}", env!("CARGO_PKG_VERSION"))),
        _ => Err(format!("usage: {HELPER_BIN} <get|store|erase|list>")),
    }
}

/// The host of a server URL that Docker sends: `host`, `https://host` or either with a `/`.
fn helper_host(server: &str) -> Option<&str> {
    let h = server.strip_prefix("https://").unwrap_or(server);
    let h = h.strip_suffix('/').unwrap_or(h);
    (!h.is_empty() && !h.contains(['/', ' ', '\t'])).then_some(h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::config::Token;
    use axum::Json;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use std::sync::{Arc, Mutex};

    const OWNER: &str = "6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10";

    type Seen = Arc<Mutex<Vec<Value>>>;

    /// A mock API whose token endpoint answers `status`, and the token for `registry` on success.
    async fn serve(status: StatusCode, registry: &'static str) -> (Client, Seen) {
        let seen = Seen::default();
        let s = seen.clone();
        let app = axum::Router::new().route(
            "/v1/registry/token",
            post(move |h: HeaderMap, Json(b): Json<Value>| async move {
                assert_eq!(h.get("x-token").unwrap(), "tok-1");
                s.lock().unwrap().push(b);
                if !status.is_success() {
                    return (
                        status,
                        Json(json!({"error": format!("mock {}", status.as_u16())})),
                    );
                }
                (
                    status,
                    Json(json!({
                        "registry": registry, "username": OWNER, "token": "jwt-1",
                        "expires_at": "2026-11-19T13:00:00Z",
                        "repository_prefix": format!("{registry}/{OWNER}/"),
                    })),
                )
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let c = Client::new(&format!("http://{addr}"), Token::new("tok-1").unwrap()).unwrap();
        (c, seen)
    }

    async fn ok() -> (Client, Seen) {
        serve(StatusCode::OK, DEFAULT_REGISTRY).await
    }

    fn read(p: &Path) -> Value {
        serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
    }

    /// A PATH with an executable `docker-credential-triton`.
    fn helper_on_path(dir: &Path) -> Option<OsString> {
        let bin = dir.join("bin");
        std::fs::create_dir(&bin).unwrap();
        let p = bin.join(HELPER_BIN);
        std::fs::write(&p, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Some(bin.into_os_string())
    }

    #[tokio::test]
    async fn mint_sends_scope_and_ttl() {
        let (c, seen) = ok().await;
        let t = c
            .registry_token(RegistryScope::Pull, Some(600))
            .await
            .unwrap();
        assert_eq!(t.expires_at, "2026-11-19T13:00:00Z");
        assert_eq!(
            t.repository_prefix,
            format!("registry.ontriton.io/{OWNER}/")
        );
        c.registry_token(RegistryScope::Push, None).await.unwrap();
        c.registry_push_token().await.unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0], json!({"scope": "pull", "ttl_seconds": 600}));
        assert_eq!(seen[1], json!({"scope": "push"}));
        assert_eq!(seen[2], json!({"scope": "push"}));
    }

    #[tokio::test]
    async fn mint_errors_show_status_and_message() {
        for code in [403, 400, 422, 503, 502] {
            let (c, _) = serve(StatusCode::from_u16(code).unwrap(), DEFAULT_REGISTRY).await;
            let Err(err) = c.registry_token(RegistryScope::Push, None).await else {
                panic!("{code} minted a token");
            };
            let err = err.to_string();
            assert!(
                err.contains(&code.to_string()) && err.contains(&format!("mock {code}")),
                "{err}"
            );
            assert!(!err.contains("tok-1"), "{err}");
        }
    }

    /// A mock API and registry in one server. The usage route answers `status` and `body`.
    async fn serve_usage(status: StatusCode, body: Value) -> (Client, Arc<Mutex<Vec<String>>>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        let host = addr.clone();
        let app = axum::Router::new()
            .route(
                "/v1/registry/token",
                post(move |Json(b): Json<Value>| async move {
                    assert_eq!(b, json!({"scope": "pull", "ttl_seconds": 300}));
                    Json(json!({"registry": host, "username": OWNER, "token": "jwt-1"}))
                }),
            )
            .route(
                "/usage/v1/account",
                axum::routing::get(move |h: HeaderMap| async move {
                    let auth = h.get("authorization").unwrap().to_str().unwrap().to_owned();
                    s.lock().unwrap().push(auth);
                    (status, Json(body))
                }),
            );
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let c = Client::new(&format!("http://{addr}"), Token::new("tok-1").unwrap()).unwrap();
        (c, seen)
    }

    fn usage_body() -> Value {
        json!({
            "account_id": OWNER,
            "storage": {"bytes": 3 * 1024 * 1024 * 1024u64, "objects": 42, "updated_at": "2026-12-01T10:00:00.000Z"},
            "month_to_date": {
                "from": "2026-12-01T00:00:00.000Z", "to": "2026-12-09T12:00:00.000Z",
                "requests": 900, "class_a_ops": 120, "class_b_ops": 450,
                "manifest_pushes": 7, "manifest_pulls": 31, "future_field": 1
            },
            "extra": true
        })
    }

    #[tokio::test]
    async fn usage_sends_basic_auth_and_returns_the_server_json() {
        let (c, seen) = serve_usage(StatusCode::OK, usage_body()).await;
        let v = fetch_usage(&c, "http").await.unwrap();
        assert_eq!(v, usage_body());
        let want = format!("Basic {}", STANDARD.encode(format!("{OWNER}:jwt-1")));
        assert_eq!(seen.lock().unwrap()[0], want);
    }

    #[test]
    fn usage_renders_a_summary() {
        let u: Usage = serde_json::from_value(usage_body()).unwrap();
        let text = render_usage(&u);
        assert!(text.contains(&format!("Account {OWNER}")), "{text}");
        assert!(text.contains("3.0 GiB in 42 objects"), "{text}");
        assert!(text.contains("Requests:  900"), "{text}");
        assert!(text.contains("(storage writes and lists): 120"), "{text}");
        assert!(text.contains("(storage reads): 450"), "{text}");
        assert!(text.contains("Manifest pushes: 7"), "{text}");
        assert!(text.contains("Manifest pulls:  31"), "{text}");
        assert!(!text.contains("jwt-1"));
    }

    #[test]
    fn usage_parsing_tolerates_missing_fields() {
        let u: Usage = serde_json::from_value(json!({"account_id": "a"})).unwrap();
        let text = render_usage(&u);
        assert!(text.contains("0 B in 0 objects"), "{text}");
        assert!(text.contains("Requests:  0"), "{text}");
        assert!(text.contains("(storage reads): 0"), "{text}");
        let u: Usage = serde_json::from_value(json!({"storage": {"bytes": 5}})).unwrap();
        assert_eq!(u.storage.bytes, 5);
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
    }

    #[tokio::test]
    async fn usage_errors_are_one_clear_line() {
        for (code, want) in [
            (401, "rejected the token"),
            (403, "lacks the capability"),
            (404, "not enabled"),
            (503, "unavailable"),
            (500, "HTTP 500"),
        ] {
            let (c, _) = serve_usage(
                StatusCode::from_u16(code).unwrap(),
                json!({"errors": [{"code": "X", "message": "m"}]}),
            )
            .await;
            let err = fetch_usage(&c, "http").await.unwrap_err().to_string();
            assert!(err.contains(want) && !err.contains('\n'), "{code}: {err}");
            assert!(!err.contains("jwt-1") && !err.contains("tok-1"), "{err}");
        }
    }

    #[test]
    fn ttl_parsing_and_limits() {
        assert_eq!(parse_ttl("30m"), Ok(1800));
        assert_eq!(parse_ttl("12h"), Ok(43200));
        assert_eq!(parse_ttl("7d"), Ok(7 * 86400));
        assert_eq!(parse_ttl("90"), Ok(90));
        for bad in ["0", "0s", "1.5s", "soon", "-1h", ""] {
            assert!(parse_ttl(bad).is_err(), "{bad}");
        }
        check_ttl(RegistryScope::Push, MAX_PUSH_TTL).unwrap();
        check_ttl(RegistryScope::Pull, MAX_PULL_TTL).unwrap();
        let err = check_ttl(RegistryScope::Push, MAX_PUSH_TTL + 1)
            .unwrap_err()
            .to_string();
        assert!(err.contains("12h maximum for push"), "{err}");
        assert!(check_ttl(RegistryScope::Pull, MAX_PULL_TTL + 1).is_err());
        assert!(check_ttl(RegistryScope::Pull, 7 * 86400).is_ok());
    }

    #[tokio::test]
    async fn login_merges_and_drops_the_stale_auth() {
        let (c, _) = ok().await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        let before = json!({
            "auths": {
                "https://registry.ontriton.io": {"auth": "c3RhbGU="},
                "ghcr.io": {"auth": "a2VlcA=="},
            },
            "credHelpers": {"gcr.io": "gcloud"},
            "credsStore": "desktop",
            "plugins": {"x": {"y": [1, 2]}},
            "unknownField": true,
        });
        std::fs::write(&cfg, serde_json::to_vec(&before).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o640)).unwrap();
        }
        let out = login_helper(&c, &cfg, helper_on_path(dir.path()), Path::new("/x/triton"))
            .await
            .unwrap();
        assert_eq!(out["registry"], DEFAULT_REGISTRY);
        let after = read(&cfg);
        assert_eq!(
            after,
            json!({
                "auths": {"ghcr.io": {"auth": "a2VlcA=="}},
                "credHelpers": {"gcr.io": "gcloud", "registry.ontriton.io": "triton"},
                "credsStore": "desktop",
                "plugins": {"x": {"y": [1, 2]}},
                "unknownField": true,
            })
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&cfg).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o640);
        }
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(
            names,
            ["bin", "config.json", "config.json.lock"],
            "no temp files left"
        );
        assert_eq!(
            std::fs::read(dir.path().join("config.json.lock")).unwrap(),
            b""
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn login_creates_a_private_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let (c, _) = ok().await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("docker").join("config.json");
        login_helper(&c, &cfg, helper_on_path(dir.path()), Path::new("/x/triton"))
            .await
            .unwrap();
        assert_eq!(
            read(&cfg),
            json!({"credHelpers": {"registry.ontriton.io": "triton"}})
        );
        let mode = std::fs::metadata(&cfg).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[tokio::test]
    async fn login_without_the_helper_changes_nothing() {
        let (c, _) = ok().await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        let empty = dir.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        let err = login_helper(
            &c,
            &cfg,
            Some(empty.into_os_string()),
            Path::new("/x/triton"),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("not on PATH"), "{err}");
        assert!(!cfg.exists());
    }

    #[tokio::test]
    async fn login_needs_a_token_before_writing() {
        let (c, _) = serve(StatusCode::FORBIDDEN, DEFAULT_REGISTRY).await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        let err = login_helper(&c, &cfg, helper_on_path(dir.path()), Path::new("/x/triton"))
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("403"), "{err:#}");
        assert!(!cfg.exists());
    }

    #[tokio::test]
    async fn static_login_stores_a_12h_token() {
        let (c, seen) = ok().await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        std::fs::write(
            &cfg,
            r#"{"credHelpers":{"registry.ontriton.io":"triton"},"auths":{"ghcr.io":{}}}"#,
        )
        .unwrap();
        let out = login_static(&c, &cfg).await.unwrap();
        assert_eq!(out["expires_at"], "2026-11-19T13:00:00Z");
        assert_eq!(
            seen.lock().unwrap()[0],
            json!({"scope": "push", "ttl_seconds": 43200})
        );
        let auth = STANDARD.encode(format!("{OWNER}:jwt-1"));
        assert_eq!(
            read(&cfg),
            json!({
                "credHelpers": {},
                "auths": {"ghcr.io": {}, "registry.ontriton.io": {"auth": auth}},
            })
        );
    }

    #[test]
    fn logout_removes_the_registry() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        assert!(!logout(&cfg, DEFAULT_REGISTRY).unwrap());
        assert!(!cfg.exists(), "logout never creates the file");
        std::fs::write(
            &cfg,
            r#"{"auths":{"registry.ontriton.io":{"auth":"eA=="},"ghcr.io":{}},
                "credHelpers":{"registry.ontriton.io":"triton","gcr.io":"gcloud"},"x":1}"#,
        )
        .unwrap();
        assert!(logout(&cfg, DEFAULT_REGISTRY).unwrap());
        assert_eq!(
            read(&cfg),
            json!({"auths": {"ghcr.io": {}}, "credHelpers": {"gcr.io": "gcloud"}, "x": 1})
        );
        assert!(!logout(&cfg, DEFAULT_REGISTRY).unwrap());
        // Host names match in any case, as DNS does.
        std::fs::write(
            &cfg,
            r#"{"auths":{"Registry.OnTriton.io":{"auth":"eA=="}}}"#,
        )
        .unwrap();
        assert!(logout(&cfg, "REGISTRY.ONTRITON.IO").unwrap());
        assert_eq!(read(&cfg), json!({"auths": {}}));
    }

    #[test]
    fn a_malformed_config_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        for text in ["not json", "[]", r#"{"auths": "x"}"#] {
            std::fs::write(&cfg, text).unwrap();
            assert!(logout(&cfg, DEFAULT_REGISTRY).is_err(), "{text}");
            assert_eq!(std::fs::read_to_string(&cfg).unwrap(), text);
        }
    }

    #[tokio::test]
    async fn helper_get_answers_for_the_registry() {
        for server in [
            "registry.ontriton.io",
            "https://registry.ontriton.io",
            "https://registry.ontriton.io/\n",
        ] {
            let (c, _) = ok().await;
            let out = helper("get", server, || Ok(c)).await.unwrap();
            let v: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(
                v,
                json!({"ServerURL": server.trim(), "Username": OWNER, "Secret": "jwt-1"})
            );
        }
    }

    #[tokio::test]
    async fn helper_get_refuses_other_hosts() {
        for server in [
            "ghcr.io",
            "http://registry.ontriton.io",
            "registry.ontriton.io/v2/",
            "registry.ontriton.io.evil",
            "",
        ] {
            let (c, seen) = ok().await;
            assert_eq!(
                helper("get", server, || Ok(c)).await.unwrap_err(),
                NOT_FOUND,
                "{server}"
            );
            assert!(
                seen.lock().unwrap().is_empty(),
                "no token minted for {server}"
            );
        }
        // The API names another registry, so this host gets no credentials.
        let (c, _) = serve(StatusCode::OK, "registry.example").await;
        assert_eq!(
            helper("get", "registry.ontriton.io", || Ok(c))
                .await
                .unwrap_err(),
            NOT_FOUND
        );
    }

    #[tokio::test]
    async fn no_credential_goes_to_a_registry_other_than_the_default() {
        // The resolver binds Docker credentials by name for the default registry only.
        let other = "registry.example";
        let (c, _) = serve(StatusCode::OK, other).await;
        assert_eq!(helper("get", other, || Ok(c)).await.unwrap_err(), NOT_FOUND);
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        let (c, _) = serve(StatusCode::OK, other).await;
        let on_path = helper_on_path(dir.path());
        let err = login_helper(&c, &cfg, on_path, Path::new("/x/t"))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("supports"), "{err}");
        let (c, _) = serve(StatusCode::OK, other).await;
        assert!(login_static(&c, &cfg).await.is_err());
        assert!(!cfg.exists());
        assert!(!dir.path().join("config.json.lock").exists());
    }

    #[tokio::test]
    async fn helper_get_reports_mint_errors() {
        let (c, _) = serve(StatusCode::SERVICE_UNAVAILABLE, DEFAULT_REGISTRY).await;
        let err = helper("get", DEFAULT_REGISTRY, || Ok(c)).await.unwrap_err();
        assert!(err.starts_with("triton: ") && err.contains("503"), "{err}");
        let err = helper("get", DEFAULT_REGISTRY, || bail!("no API token"))
            .await
            .unwrap_err();
        assert_eq!(err, "triton: no API token");
        let err = helper("get", "ghcr.io", || bail!("no API token"))
            .await
            .unwrap_err();
        assert_eq!(err, NOT_FOUND);
    }

    #[tokio::test]
    async fn helper_store_erase_and_list_need_no_api() {
        let never = || -> anyhow::Result<Client> { panic!("no client needed") };
        let creds = r#"{"ServerURL":"registry.ontriton.io","Username":"u","Secret":"s"}"#;
        assert_eq!(helper("store", creds, never).await.unwrap(), "");
        assert_eq!(
            helper("erase", "registry.ontriton.io", never)
                .await
                .unwrap(),
            ""
        );
        assert_eq!(helper("list", "", never).await.unwrap(), "{}");
        assert!(
            helper("bogus", "", never)
                .await
                .unwrap_err()
                .starts_with("usage")
        );
    }

    /// A mock API whose push and pull tokens name `registry`.
    async fn api_naming(registry: String) -> (Client, Seen) {
        let seen = Seen::default();
        let s = seen.clone();
        let app = axum::Router::new().route(
            "/v1/registry/token",
            post(move |Json(b): Json<Value>| async move {
                s.lock().unwrap().push(b);
                Json(json!({"registry": registry, "username": OWNER, "token": "jwt-1"}))
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let c = Client::new(&format!("http://{addr}"), Token::new("tok-1").unwrap()).unwrap();
        (c, seen)
    }

    /// A server that records each request. The usage route redirects to `to` when it is set.
    async fn recorder(to: Option<String>) -> (String, Arc<Mutex<Vec<String>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            let (s, to) = (s.clone(), to.clone());
            async move {
                s.lock().unwrap().push(uri.path().to_owned());
                match to {
                    Some(to) => (StatusCode::FOUND, [("location", to)], "{}"),
                    None => (StatusCode::OK, [("x", String::new())], "{}"),
                }
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (addr, seen)
    }

    #[tokio::test]
    async fn usage_follows_no_redirect_out_of_the_registry() {
        let (other, elsewhere) = recorder(None).await;
        let (reg, seen) = recorder(Some(format!("http://{other}/usage/v1/account"))).await;
        let (c, _) = api_naming(reg).await;
        let err = fetch_usage(&c, "http").await.unwrap_err();
        assert!(format!("{err:#}").contains("out of its origin"), "{err:#}");
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert!(elsewhere.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn usage_and_login_refuse_a_registry_that_is_not_a_host() {
        let (other, elsewhere) = recorder(None).await;
        for bad in [
            format!("u@{other}"),
            format!("{other}/v2"),
            format!("{other}?x"),
            format!("https://{other}"),
            "a b".into(),
            String::new(),
        ] {
            let (c, _) = api_naming(bad.clone()).await;
            let err = fetch_usage(&c, "http").await.unwrap_err().to_string();
            assert!(err.contains("not a registry host"), "{bad}: {err}");
            let dir = tempfile::tempdir().unwrap();
            let cfg = dir.path().join("config.json");
            let on_path = helper_on_path(dir.path());
            assert!(
                login_helper(&c, &cfg, on_path, Path::new("/x/t"))
                    .await
                    .is_err()
            );
            assert!(login_static(&c, &cfg).await.is_err(), "{bad}");
            assert!(!cfg.exists(), "{bad}");
        }
        assert!(elsewhere.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_https_registry_gets_no_plain_request() {
        let (other, elsewhere) = recorder(None).await;
        let token = |registry: &str| RegistryToken {
            registry: registry.into(),
            username: OWNER.into(),
            token: "jwt-1".into(),
            expires_at: String::new(),
            repository_prefix: String::new(),
        };
        let cred = bind(&token(DEFAULT_REGISTRY), "https").unwrap();
        let url = cred.url("/usage/v1/account").unwrap();
        assert_eq!(
            url.as_str(),
            "https://registry.ontriton.io/usage/v1/account"
        );
        let plain = Url::parse(&format!("http://{other}/usage/v1/account")).unwrap();
        assert!(cred.request(Method::GET, plain, None).is_err());
        assert!(elsewhere.lock().unwrap().is_empty());
        for ok in ["registry.example", "127.0.0.1:5000", "[::1]:5000"] {
            assert_eq!(registry_host(ok).unwrap(), ok);
        }
        for ok in ["registry.example:443", "REGISTRY.Example"] {
            let cred = bind(&token(ok), "https").unwrap();
            let url = cred.url("/").unwrap();
            assert_eq!(url.as_str(), "https://registry.example/", "{ok}");
            assert_eq!(parse_registry(ok).unwrap(), ok);
        }
        assert!(registry_host("u@registry.example:443").is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn static_login_makes_a_public_config_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        std::fs::write(&cfg, r#"{"auths":{}}"#).unwrap();
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (c, _) = ok().await;
        login_static(&c, &cfg).await.unwrap();
        assert_eq!(mode(&cfg), 0o600);
        // An edit that stores no secret keeps the mode.
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(logout(&cfg, DEFAULT_REGISTRY).unwrap());
        assert_eq!(mode(&cfg), 0o644);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn static_login_with_the_same_token_still_makes_the_config_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        let auth = STANDARD.encode(format!("{OWNER}:jwt-1"));
        let text = json!({"auths": {DEFAULT_REGISTRY: {"auth": auth}}}).to_string();
        std::fs::write(&cfg, &text).unwrap();
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (c, _) = ok().await;
        login_static(&c, &cfg).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(&cfg).unwrap(),
            text,
            "content unchanged"
        );
        let mode = std::fs::metadata(&cfg).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[tokio::test]
    async fn static_login_refuses_a_creds_store() {
        let (c, seen) = ok().await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        let text = r#"{"credsStore":"desktop","credHelpers":{"registry.ontriton.io":"triton"}}"#;
        std::fs::write(&cfg, text).unwrap();
        let err = login_static(&c, &cfg).await.unwrap_err().to_string();
        assert!(err.contains("credsStore"), "{err}");
        assert_eq!(std::fs::read_to_string(&cfg).unwrap(), text);
        assert!(seen.lock().unwrap().is_empty(), "no token was minted");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_to_a_missing_config_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("managed").join("config.json");
        let cfg = dir.path().join("config.json");
        std::os::unix::fs::symlink(&target, &cfg).unwrap();
        let (c, _) = ok().await;
        let on_path = helper_on_path(dir.path());
        let err = login_helper(&c, &cfg, on_path, Path::new("/x/t"))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("link to a missing file"), "{err}");
        assert!(
            std::fs::symlink_metadata(&cfg)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(!target.exists());
    }

    #[test]
    fn helper_login_needs_the_api_the_helper_sees() {
        use crate::machine::config::{DEFAULT_API, File};
        let api = "https://api.example";
        let (none, set) = (
            File::default(),
            File {
                api: Some(format!("{api}/")),
                ..File::default()
            },
        );
        check_helper_api(None, &helper_api(None, &none)).unwrap();
        // The helper's API: TRITON_API, then the config file, then the default.
        for (flag, env, file) in [
            (api, Some(api.to_owned()), &none),
            (api, Some(format!("{api}/")), &none),
            (api, None, &set),
            (api, Some(String::new()), &set),
            (DEFAULT_API, None, &none),
            ("https://api.ontriton.io/", None, &none),
        ] {
            let helper = helper_api(env.clone(), file);
            check_helper_api(Some(flag), &helper).unwrap();
        }
        for (env, file) in [
            (None, &none),
            (Some("https://other.example".to_owned()), &set),
        ] {
            let err = check_helper_api(Some(api), &helper_api(env.clone(), file)).unwrap_err();
            assert!(err.to_string().contains("TRITON_API"), "{env:?}: {err}");
        }
    }

    #[test]
    fn logout_takes_the_registry() {
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: Args,
        }
        let host = |argv: &[&str]| -> Result<String, clap::Error> {
            let cli = <Cli as clap::Parser>::try_parse_from(argv)?;
            match cli.args.command {
                Command::Logout(a) => Ok(a.registry),
                _ => unreachable!(),
            }
        };
        assert_eq!(host(&["t", "logout"]).unwrap(), DEFAULT_REGISTRY);
        let other = host(&["t", "logout", "--registry", "registry.example"]);
        assert_eq!(other.unwrap(), "registry.example");
        assert!(host(&["t", "logout", "--registry", "a/b"]).is_err());
    }

    #[test]
    fn concurrent_edits_both_take_effect() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        std::fs::write(
            &cfg,
            r#"{"auths":{"registry.ontriton.io":{"auth":"eA=="}}}"#,
        )
        .unwrap();
        let (loaded, wait) = std::sync::mpsc::channel();
        let login = std::thread::spawn({
            let cfg = cfg.clone();
            move || {
                let lock = ConfigLock::take_blocking(&cfg).unwrap();
                edit_config(&cfg, &lock, false, |c| {
                    loaded.send(()).unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    object(c, "auths")?.insert("registry.example".into(), json!({"auth": "eQ=="}));
                    Ok(())
                })
                .unwrap();
            }
        });
        wait.recv().unwrap();
        // This logout starts while the login holds its snapshot, and lands after it.
        assert!(logout(&cfg, DEFAULT_REGISTRY).unwrap());
        login.join().unwrap();
        assert_eq!(
            read(&cfg),
            json!({"auths": {"registry.example": {"auth": "eQ=="}}})
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_linked_config_is_locked_at_its_target() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("managed");
        let link = dir.path().join("docker").join("config.json");
        create_private_dir(&managed).unwrap();
        create_private_dir(link.parent().unwrap()).unwrap();
        std::fs::write(managed.join("config.json"), "{}").unwrap();
        std::os::unix::fs::symlink(managed.join("config.json"), &link).unwrap();
        let held = ConfigLock::take(&link).await.unwrap();
        let lock = managed.join("config.json.lock");
        let mode = std::fs::metadata(&lock).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let other = std::fs::File::open(&lock).unwrap();
        assert!(matches!(
            other.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(held);
        other.try_lock().unwrap();
        // A config folder that does not exist yet is created owner-only.
        let fresh = dir.path().join("new").join("config.json");
        ConfigLock::take(&fresh).await.unwrap();
        assert!(dir.path().join("new").join("config.json.lock").exists());
    }

    #[tokio::test]
    async fn helper_get_matches_the_host_in_any_case_and_with_port_443() {
        for (api, server) in [
            ("Registry.OnTriton.io", "registry.ontriton.io"),
            ("registry.ontriton.io", "https://REGISTRY.ontriton.io/"),
            ("registry.ontriton.io", "registry.ontriton.io:443"),
        ] {
            let (c, _) = serve(StatusCode::OK, api).await;
            let out = helper("get", server, || Ok(c)).await.unwrap();
            assert!(out.contains("jwt-1"), "{api} {server}");
        }
        let (c, _) = serve(StatusCode::OK, "Registry.OnTriton.io").await;
        let err = helper("get", "http://registry.ontriton.io", || Ok(c)).await;
        assert_eq!(err.unwrap_err(), NOT_FOUND);
        let (c, _) = serve(StatusCode::OK, "registry.ontriton.io").await;
        let err = helper("get", "registry.ontriton.io:444", || Ok(c)).await;
        assert_eq!(err.unwrap_err(), NOT_FOUND);
    }

    /// Entries for the registry under every spelling Docker may hold, and two that differ.
    fn aliased() -> Value {
        json!({
            "credHelpers": {"Registry.OnTriton.io": "other", "gcr.io": "gcloud"},
            "auths": {
                "registry.ontriton.io:443": {"auth": "YQ=="},
                "https://REGISTRY.ontriton.io": {"auth": "Yg=="},
                "https://registry.ontriton.io/v1/": {"auth": "Yw=="},
                "registry.ontriton.io/": {"auth": "ZA=="},
                "http://registry.ontriton.io": {"auth": "ZQ=="},
                "registry.ontriton.io:444": {"auth": "Zg=="},
            },
        })
    }

    const SPELLINGS: [&str; 4] = [
        "REGISTRY.ontriton.io",
        "Registry.OnTriton.io",
        "registry.ontriton.io",
        "registry.ontriton.io:443",
    ];

    #[tokio::test]
    async fn helper_login_covers_every_spelling_the_config_had() {
        let (c, _) = ok().await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        std::fs::write(&cfg, aliased().to_string()).unwrap();
        let out = login_helper(&c, &cfg, helper_on_path(dir.path()), Path::new("/x/t"))
            .await
            .unwrap();
        assert_eq!(out["hosts"], json!(SPELLINGS));
        let mut helpers = json!({"gcr.io": "gcloud"});
        for h in SPELLINGS {
            helpers[h] = HELPER.into();
        }
        let auths = json!({"registry.ontriton.io:444": {"auth": "Zg=="}});
        assert_eq!(read(&cfg), json!({"credHelpers": helpers, "auths": auths}));
    }

    #[tokio::test]
    async fn static_login_covers_every_spelling_the_config_had() {
        let (c, _) = ok().await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        std::fs::write(&cfg, aliased().to_string()).unwrap();
        let out = login_static(&c, &cfg).await.unwrap();
        assert_eq!(out["hosts"], json!(SPELLINGS));
        let auth = json!({"auth": STANDARD.encode(format!("{OWNER}:jwt-1"))});
        let mut auths = json!({"registry.ontriton.io:444": {"auth": "Zg=="}});
        for h in SPELLINGS {
            auths[h] = auth.clone();
        }
        // No helper mapping is left to shadow the stored token for any spelling.
        let helpers = json!({"gcr.io": "gcloud"});
        assert_eq!(read(&cfg), json!({"credHelpers": helpers, "auths": auths}));
    }

    #[tokio::test]
    async fn both_logins_cover_the_plain_host_on_a_fresh_config() {
        for api in ["Registry.OnTriton.io", "registry.ontriton.io:443"] {
            let dir = tempfile::tempdir().unwrap();
            let cfg = dir.path().join("config.json");
            let (c, _) = serve(StatusCode::OK, api).await;
            let on_path = helper_on_path(dir.path());
            let out = login_helper(&c, &cfg, on_path, Path::new("/x/t"))
                .await
                .unwrap();
            let mut want = vec![api, DEFAULT_REGISTRY];
            want.sort();
            assert_eq!(out["hosts"], json!(want), "{api}");
            assert_eq!(read(&cfg)["credHelpers"][DEFAULT_REGISTRY], HELPER, "{api}");
            std::fs::remove_file(&cfg).unwrap();
            let (c, _) = serve(StatusCode::OK, api).await;
            let out = login_static(&c, &cfg).await.unwrap();
            assert_eq!(out["hosts"], json!(want), "{api}");
            assert!(
                read(&cfg)["auths"][DEFAULT_REGISTRY]["auth"].is_string(),
                "{api}"
            );
        }
    }

    #[test]
    fn logout_removes_every_spelling_and_keeps_other_ports() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        std::fs::write(&cfg, aliased().to_string()).unwrap();
        assert!(logout(&cfg, "registry.ontriton.io:443").unwrap());
        let want = json!({
            "credHelpers": {"gcr.io": "gcloud"},
            "auths": {"registry.ontriton.io:444": {"auth": "Zg=="}},
        });
        assert_eq!(read(&cfg), want);
    }

    #[test]
    fn host_spellings() {
        for (a, b, same) in [
            ("registry.ontriton.io", "registry.ontriton.io:443", true),
            ("registry.ontriton.io", "REGISTRY.OnTriton.IO", true),
            ("registry.ontriton.io", "registry.ontriton.io:444", false),
            (
                "registry.ontriton.io:443",
                "registry.ontriton.io:444",
                false,
            ),
            ("[::1]:5000", "[::1]:5000", true),
            ("[::1]:443", "[::1]", true),
            ("[::1]:5000", "[::1]:5001", false),
            ("registry.ontriton.io", "registry.ontriton.io.evil", false),
        ] {
            assert_eq!(same_host(a, b), same, "{a} {b}");
        }
        for (key, host) in [
            ("https://registry.ontriton.io/v1/", "registry.ontriton.io"),
            ("registry.ontriton.io/", "registry.ontriton.io"),
            ("http://[::1]:5000/", "[::1]:5000"),
            ("HTTPS://registry.ontriton.io", "HTTPS:"),
        ] {
            assert_eq!(key_host(key), host);
        }
        let mut c = Map::new();
        c.insert("auths".into(), json!({"[::1]:5000": {}, "[::1]:5001": {}}));
        let hosts = install(&mut c, "[::1]:5000", Entry::Helper).unwrap();
        assert_eq!(hosts, ["[::1]:5000"]);
        assert_eq!(c["auths"], json!({"[::1]:5001": {}}));
        for bad in [
            "https://registry.ontriton.io",
            "registry.ontriton.io/",
            "registry.ontriton.io/v1/",
        ] {
            assert!(parse_registry(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn path_lookup_and_quoting() {
        let dir = tempfile::tempdir().unwrap();
        let path = helper_on_path(dir.path());
        assert!(find_in_path(HELPER_BIN, path).is_some());
        assert!(find_in_path(HELPER_BIN, None).is_none());
        assert_eq!(sh_quote("/usr/local/bin/triton"), "/usr/local/bin/triton");
        assert_eq!(sh_quote("/a b/it's"), r"'/a b/it'\''s'");
    }
}
