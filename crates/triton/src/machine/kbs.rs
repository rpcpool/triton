//! The init-data that `create` hands to genpolicy: the owner claim, and the verified KBS address
//! and genesis CA for the guest's attestation agent and CDH. genpolicy adds `policy.rego`.

use std::collections::BTreeSet;

use anyhow::{Context as _, bail};
use toml::{Table, Value};
use triton_approval::{GroupId, Space};

use super::api::Client;
use super::apicred::{ApiCredential, same_host};
use super::push::DEFAULT_REGISTRY;
use crate::kbs::verify::{self, Checked, TrustArgs};
use crate::kbs::write::{Kind, valid_name};
use crate::secret::{self, Session};

/// The `[data]` key that names the owner. The KBS resource policy reads it.
pub const OWNER_KEY: &str = "triton.owner";
/// The `[data]` key that names the machine. It makes HOST_DATA unique to one machine.
pub const MACHINE_KEY: &str = "triton.machine";
/// The `[data]` key that lists the KBS resources that the machine may use, as `<type>/<tag>`
/// names with a comma between them. The KBS releases no other secret or image key to it.
pub const RESOURCES_KEY: &str = "triton.resources";
/// The `[data]` key that names the key group that can hand the machine's own secrets over.
pub const GROUP_KEY: &str = "triton.group";
/// The `[data]` key of a later version of a machine: the space of the own secrets it takes over.
pub const SPACE_KEY: &str = "triton.space";
/// The guest TEE key type in `aa.toml`. The KBS encrypts each released value to this key.
const TEE_KEY_ALGORITHM: &str = "ECDH-ES+A256KW-P521";

#[derive(clap::Args, Debug, Clone)]
pub struct KbsArgs {
    /// Leave the KBS settings out of the init-data. The machine then gets no secrets and pulls
    /// only public images.
    #[arg(long, verbatim_doc_comment)]
    no_kbs: bool,
    /// Do not point the machine at registry pull credentials in the KBS. It then pulls only
    /// public images.
    #[arg(long, verbatim_doc_comment)]
    no_registry_auth: bool,
    /// Let the machine read this secret. A protected secret needs one signature with your key. A
    /// prefix with one `*` at the end stands for every unprotected secret that starts with it,
    /// also a later one. Quote the `*`: --secret 'myapp-*'. When a name has several forms, give
    /// it in full, as `triton secret ls` shows it. Repeat the flag for more secrets. The list is
    /// fixed for the life of the machine.
    #[arg(
        long = "secret",
        value_name = "NAME",
        value_parser = parse_secret,
        conflicts_with = "no_kbs",
        verbatim_doc_comment
    )]
    secrets: Vec<String>,
    #[command(flatten)]
    trust: TrustArgs,
}

fn parse_secret(name: &str) -> Result<String, String> {
    if let Ok((Kind::Secret | Kind::ProtectedSecret(_), _)) = secret::parse_full(name) {
        return Ok(name.to_owned());
    }
    // A name of one more character must be valid too, so a prefix has room for a longer name.
    let valid = match name.strip_suffix('*') {
        Some(prefix) => valid_name(prefix) && valid_name(&format!("{prefix}0")),
        None => valid_name(name),
    };
    match valid {
        true => Ok(name.to_owned()),
        false => Err(
            "expected a secret name of the form [a-z0-9][a-z0-9._-]{0,62}, or a prefix of 1 to 62 \
             such characters with one * at the end"
                .into(),
        ),
    }
}

/// A verified KBS endpoint for the guest. `series` is the label in its genesis doc: the
/// series that holds the secrets of a machine made with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kbs {
    pub url: String,
    pub series: String,
    /// The genesis CA certificate, PEM. The guest trusts the KBS through it alone.
    pub cert: String,
    /// True when the guest reads its registry pull credentials from this KBS.
    pub registry_auth: bool,
    /// The `<type>/<tag>` names that the machine may use.
    resources: BTreeSet<String>,
    pub group: Option<GroupId>,
    pub space: Option<Space>,
}

/// A verified KBS, and a session with it when it has protected secrets.
pub struct Opened {
    pub kbs: Kbs,
    pub session: Option<Session>,
}

impl KbsArgs {
    /// Resolves the series once and runs every `triton kbs verify` check. None with `--no-kbs`.
    async fn resolve(&self) -> anyhow::Result<Option<Checked>> {
        if self.no_kbs {
            return Ok(None);
        }
        Ok(Some(verify::establish(&self.trust).await?))
    }

    /// The verified KBS with its genesis CA, and a session for the account when it can hold
    /// protected secrets. None with `--no-kbs`. With `must`, a KBS without them is an error.
    pub async fn open(&self, client: &Client, must: bool) -> anyhow::Result<Option<Opened>> {
        let Some(checked) = self.resolve().await? else {
            return Ok(None);
        };
        let session = match secret::too_old(&checked) {
            Some(tag) if must || self.secrets.iter().any(|n| n.starts_with('_')) => {
                secret::require(Some(&tag))?;
                None
            }
            Some(_) => None,
            None => {
                let owner = client.account().await.context("look up your account")?;
                Some(Session::with(client, owner, &checked).await?)
            }
        };
        let mut kbs = Kbs::new(&checked.url, checked.ca_certificate, !self.no_registry_auth)?;
        kbs.series = checked.series;
        Ok(Some(Opened { kbs, session }))
    }

    /// The values of `--secret`.
    pub fn secrets(&self) -> &[String] {
        &self.secrets
    }
}

impl Kbs {
    /// `cert` must be the PEM CA from [`verify::establish`]. The series label starts empty.
    pub fn new(url: &str, cert: String, registry_auth: bool) -> anyhow::Result<Self> {
        let url = verify::check_url(url)?;
        let cert = cert.trim().to_owned() + "\n";
        if !cert.starts_with("-----BEGIN CERTIFICATE-----") {
            bail!("the KBS certificate must be PEM");
        }
        Ok(Self {
            url,
            series: String::new(),
            cert,
            registry_auth,
            resources: BTreeSet::new(),
            group: None,
            space: None,
        })
    }

    /// Adds `<type>/<name>` resources that the machine may use.
    pub fn allow(&mut self, names: impl IntoIterator<Item = String>) {
        self.resources.extend(names);
    }

    pub fn resources(&self) -> &BTreeSet<String> {
        &self.resources
    }
}

/// How long the credential lasts that this computer and genpolicy pull an image with.
const LOCAL_PULL_TTL_SECONDS: u64 = 3600;

/// Mints the one-hour pull credential for this computer and genpolicy. genpolicy sends it
/// with its own registry client, so it is short-lived.
pub async fn mint_local_pull(client: &Client) -> anyhow::Result<ApiCredential> {
    mint_local_pull_at(client, &default_registry_origin()?).await
}

/// `https://registry.ontriton.io`, the registry that the API issues pull tokens for.
pub fn default_registry_origin() -> anyhow::Result<reqwest::Url> {
    Ok(reqwest::Url::parse(&format!("https://{DEFAULT_REGISTRY}"))?)
}

/// [`mint_local_pull`] for the registry at `origin`. Only tests use a plain HTTP origin.
pub async fn mint_local_pull_at(
    client: &Client,
    origin: &reqwest::Url,
) -> anyhow::Result<ApiCredential> {
    let registry = super::apicred::authority(origin).context("the registry has no host")?;
    let token = client
        .registry_pull_token(LOCAL_PULL_TTL_SECONDS)
        .await
        .context("get a registry pull token")?;
    if !same_host(token.registry.trim_end_matches('/'), &registry) {
        bail!(
            "the API issues registry tokens for {}, not {registry}",
            token.registry
        );
    }
    #[cfg(test)]
    if origin.scheme() == "http" {
        let (user, secret) = (&token.username, &token.token);
        return Ok(ApiCredential::at(origin.as_str(), user, secret));
    }
    ApiCredential::for_origin(origin, &token.username, &token.token)
}

/// `kbs:///triton-op/<owner>/registry-auth`, where the guest reads its image pull credentials. The
/// machine API stores them there when it starts the machine.
pub fn registry_auth_uri(owner: &str) -> String {
    format!("kbs:///triton-op/{owner}/registry-auth")
}

fn table(entries: impl IntoIterator<Item = (&'static str, Value)>) -> Table {
    entries
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
}

/// The init-data TOML before genpolicy adds the policy. `owner` must be the machine's owner.
pub fn initdata_toml(id: &str, owner: Option<&str>, kbs: Option<&Kbs>) -> anyhow::Result<String> {
    if !super::api::valid_id(id) {
        bail!("machine ID {id:?} must be 16 lowercase hex characters");
    }
    let mut data = table([(MACHINE_KEY, id.into())]);
    if let Some(o) = owner {
        if !super::api::valid_account(o) {
            bail!("owner {o:?} is not a valid account ID");
        }
        data.insert(OWNER_KEY.into(), o.into());
    }
    if let Some(k) = kbs {
        let mut token = table([("url", k.url.clone().into())]);
        let mut kbc = table([("name", "cc_kbc".into()), ("url", k.url.clone().into())]);
        token.insert("cert".into(), k.cert.clone().into());
        token.insert("tee_key_algorithm".into(), TEE_KEY_ALGORITHM.into());
        kbc.insert("kbs_cert".into(), k.cert.clone().into());
        let aa = table([(
            "token_configs",
            Value::Table(table([("kbs", Value::Table(token))])),
        )]);
        let mut cdh = table([("kbc", Value::Table(kbc))]);
        if k.registry_auth {
            let Some(o) = owner else {
                bail!("registry credentials need the owner account ID");
            };
            let registry = table([("prefix", DEFAULT_REGISTRY.into())]);
            let image = table([
                (
                    "authenticated_registry_credentials_uri",
                    registry_auth_uri(o).into(),
                ),
                (
                    "registry_config",
                    Value::Table(table([(
                        "registry",
                        Value::Array(vec![Value::Table(registry)]),
                    )])),
                ),
            ]);
            cdh.insert("image".into(), Value::Table(image));
        }
        if !k.resources.is_empty() {
            let names: Vec<_> = k.resources.iter().map(String::as_str).collect();
            data.insert(RESOURCES_KEY.into(), names.join(",").into());
        }
        if let Some(group) = &k.group {
            data.insert(GROUP_KEY.into(), group.as_str().into());
        }
        if let Some(space) = &k.space {
            data.insert(SPACE_KEY.into(), space.as_str().into());
        }
        data.insert("aa.toml".into(), toml::to_string(&aa)?.into());
        data.insert("cdh.toml".into(), toml::to_string(&cdh)?.into());
    }
    let doc = table([
        ("version", "0.1.0".into()),
        ("algorithm", "sha256".into()),
        ("data", Value::Table(data)),
    ]);
    Ok(toml::to_string(&doc)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
    const ID: &str = "0123456789abcdef";
    const URL: &str = "https://kbs-a.ontriton.io";

    fn data(toml: &str) -> Table {
        let doc: Table = toml.parse().unwrap();
        assert_eq!(doc["version"].as_str(), Some("0.1.0"));
        assert_eq!(doc["algorithm"].as_str(), Some("sha256"));
        doc["data"].as_table().unwrap().clone()
    }

    fn sub(data: &Table, key: &str) -> Table {
        data[key].as_str().unwrap().parse().unwrap()
    }

    #[test]
    fn init_data_carries_owner_and_kbs() {
        let kbs = Kbs::new("https://kbs-a.ontriton.io/", CERT.into(), false).unwrap();
        let d = data(
            &initdata_toml(ID, Some("6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10"), Some(&kbs)).unwrap(),
        );
        assert_eq!(
            d[OWNER_KEY].as_str(),
            Some("6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10")
        );
        let aa = sub(&d, "aa.toml");
        let token = &aa["token_configs"]["kbs"];
        assert_eq!(token["url"].as_str(), Some(URL));
        assert_eq!(token["cert"].as_str(), Some(format!("{CERT}\n").as_str()));
        assert_eq!(
            token["tee_key_algorithm"].as_str(),
            Some("ECDH-ES+A256KW-P521")
        );
        let cdh = sub(&d, "cdh.toml");
        assert_eq!(cdh["kbc"]["name"].as_str(), Some("cc_kbc"));
        assert_eq!(cdh["kbc"]["url"].as_str(), Some(URL));
        assert_eq!(cdh["kbc"]["kbs_cert"].as_str(), token["cert"].as_str());
        assert!(cdh.get("image").is_none());
    }

    #[test]
    fn the_init_data_names_where_the_guest_reads_the_credential_and_holds_none() {
        let owner = "6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10";
        let kbs = Kbs::new(URL, CERT.into(), true).unwrap();
        let d = data(&initdata_toml(ID, Some(owner), Some(&kbs)).unwrap());
        let image = sub(&d, "cdh.toml")["image"].as_table().unwrap().clone();
        assert_eq!(
            image["authenticated_registry_credentials_uri"].as_str(),
            Some("kbs:///triton-op/6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10/registry-auth")
        );
        let reg = image["registry_config"]["registry"][0].as_table().unwrap();
        assert_eq!(reg["prefix"].as_str(), Some("registry.ontriton.io"));
        assert!(reg.get("insecure").is_none());
        assert!(initdata_toml(ID, None, Some(&kbs)).is_err());
        // --no-registry-auth leaves the name out, and the guest then reads no credential.
        let without = Kbs::new(URL, CERT.into(), false).unwrap();
        let d = data(&initdata_toml(ID, Some(owner), Some(&without)).unwrap());
        assert_eq!(sub(&d, "cdh.toml").keys().collect::<Vec<_>>(), ["kbc"]);
    }

    #[test]
    fn the_init_data_lists_the_resources_of_the_machine() {
        let owner = "6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10";
        let mut kbs = Kbs::new(URL, CERT.into(), true).unwrap();
        let d = data(&initdata_toml(ID, Some(owner), Some(&kbs)).unwrap());
        assert!(d.get(RESOURCES_KEY).is_none());
        let secrets = ["db", "myapp-*", "api.key", "db"].map(|n| format!("secret/{n}"));
        kbs.allow(secrets);
        kbs.allow(["image-key/default.aabb112233445566".into()]);
        let d = data(&initdata_toml(ID, Some(owner), Some(&kbs)).unwrap());
        assert_eq!(
            d[RESOURCES_KEY].as_str(),
            Some("image-key/default.aabb112233445566,secret/api.key,secret/db,secret/myapp-*")
        );
    }

    #[test]
    fn no_kbs_and_no_owner_names_only_the_machine() {
        let d = data(&initdata_toml(ID, None, None).unwrap());
        assert_eq!(d.len(), 1);
        assert_eq!(d[MACHINE_KEY].as_str(), Some(ID));
        let d =
            data(&initdata_toml(ID, Some("6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10"), None).unwrap());
        assert_eq!(d.len(), 2);
        assert!(initdata_toml("../x", None, None).is_err());
    }

    #[test]
    fn kbs_checks() {
        assert!(Kbs::new("https://kbs", CERT.into(), false).is_ok());
        assert!(Kbs::new("ftp://kbs", CERT.into(), false).is_err());
        assert!(Kbs::new("http://kbs:8080", CERT.into(), false).is_err());
        assert!(Kbs::new("https://kbs", "not pem".into(), false).is_err());
        assert!(initdata_toml(ID, Some("Bad Owner"), None).is_err());
    }

    #[test]
    fn the_kbs_flags_name_no_series_and_no_url_by_default() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            kbs: KbsArgs,
        }
        let cli = Cli::try_parse_from(["t"]).unwrap();
        if std::env::var_os("TRITON_KBS_URL").is_none() {
            assert_eq!(cli.kbs.trust.url, None);
        }
        if std::env::var_os("TRITON_KBS_SERIES").is_none() {
            assert_eq!(cli.kbs.trust.series, None);
        }
        let cli = Cli::try_parse_from(["t", "--series", "b"]).unwrap();
        assert_eq!(cli.kbs.trust.series.as_deref(), Some("b"));
        assert!(!cli.kbs.no_kbs);
        assert!(!cli.kbs.no_registry_auth);
        assert!(cli.kbs.secrets.is_empty());
        let cli = Cli::try_parse_from(["t", "--secret", "db", "--secret", "api"]).unwrap();
        assert_eq!(cli.kbs.secrets, ["db", "api"]);
        let longest = format!("{}*", "a".repeat(62));
        for good in ["myapp-*", "m*", &longest] {
            let cli = Cli::try_parse_from(["t", "--secret", good]).unwrap();
            assert_eq!(cli.kbs.secrets, [good]);
        }
        let long = format!("{}*", "a".repeat(63));
        for bad in [
            "", "Db", "a,b", "a/b", "-a", "*", "**", "*a", "a*b", "a**", "a*b*", "-a*", "A*", &long,
        ] {
            let parsed = Cli::try_parse_from(["t", &format!("--secret={bad}")]);
            let err = parsed.err().expect(bad).to_string();
            assert!(err.contains("one * at the end"), "{bad}: {err}");
        }
        assert!(Cli::try_parse_from(["t", "--no-kbs", "--secret", "db"]).is_err());
        assert!(Cli::try_parse_from(["t", "--kbs-registry-auth"]).is_err());
        // A user certificate is no longer a way to trust a KBS.
        assert!(Cli::try_parse_from(["t", "--kbs-cert", "x.pem"]).is_err());
        // No flag waives the revocations or trusts a genesis on first use.
        assert!(Cli::try_parse_from(["t", "--no-revocations"]).is_err());
        assert!(Cli::try_parse_from(["t", "--revocations", "r.json"]).is_err());
        assert!(Cli::try_parse_from(["t", "--tofu"]).is_err());
    }

    #[tokio::test]
    async fn no_kbs_skips_the_checks() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            kbs: KbsArgs,
        }
        let cli = Cli::try_parse_from(["t", "--no-kbs"]).unwrap();
        assert!(cli.kbs.resolve().await.unwrap().is_none());
        // Without --no-kbs the checks run. A URL without TLS stops them before any request.
        let cli = Cli::try_parse_from(["t", "--kbs-url", "http://kbs-a.ontriton.io"]).unwrap();
        let err = cli.kbs.resolve().await.err().unwrap();
        assert!(err.to_string().contains("https://"), "{err}");
    }

    #[tokio::test]
    async fn a_token_for_the_registry_in_another_spelling_is_kept() {
        use crate::machine::api::mock;
        for spelling in ["Registry.OnTriton.io", "registry.ontriton.io:443"] {
            let (api, _) = mock::serve(spelling).await;
            let cred = mint_local_pull(&api).await.unwrap();
            assert_eq!(cred.registry(), DEFAULT_REGISTRY);
        }
    }

    #[tokio::test]
    async fn a_token_for_another_registry_is_refused() {
        use crate::machine::api::mock;
        let (api, seen) = mock::serve("other.example").await;
        let err = mint_local_pull(&api).await.err().unwrap();
        assert!(err.to_string().contains("other.example"), "{err}");
        assert_eq!(seen.lock().unwrap().len(), 1);
    }
}
