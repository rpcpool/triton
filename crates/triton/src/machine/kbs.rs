//! The init-data that `create` hands to genpolicy: the owner claim, and the verified KBS address
//! and genesis CA for the guest's attestation agent and CDH. genpolicy adds `policy.rego`.
//! `create` also stores the registry pull credentials in the KBS.

use anyhow::{Context as _, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use toml::{Table, Value};
use triton_attest::series::{HOST_TEMPLATE, check_host};

use super::api::{Client, MAX_PULL_TTL_SECONDS, RegistryToken};
use super::push::DEFAULT_REGISTRY;
use super::registry::{Creds, Fallback};
use crate::kbs::verify::{self, Checked, TrustArgs};
use crate::kbs::write::{Kind, Writer};

/// The `[data]` key that names the owner. The KBS resource policy reads it.
pub const OWNER_KEY: &str = "triton.owner";
/// The `[data]` key that names the machine. It makes HOST_DATA unique to one machine.
pub const MACHINE_KEY: &str = "triton.machine";
/// The resource name of the registry credentials under `<owner>/registry/`.
pub const REGISTRY_AUTH_TAG: &str = "auth";
/// The guest TEE key type in `aa.toml`. The KBS encrypts each released value to this key.
const TEE_KEY_ALGORITHM: &str = "ECDH-ES+A256KW-P521";

#[derive(clap::Args, Debug, Clone)]
pub struct KbsArgs {
    /// Leave the KBS settings out of the init-data. The machine then gets no secrets and pulls
    /// only public images.
    #[arg(long, verbatim_doc_comment)]
    no_kbs: bool,
    /// Do not store pull credentials for your images or point the machine at them. This is no
    /// access control: your machines can still read credentials that an earlier run stored.
    #[arg(long, verbatim_doc_comment)]
    no_registry_auth: bool,
    #[command(flatten)]
    trust: TrustArgs,
}

/// A verified KBS endpoint for the guest. `series` is the label in its genesis record: the
/// series that holds the secrets of a machine made with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kbs {
    pub url: String,
    pub series: String,
    /// The genesis CA certificate, PEM. The guest trusts the KBS through it alone.
    pub cert: String,
    pub registry_auth: bool,
}

/// The KBS for the init-data, and the verification result that a KBS write connects with.
pub struct Resolved {
    pub kbs: Kbs,
    pub checked: Checked,
}

impl KbsArgs {
    /// Resolves the series once, runs every `triton kbs verify` check and returns the KBS with
    /// its genesis CA. None with `--no-kbs`.
    pub async fn resolve(&self) -> anyhow::Result<Option<Resolved>> {
        if self.no_kbs {
            return Ok(None);
        }
        let checked = verify::establish(&self.trust).await?;
        let mut kbs = Kbs::new(
            &checked.url,
            checked.ca_certificate.clone(),
            !self.no_registry_auth,
        )?;
        kbs.series = checked.series.clone();
        Ok(Some(Resolved { kbs, checked }))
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
        })
    }
}

/// CDH `auth.json` with one Basic credential for `registry`.
pub fn registry_auth_json(registry: &str, owner: &str, token: &str) -> Vec<u8> {
    let auth = STANDARD.encode(format!("{owner}:{token}"));
    serde_json::json!({ "auths": { registry: { "auth": auth } } })
        .to_string()
        .into_bytes()
}

/// Mints a 30-day pull token for the machine registry. The API sets the longest lifetime.
pub async fn mint_registry_auth(client: &Client) -> anyhow::Result<RegistryToken> {
    mint_pull_token(client, MAX_PULL_TTL_SECONDS).await
}

/// Mints a pull token for the machine registry that lasts `ttl_seconds`.
pub async fn mint_pull_token(client: &Client, ttl_seconds: u64) -> anyhow::Result<RegistryToken> {
    let token = client
        .registry_pull_token(ttl_seconds)
        .await
        .context("get a registry pull token")?;
    if token.registry.trim_end_matches('/') != DEFAULT_REGISTRY {
        bail!(
            "the API issues registry tokens for {}, not {DEFAULT_REGISTRY}",
            token.registry
        );
    }
    Ok(token)
}

/// `token` as the credential that resolves an image tag in the token's own registry.
pub fn resolver_fallback(token: &RegistryToken) -> Fallback {
    Fallback {
        registry: token.registry.trim_end_matches('/').to_owned(),
        creds: Creds {
            username: token.username.clone(),
            secret: token.token.clone(),
        },
    }
}

/// Stores `token` in the KBS at `<owner>/registry/auth`, where the machine's CDH reads it to
/// pull your images. The registry user is the one that the API names.
pub async fn store_registry_auth(
    client: &Client,
    writer: &Writer,
    owner: &str,
    token: &RegistryToken,
) -> anyhow::Result<()> {
    let ticket = client
        .kbs_ticket(writer.series())
        .await
        .context("get a KBS write ticket")?;
    let value = registry_auth_json(DEFAULT_REGISTRY, &token.username, &token.token);
    writer
        .put(
            &ticket.ticket,
            owner,
            Kind::Registry,
            REGISTRY_AUTH_TAG,
            value,
        )
        .await
}

/// `kbs:///<owner>/registry/auth`, the image pull credentials for CDH.
pub fn registry_auth_uri(owner: &str) -> String {
    format!("kbs:///{owner}/registry/auth")
}

/// What a refresh stored: the resource and the series of the KBS that holds it.
#[derive(Debug, serde::Serialize)]
pub struct Refreshed {
    pub uri: String,
    pub series: String,
}

/// The KBS that a machine's init-data names for its registry credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub url: String,
    /// The genesis CA certificate, PEM, that the guest trusts.
    pub cert: String,
    /// The resource that the guest reads its registry credentials from.
    pub uri: String,
    /// The registry prefixes that the guest pulls from with those credentials.
    pub registries: Vec<String>,
}

/// The KBS in the init-data TOML of a machine that pulls with registry credentials from it.
/// None for a machine without such credentials.
pub fn recorded_registry_kbs(init_data: &str) -> anyhow::Result<Option<Recorded>> {
    let doc: Table = init_data.parse().context("the init-data is not TOML")?;
    let Some(cdh) = doc.get("data").and_then(|d| d.get("cdh.toml")) else {
        return Ok(None);
    };
    let cdh: Table = cdh
        .as_str()
        .and_then(|text| text.parse().ok())
        .context("cdh.toml in the init-data is not TOML")?;
    let image = cdh.get("image");
    let Some(uri) = image.and_then(|i| i.get("authenticated_registry_credentials_uri")) else {
        return Ok(None);
    };
    let uri = uri
        .as_str()
        .context("the registry credentials URI in the init-data is not a string")?;
    let registries = image
        .and_then(|i| i.get("registry_config")?.get("registry")?.as_array())
        .into_iter()
        .flatten()
        .filter_map(|r| Some(r.get("prefix")?.as_str()?.to_owned()))
        .collect();
    let field = |name: &str| {
        let value = cdh.get("kbc").and_then(|kbc| kbc.get(name));
        value
            .and_then(Value::as_str)
            .with_context(|| format!("the init-data names registry credentials and no KBS {name}"))
    };
    Ok(Some(Recorded {
        url: verify::check_url(field("url")?)?,
        cert: field("kbs_cert")?.to_owned(),
        uri: uri.to_owned(),
        registries,
    }))
}

/// Requires that the machine reads `<owner>/registry/auth` and pulls with it from the Triton
/// registry alone: a refresh stores exactly that credential there.
pub fn check_refreshable(recorded: &Recorded, owner: &str) -> anyhow::Result<()> {
    let uri = registry_auth_uri(owner);
    ensure!(
        recorded.uri == uri,
        "the machine reads its registry credentials from {}, and a refresh writes {uri}",
        recorded.uri
    );
    ensure!(
        recorded.registries == [DEFAULT_REGISTRY],
        "the machine pulls from {:?} with its stored credentials, and a refresh stores \
         credentials for {DEFAULT_REGISTRY} alone, so nothing was written",
        recorded.registries
    );
    Ok(())
}

/// The trust flags that reach the KBS in `recorded`. A URL or series flag that names another
/// KBS is refused, so a refresh never lands in a KBS that the machine does not read.
pub fn trust_for(trust: &TrustArgs, recorded: &Recorded) -> anyhow::Result<TrustArgs> {
    let mut target = trust.clone();
    if let Some(url) = trust.url.as_deref().filter(|u| !u.is_empty()) {
        ensure!(
            verify::check_url(url)? == recorded.url,
            "the KBS URL {url} is not {}, the KBS that the machine reads",
            recorded.url
        );
    }
    target.url = Some(recorded.url.clone());
    if let Some(label) = trust.series.as_deref().filter(|s| !s.is_empty()) {
        let host = reqwest::Url::parse(&recorded.url)?;
        check_host(HOST_TEMPLATE, label, host.host_str().unwrap_or_default()).with_context(
            || {
                format!(
                    "KBS series {label} is not the series of {}, the KBS that the machine reads",
                    recorded.url
                )
            },
        )?;
    }
    Ok(target)
}

/// Requires that the verified KBS is the one in `recorded`: the same URL and genesis CA.
pub fn check_recorded(url: &str, ca_certificate: &str, recorded: &Recorded) -> anyhow::Result<()> {
    ensure!(
        url == recorded.url,
        "the verified KBS is {url}, and the machine reads {}",
        recorded.url
    );
    ensure!(
        ca_certificate.trim() == recorded.cert.trim(),
        "the KBS at {url} has another genesis CA than the one in the machine's init-data: the \
         machine does not trust this KBS identity"
    );
    Ok(())
}

/// Verifies the KBS and stores a new 30-day pull token in it. With `recorded` the KBS is the
/// one that a machine reads; without it, the KBS of the resolved series.
pub async fn refresh_registry_auth(
    client: &Client,
    trust: &TrustArgs,
    recorded: Option<&Recorded>,
) -> anyhow::Result<Refreshed> {
    let owner = client.account().await.context("look up your account")?;
    let trust = match recorded {
        Some(r) => {
            check_refreshable(r, &owner)?;
            trust_for(trust, r)?
        }
        None => trust.clone(),
    };
    // The record is checked before the run saves a first-use pin or the generation floor.
    let accept = |c: &Checked| match recorded {
        Some(r) => check_recorded(&c.url, &c.ca_certificate, r),
        None => Ok(()),
    };
    let checked = verify::establish_for(&trust, accept).await?;
    let writer = Writer::connect(&checked)?;
    let token = mint_registry_auth(client).await?;
    store_registry_auth(client, &writer, &owner, &token).await?;
    Ok(Refreshed {
        uri: registry_auth_uri(&owner),
        series: checked.series,
    })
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
        let d = data(&initdata_toml(ID, Some("acct-1"), Some(&kbs)).unwrap());
        assert_eq!(d[OWNER_KEY].as_str(), Some("acct-1"));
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
    fn registry_auth_points_cdh_at_the_owner_resource() {
        let kbs = Kbs::new(URL, CERT.into(), true).unwrap();
        let d = data(&initdata_toml(ID, Some("acct-1"), Some(&kbs)).unwrap());
        let image = sub(&d, "cdh.toml")["image"].as_table().unwrap().clone();
        assert_eq!(
            image["authenticated_registry_credentials_uri"].as_str(),
            Some("kbs:///acct-1/registry/auth")
        );
        let reg = image["registry_config"]["registry"][0].as_table().unwrap();
        assert_eq!(reg["prefix"].as_str(), Some("registry.ontriton.io"));
        assert!(reg.get("insecure").is_none());
        assert!(initdata_toml(ID, None, Some(&kbs)).is_err());
    }

    #[test]
    fn no_kbs_and_no_owner_names_only_the_machine() {
        let d = data(&initdata_toml(ID, None, None).unwrap());
        assert_eq!(d.len(), 1);
        assert_eq!(d[MACHINE_KEY].as_str(), Some(ID));
        let d = data(&initdata_toml(ID, Some("acct-1"), None).unwrap());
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
        assert!(Cli::try_parse_from(["t", "--kbs-registry-auth"]).is_err());
        // A user certificate is no longer a way to trust a KBS.
        assert!(Cli::try_parse_from(["t", "--kbs-cert", "x.pem"]).is_err());
        assert!(Cli::try_parse_from(["t", "--revocations", "r", "--no-revocations"]).is_err());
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
        // Without --no-kbs the checks run, and they need a revocation decision first.
        let cli = Cli::try_parse_from(["t", "--release", "kbs-v0.1.0"]).unwrap();
        let err = cli.kbs.resolve().await.err().unwrap();
        assert!(err.to_string().contains("--no-revocations"), "{err}");
    }

    #[test]
    fn registry_auth_json_is_a_basic_credential() {
        let v: serde_json::Value =
            serde_json::from_slice(&registry_auth_json("registry.ontriton.io", "acct-1", "jwt"))
                .unwrap();
        let auth = v["auths"]["registry.ontriton.io"]["auth"].as_str().unwrap();
        assert_eq!(STANDARD.decode(auth).unwrap(), b"acct-1:jwt");
        assert_eq!(v.as_object().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn create_stores_a_pull_token_in_the_kbs() {
        use crate::kbs::write::double;
        use crate::machine::api::mock;
        let (api, seen) = mock::serve("registry.ontriton.io").await;
        let (writer, store) = double::writer().await;
        let token = mint_registry_auth(&api).await.unwrap();
        store_registry_auth(&api, &writer, mock::OWNER, &token)
            .await
            .unwrap();
        let store = store.lock().unwrap();
        // The credential names the registry user from the API, under the owner's KBS path.
        let value = &store[&(mock::OWNER.into(), "registry".into(), "auth".into())];
        assert_eq!(
            value,
            &registry_auth_json("registry.ontriton.io", mock::REGISTRY_USER, "pull-jwt")
        );
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].0, "registry-token");
        assert_eq!(
            seen[0].1,
            serde_json::json!({"scope": "pull", "ttl_seconds": 2592000})
        );
        // The ticket request names the series that the writer verified.
        assert_eq!(seen[1].0, "kbs-ticket");
        assert_eq!(seen[1].1, serde_json::json!({"series": "a"}));
    }

    #[tokio::test]
    async fn a_token_for_another_registry_is_not_stored() {
        use crate::machine::api::mock;
        let (api, seen) = mock::serve("other.example").await;
        let err = mint_registry_auth(&api).await.err().unwrap();
        assert!(err.to_string().contains("other.example"), "{err}");
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_pull_token_resolves_images_of_its_registry() {
        use crate::machine::api::mock;
        let (api, _) = mock::serve("registry.ontriton.io").await;
        let f = resolver_fallback(&mint_registry_auth(&api).await.unwrap());
        assert_eq!(f.registry, "registry.ontriton.io");
        assert_eq!(
            (f.creds.username.as_str(), f.creds.secret.as_str()),
            (mock::REGISTRY_USER, "pull-jwt")
        );
    }

    #[test]
    fn init_data_names_the_kbs_of_a_machine_with_registry_credentials() {
        let with = Kbs::new(URL, CERT.into(), true).unwrap();
        let without = Kbs::new(URL, CERT.into(), false).unwrap();
        let owner = Some("acct-1");
        let toml = initdata_toml(ID, owner, Some(&with)).unwrap();
        let recorded = recorded_registry_kbs(&toml).unwrap().unwrap();
        assert_eq!(
            (recorded.url.as_str(), recorded.cert.trim()),
            (URL, CERT.trim())
        );
        let toml = initdata_toml(ID, owner, Some(&without)).unwrap();
        assert_eq!(recorded_registry_kbs(&toml).unwrap(), None);
        let toml = initdata_toml(ID, owner, None).unwrap();
        assert_eq!(recorded_registry_kbs(&toml).unwrap(), None);
        // Damaged init-data is an error, never "no credentials".
        assert!(recorded_registry_kbs("not toml [").is_err());
        let no_kbs = "[data]\n\"cdh.toml\" = \"[image]\\nauthenticated_registry_credentials_uri = 'kbs:///a/registry/auth'\"\n";
        let err = recorded_registry_kbs(no_kbs).unwrap_err().to_string();
        assert!(err.contains("no KBS url"), "{err}");
        assert!(recorded_registry_kbs("[data]\n\"cdh.toml\" = \"[\"\n").is_err());
    }

    fn recorded() -> Recorded {
        Recorded {
            url: URL.into(),
            cert: format!("{CERT}\n"),
            uri: registry_auth_uri("acct-1"),
            registries: vec![DEFAULT_REGISTRY.into()],
        }
    }

    #[test]
    fn a_refresh_needs_the_resource_and_the_registry_that_it_writes() {
        let with = Kbs::new(URL, CERT.into(), true).unwrap();
        let toml = initdata_toml(ID, Some("acct-1"), Some(&with)).unwrap();
        let ours = recorded_registry_kbs(&toml).unwrap().unwrap();
        assert_eq!(ours, recorded_with(&ours.cert));
        check_refreshable(&ours, "acct-1").unwrap();
        // Another owner's resource, another tag and another registry get no write.
        let err = check_refreshable(&ours, "acct-2").unwrap_err().to_string();
        assert!(err.contains("kbs:///acct-1/registry/auth"), "{err}");
        let other = |uri: &str, registries: &[&str]| Recorded {
            uri: uri.into(),
            registries: registries.iter().map(|r| (*r).to_owned()).collect(),
            ..recorded()
        };
        let uri = registry_auth_uri("acct-1");
        for bad in [
            other("kbs:///acct-1/registry/other", &[DEFAULT_REGISTRY]),
            other(&uri, &["registry.internal:5000"]),
            other(&uri, &[DEFAULT_REGISTRY, "registry.internal:5000"]),
            other(&uri, &[]),
        ] {
            assert!(check_refreshable(&bad, "acct-1").is_err(), "{bad:?}");
        }
        // The prefixes come from the init-data of the machine.
        let legacy = toml.replace(DEFAULT_REGISTRY, "registry.internal:5000");
        let legacy = recorded_registry_kbs(&legacy).unwrap().unwrap();
        assert_eq!(legacy.registries, ["registry.internal:5000"]);
        let err = check_refreshable(&legacy, "acct-1").unwrap_err();
        assert!(err.to_string().contains("nothing was written"), "{err}");
    }

    fn recorded_with(cert: &str) -> Recorded {
        Recorded {
            cert: cert.into(),
            ..recorded()
        }
    }

    fn trust(args: &[&str]) -> TrustArgs {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            trust: TrustArgs,
        }
        let mut argv = vec!["t"];
        argv.extend(args);
        let mut trust = Cli::try_parse_from(argv).unwrap().trust;
        // The environment of the test run selects nothing.
        if !args.contains(&"--series") {
            trust.series = None;
        }
        if !args.contains(&"--kbs-url") {
            trust.url = None;
        }
        trust
    }

    #[test]
    fn a_refresh_targets_the_kbs_that_the_machine_reads() {
        let recorded = recorded();
        // No flag: the recorded URL, so the config series and the pointer are never asked.
        let t = trust_for(&trust(&[]), &recorded).unwrap();
        assert_eq!((t.url.as_deref(), t.series), (Some(URL), None));
        // Flags that name the same KBS pass. The series flag stays for the record check.
        let same = trust(&["--kbs-url", "https://kbs-a.ontriton.io/", "--series", "a"]);
        let t = trust_for(&same, &recorded).unwrap();
        assert_eq!(
            (t.url.as_deref(), t.series.as_deref()),
            (Some(URL), Some("a"))
        );
        // Another series or URL is refused before any request.
        let err = trust_for(&trust(&["--series", "b"]), &recorded).unwrap_err();
        assert!(
            format!("{err:#}").contains("KBS series b is not"),
            "{err:#}"
        );
        let other = trust(&["--kbs-url", "https://kbs-b.ontriton.io"]);
        let err = trust_for(&other, &recorded).unwrap_err().to_string();
        assert!(err.contains("the KBS that the machine reads"), "{err}");
        assert!(
            trust_for(
                &trust(&["--kbs-url", "http://kbs-a.ontriton.io"]),
                &recorded
            )
            .is_err()
        );
    }

    #[test]
    fn the_verified_kbs_must_be_the_recorded_identity() {
        let recorded = recorded();
        check_recorded(URL, CERT, &recorded).unwrap();
        let err = check_recorded("https://kbs-b.ontriton.io", CERT, &recorded).unwrap_err();
        assert!(err.to_string().contains("the machine reads"), "{err}");
        // The same URL under another genesis is another identity.
        let other = CERT.replace("MIIB", "MIIC");
        let err = check_recorded(URL, &other, &recorded).unwrap_err();
        assert!(err.to_string().contains("another genesis CA"), "{err}");
    }
}
