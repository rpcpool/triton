//! The init-data that `create` hands to genpolicy: the owner claim, and the Trustee KBS
//! address and certificate for the guest's attestation agent and CDH. genpolicy adds `policy.rego`.

use std::path::PathBuf;

use anyhow::{Context as _, bail};
use toml::{Table, Value};

/// The in-cluster KBS on its fixed ClusterIP.
pub const DEFAULT_URL: &str = "https://10.43.0.51:8080";
/// The `[data]` key that names the owner. The KBS resource policy reads it.
pub const OWNER_KEY: &str = "triton.owner";
/// The `[data]` key that names the machine. It makes HOST_DATA unique to one machine.
pub const MACHINE_KEY: &str = "triton.machine";
/// The in-cluster registry. CDH pulls from it over plain HTTP.
const CLUSTER_REGISTRY: &str = "10.43.0.50:5000";

#[derive(clap::Args, Debug, Clone)]
pub struct KbsArgs {
    /// Trustee KBS URL for the guest, or `off` for no KBS settings in the init-data.
    #[arg(long, env = "TRITON_KBS", default_value = DEFAULT_URL)]
    kbs: String,
    /// PEM certificate of the KBS. Required for an `https://` KBS.
    #[arg(long, env = "TRITON_KBS_CERT")]
    kbs_cert: Option<PathBuf>,
    /// Pull images with the credentials at `kbs:///<owner>/registry/auth`.
    #[arg(long)]
    kbs_registry_auth: bool,
}

/// A checked KBS endpoint for the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kbs {
    pub url: String,
    pub cert: Option<String>,
    pub registry_auth: bool,
}

impl KbsArgs {
    /// None when `--kbs off`.
    pub fn resolve(&self) -> anyhow::Result<Option<Kbs>> {
        if self.kbs == "off" {
            if self.kbs_registry_auth {
                bail!("--kbs-registry-auth needs a KBS");
            }
            return Ok(None);
        }
        let cert = match &self.kbs_cert {
            Some(p) => Some(
                std::fs::read_to_string(p)
                    .with_context(|| format!("read the KBS certificate {}", p.display()))?,
            ),
            None => None,
        };
        Kbs::new(&self.kbs, cert, self.kbs_registry_auth).map(Some)
    }
}

impl Kbs {
    pub fn new(url: &str, cert: Option<String>, registry_auth: bool) -> anyhow::Result<Self> {
        let url = url.trim_end_matches('/');
        let https = url.starts_with("https://");
        if !https && !url.starts_with("http://") {
            bail!("the KBS URL {url:?} must start with https:// or http://");
        }
        if url.bytes().any(|b| !b.is_ascii_graphic()) {
            bail!("the KBS URL {url:?} has spaces or control characters");
        }
        let cert = cert.map(|c| c.trim().to_owned() + "\n");
        match &cert {
            Some(c) if !c.starts_with("-----BEGIN CERTIFICATE-----") => {
                bail!("the KBS certificate must be PEM")
            }
            None if https => bail!(
                "an https:// KBS needs its certificate: pass --kbs-cert or TRITON_KBS_CERT, or --kbs off"
            ),
            _ => {}
        }
        Ok(Self {
            url: url.to_owned(),
            cert,
            registry_auth,
        })
    }
}

/// `kbs:///<owner>/registry/auth`, the image pull credentials for CDH.
pub fn registry_auth_uri(owner: &str) -> String {
    format!("kbs:///{owner}/registry/auth")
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
        if !super::api::valid_owner(o) {
            bail!("owner {o:?} is not a valid label value");
        }
        data.insert(OWNER_KEY.into(), o.into());
    }
    if let Some(k) = kbs {
        let mut token = table([("url", k.url.clone().into())]);
        let mut kbc = table([("name", "cc_kbc".into()), ("url", k.url.clone().into())]);
        if let Some(c) = &k.cert {
            token.insert("cert".into(), c.clone().into());
            kbc.insert("kbs_cert".into(), c.clone().into());
        }
        let aa = table([(
            "token_configs",
            Value::Table(table([("kbs", Value::Table(token))])),
        )]);
        let mut cdh = table([("kbc", Value::Table(kbc))]);
        if k.registry_auth {
            let Some(o) = owner else {
                bail!("--kbs-registry-auth needs the owner: pass --owner");
            };
            let registry = table([
                ("prefix", CLUSTER_REGISTRY.into()),
                ("insecure", true.into()),
            ]);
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
        let kbs = Kbs::new("https://10.43.0.51:8080/", Some(CERT.into()), false).unwrap();
        let d = data(&initdata_toml(ID, Some("acct-1"), Some(&kbs)).unwrap());
        assert_eq!(d[OWNER_KEY].as_str(), Some("acct-1"));
        let aa = sub(&d, "aa.toml");
        let token = &aa["token_configs"]["kbs"];
        assert_eq!(token["url"].as_str(), Some("https://10.43.0.51:8080"));
        assert_eq!(token["cert"].as_str(), Some(format!("{CERT}\n").as_str()));
        let cdh = sub(&d, "cdh.toml");
        assert_eq!(cdh["kbc"]["name"].as_str(), Some("cc_kbc"));
        assert_eq!(cdh["kbc"]["url"].as_str(), Some("https://10.43.0.51:8080"));
        assert_eq!(cdh["kbc"]["kbs_cert"].as_str(), token["cert"].as_str());
        assert!(cdh.get("image").is_none());
    }

    #[test]
    fn registry_auth_points_cdh_at_the_owner_resource() {
        let kbs = Kbs::new(DEFAULT_URL, Some(CERT.into()), true).unwrap();
        let d = data(&initdata_toml(ID, Some("acct-1"), Some(&kbs)).unwrap());
        let image = sub(&d, "cdh.toml")["image"].as_table().unwrap().clone();
        assert_eq!(
            image["authenticated_registry_credentials_uri"].as_str(),
            Some("kbs:///acct-1/registry/auth")
        );
        let reg = &image["registry_config"]["registry"][0];
        assert_eq!(reg["prefix"].as_str(), Some(CLUSTER_REGISTRY));
        assert_eq!(reg["insecure"].as_bool(), Some(true));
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
        assert!(Kbs::new("https://kbs", None, false).is_err());
        assert!(Kbs::new("ftp://kbs", None, false).is_err());
        assert!(Kbs::new("https://kbs", Some("not pem".into()), false).is_err());
        assert!(Kbs::new("http://kbs:8080", None, false).is_ok());
        assert!(initdata_toml(ID, Some("Bad Owner"), None).is_err());
    }
}
