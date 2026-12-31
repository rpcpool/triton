//! Read every account manifest before cleanup. Never follow a registry redirect or a pagination link.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::{Duration, SystemTime};

use anyhow::{Context as _, bail, ensure};
use reqwest::{Method, StatusCode, Url, header::LINK};
use serde::Deserialize;

use super::super::api::{Client, RegistryScope};
use super::super::push::DEFAULT_REGISTRY;
use super::super::registry::{MAX_MANIFEST, read_capped};
use super::{Image, graph, validate_alias};

const MAX_PAGE: usize = 8 * 1024 * 1024;
const MAX_PAGES: usize = 10_000;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Alias {
    repository: String,
    digest: String,
    tag: String,
}

#[derive(Deserialize)]
struct Page {
    manifests: Vec<Image>,
    aliases: Vec<Alias>,
    // A missing cursor is an incomplete response. The last page must explicitly say null.
    #[serde(deserialize_with = "Option::deserialize")]
    cursor: Option<String>,
}

struct Credential {
    token: String,
    expires_at: SystemTime,
}

impl Credential {
    async fn mint(client: &Client, owner: &str, scope: RegistryScope) -> anyhow::Result<Self> {
        let token = client.registry_token(scope, Some(600)).await?;
        ensure!(
            token.registry == DEFAULT_REGISTRY
                && token.username == owner
                && token.repository_prefix == format!("{DEFAULT_REGISTRY}/{owner}/")
                && !token.token.is_empty(),
            "the registry credential does not match this account and registry"
        );
        let expires_at =
            humantime::parse_rfc3339(&token.expires_at).context("read registry token expiry")?;
        ensure!(
            expires_at > SystemTime::now() + REQUEST_TIMEOUT,
            "registry credential expires too soon"
        );
        Ok(Self {
            token: token.token,
            expires_at,
        })
    }
}

pub(super) struct Registry {
    http: reqwest::Client,
    base: Url,
    pub(super) owner: String,
    client: Client,
    scope: RegistryScope,
    credential: tokio::sync::Mutex<Credential>,
}

impl Registry {
    pub(super) async fn open(
        client: &Client,
        owner: &str,
        scope: RegistryScope,
    ) -> anyhow::Result<Self> {
        let credential = Credential::mint(client, owner, scope).await?;
        Self::new(
            Url::parse(&format!("https://{DEFAULT_REGISTRY}/"))?,
            owner,
            client,
            scope,
            credential,
        )
    }

    fn new(
        base: Url,
        owner: &str,
        client: &Client,
        scope: RegistryScope,
        credential: Credential,
    ) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .build()?;
        Ok(Self {
            http,
            base,
            owner: owner.into(),
            client: client.clone(),
            scope,
            credential: tokio::sync::Mutex::new(credential),
        })
    }

    #[cfg(test)]
    pub(super) fn mock(base: Url, owner: &str, client: &Client) -> Self {
        let credential = Credential {
            token: "test".into(),
            expires_at: SystemTime::now() + Duration::from_secs(600),
        };
        Self::new(base, owner, client, RegistryScope::Pull, credential).unwrap()
    }

    async fn request(&self, method: Method, path: &str) -> anyhow::Result<reqwest::RequestBuilder> {
        let url = self.base.join(path)?;
        ensure!(
            url.origin() == self.base.origin() && url.path() == path,
            "invalid registry path"
        );
        // Renew once for concurrent readers, before sending. Never replay a mutation on failure.
        let mut credential = self.credential.lock().await;
        if credential.expires_at <= SystemTime::now() + REQUEST_TIMEOUT {
            *credential = Credential::mint(&self.client, &self.owner, self.scope).await?;
        }
        Ok(self
            .http
            .request(method, url)
            .basic_auth(&self.owner, Some(&credential.token)))
    }

    pub(super) async fn images(&self) -> anyhow::Result<Vec<Image>> {
        let mut cursor = None;
        let mut seen = HashSet::new();
        let mut images = BTreeMap::new();
        let mut aliases = BTreeMap::new();
        for _ in 0..MAX_PAGES {
            let mut request = self
                .request(Method::GET, "/v2/_manifests")
                .await?
                .query(&[("limit", 100)]);
            if let Some(last) = cursor {
                request = request.query(&[("cursor", last)]);
            }
            let response = request.send().await.context("list registry images")?;
            ensure!(
                response.status() == StatusCode::OK,
                "list registry images: HTTP {}",
                response.status()
            );
            let page: Page =
                serde_json::from_slice(&read_capped(response, MAX_PAGE, "image list").await?)?;
            for image in page.manifests {
                graph::validate_image(&self.owner, &image)?;
                humantime::parse_rfc3339(&image.uploaded_at).context("read image upload time")?;
                let key = (image.repository.clone(), image.digest.clone());
                ensure!(
                    images.insert(key, image).is_none(),
                    "duplicate manifest in registry inventory"
                );
            }
            for alias in page.aliases {
                graph::validate_repository(&self.owner, &alias.repository)?;
                validate_alias(&alias.tag)?;
                let key = (alias.repository, alias.tag);
                ensure!(
                    aliases.insert(key, alias.digest).is_none(),
                    "duplicate tag in registry inventory"
                );
            }
            let Some(next) = page.cursor else {
                // Tags sort by repository and name. Only the last page can establish a missing target.
                for ((repository, tag), digest) in aliases {
                    let image = images
                        .get_mut(&(repository, digest))
                        .context("registry tag has no matching manifest")?;
                    image.tags.push(tag);
                }
                return Ok(images.into_values().collect());
            };
            ensure!(
                !next.is_empty()
                    && next.bytes().all(|b| b.is_ascii_graphic())
                    && seen.insert(next.clone()),
                "invalid image list cursor"
            );
            cursor = Some(next);
        }
        bail!("too many image list pages")
    }

    pub(super) async fn manifest(&self, image: &Image) -> anyhow::Result<Vec<u8>> {
        let response = self
            .request(Method::GET, &image.path())
            .await?
            .send()
            .await?;
        ensure!(
            response.status() == StatusCode::OK,
            "read {}: HTTP {}",
            image.path(),
            response.status()
        );
        read_capped(response, MAX_MANIFEST, "manifest").await
    }

    pub(super) async fn delete(
        &self,
        image: &Image,
        mut recheck: impl AsyncFnMut() -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let path = image.path();
        let mut seen = HashSet::new();
        let mut last = None;
        for _ in 0..MAX_PAGES {
            if last.is_some() {
                recheck()
                    .await
                    .context("manifest deletion paused after removing some tag aliases")?;
            }
            let mut request = self.request(Method::DELETE, &path).await?;
            if let Some(cursor) = last {
                request = request.query(&[("last", cursor)]);
            }
            let response = request.send().await?;
            match response.status() {
                StatusCode::ACCEPTED => return Ok(()),
                StatusCode::BAD_REQUEST => {
                    let link = response
                        .headers()
                        .get(LINK)
                        .context("registry rejected manifest deletion")?
                        .to_str()?;
                    let next = link
                        .strip_prefix('<')
                        .and_then(|l| l.strip_suffix(">; rel=\"next\""))
                        .context("invalid deletion link")?;
                    let url = Url::parse(next)?;
                    ensure!(
                        url.origin() == self.base.origin() && url.path() == path,
                        "unexpected deletion link"
                    );
                    let cursor = url
                        .query_pairs()
                        .find(|(k, _)| k == "last")
                        .context("missing deletion cursor")?
                        .1
                        .into_owned();
                    ensure!(
                        !cursor.is_empty() && seen.insert(cursor.clone()),
                        "invalid deletion cursor"
                    );
                    last = Some(cursor);
                }
                status => bail!("delete {path}: HTTP {status}"),
            }
        }
        bail!("too many manifest deletion pages")
    }

    pub(super) async fn gc(&self, repository: &str) -> anyhow::Result<()> {
        #[derive(Deserialize)]
        struct Gc {
            success: bool,
        }
        // The registry defaults to unreferenced blobs. Untagged manifests can belong to stopped machines.
        let path = format!("/v2/{repository}/gc");
        let response = self.request(Method::POST, &path).await?.send().await?;
        ensure!(
            response.status() == StatusCode::OK,
            "clean up {repository}: HTTP {}",
            response.status()
        );
        let result: Gc =
            serde_json::from_slice(&read_capped(response, 4096, "cleanup result").await?)?;
        ensure!(
            result.success,
            "the registry could not finish cleaning up {repository}"
        );
        Ok(())
    }
}

/// Keep failed cleanup retryable on this computer even when the last manifest is gone.
pub(super) struct Pending {
    _lock: std::fs::File,
    path: std::path::PathBuf,
    repositories: BTreeSet<String>,
}

impl Pending {
    pub(super) async fn open(root: &std::path::Path, owner: &str) -> anyhow::Result<Self> {
        ensure!(
            super::super::api::valid_account(owner),
            "invalid account ID"
        );
        let registry = root.join(DEFAULT_REGISTRY);
        let lock = super::imagekey::lock(&registry, owner).await?;
        let path = registry.join(owner).join("pending-gc.json");
        let repositories: BTreeSet<String> = match std::fs::read(&path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).context("read pending repository cleanup")?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Default::default(),
            Err(e) => return Err(e).context("open pending repository cleanup"),
        };
        for repository in &repositories {
            graph::validate_repository(owner, repository)?;
        }
        Ok(Self {
            _lock: lock,
            path,
            repositories,
        })
    }

    pub(super) fn plan(
        &self,
        images: &[&Image],
        prune: bool,
        inventory: &[Image],
    ) -> BTreeSet<String> {
        let mut repos = if prune {
            self.repositories.clone()
        } else {
            Default::default()
        };
        if prune {
            repos.extend(inventory.iter().map(|image| image.repository.clone()));
        }
        repos.extend(images.iter().map(|image| image.repository.clone()));
        repos
    }

    pub(super) fn set(&mut self, repository: &str, pending: bool) -> anyhow::Result<()> {
        if self.repositories.contains(repository) == pending {
            return Ok(());
        }
        let mut updated = self.repositories.clone();
        if pending {
            updated.insert(repository.to_owned());
        } else {
            updated.remove(repository);
        }
        self.persist(updated)
    }

    pub(super) fn record_all(&mut self, repositories: &BTreeSet<String>) -> anyhow::Result<()> {
        if repositories.is_subset(&self.repositories) {
            return Ok(());
        }
        self.persist(self.repositories.union(repositories).cloned().collect())
    }

    fn persist(&mut self, updated: BTreeSet<String>) -> anyhow::Result<()> {
        let dir = self.path.parent().context("missing cleanup folder")?;
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer(&mut file, &updated)?;
        file.as_file().sync_all()?;
        file.persist(&self.path)?;
        #[cfg(unix)]
        std::fs::File::open(dir)?.sync_all()?;
        self.repositories = updated;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::{api::mock::OWNER, config::Token};
    use axum::{Json, Router, routing::post};
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn renews_once_before_expiry_with_the_original_scope_and_owner() {
        for scope in [RegistryScope::Pull, RegistryScope::Push] {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let seen = calls.clone();
            let app = Router::new().route("/v1/registry/token",post(move |Json(request):Json<Value>| {
                let seen = seen.clone();
                async move {
                    let mut seen = seen.lock().unwrap();
                    seen.push(request);
                    let mut response = json!({
                        "username": OWNER, "registry": DEFAULT_REGISTRY, "token": format!("token-{}",seen.len()),
                        "repository_prefix": format!("{DEFAULT_REGISTRY}/{OWNER}/"),
                        "expires_at": humantime::format_rfc3339(SystemTime::now()+Duration::from_secs(600)).to_string()
                    });
                    match seen.len() {
                        3 => response["username"] = json!("other"),
                        4 => response["registry"] = json!("other.example.org"),
                        5 => response["repository_prefix"] = json!("wrong/owner/"),
                        6 => response["expires_at"] = json!("2020-01-01T00:00:00Z"),
                        _ => {}
                    }
                    Json(response)
                }
            }));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let client = Client::new(&base, Token::new("test").unwrap()).unwrap();
            let registry = Registry::open(&client, OWNER, scope).await.unwrap();
            let method = match scope {
                RegistryScope::Pull => Method::GET,
                RegistryScope::Push => Method::DELETE,
            };
            let auth = async || {
                let r = registry.request(method.clone(), "/v2/").await?.build()?;
                Ok::<_, anyhow::Error>(r.headers()[reqwest::header::AUTHORIZATION].clone())
            };
            let first = auth().await.unwrap();
            registry.credential.lock().await.expires_at =
                SystemTime::now() + Duration::from_secs(5);
            let (a, b) = tokio::join!(auth(), auth());
            let renewed = a.unwrap();
            assert_ne!(first, renewed);
            assert_eq!(renewed, b.unwrap());
            assert_eq!(calls.lock().unwrap().len(), 2);
            registry.credential.lock().await.expires_at = SystemTime::UNIX_EPOCH;
            for _ in 3..=6 {
                assert!(auth().await.is_err());
            }
            assert_eq!(
                *calls.lock().unwrap(),
                vec![json!({"scope":scope,"ttl_seconds":600}); 6]
            );
        }
    }
}
