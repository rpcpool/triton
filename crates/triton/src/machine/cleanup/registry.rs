//! Read every account manifest before cleanup. Never follow a registry redirect or a pagination link.

use std::collections::HashSet;
use std::time::Duration;

use anyhow::{Context as _, bail, ensure};
use reqwest::{Method, StatusCode, Url, header::LINK};
use serde::Deserialize;

use super::super::api::{Client, RegistryScope};
use super::super::push::DEFAULT_REGISTRY;
use super::super::registry::{MAX_MANIFEST, read_capped};
use super::{Image, graph};

const MAX_PAGE: usize = 8 * 1024 * 1024;
const MAX_PAGES: usize = 10_000;

#[derive(Deserialize)]
struct Page {
    manifests: Vec<Image>,
    // A missing cursor is an incomplete response. The last page must explicitly say null.
    #[serde(deserialize_with = "Option::deserialize")]
    cursor: Option<String>,
}

pub(super) struct Registry {
    http: reqwest::Client,
    base: Url,
    pub(super) owner: String,
    token: String,
}

impl Registry {
    pub(super) async fn open(
        client: &Client,
        owner: &str,
        scope: RegistryScope,
    ) -> anyhow::Result<Self> {
        let token = client.registry_token(scope, Some(600)).await?;
        ensure!(
            token.registry == DEFAULT_REGISTRY
                && token.username == owner
                && token.repository_prefix == format!("{DEFAULT_REGISTRY}/{owner}/")
                && !token.token.is_empty(),
            "the registry credential does not match this account and registry"
        );
        Self::new(
            Url::parse(&format!("https://{DEFAULT_REGISTRY}/"))?,
            owner,
            token.token,
        )
    }

    pub(super) fn new(base: Url, owner: &str, token: String) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .build()?;
        Ok(Self {
            http,
            base,
            owner: owner.into(),
            token,
        })
    }

    fn request(&self, method: Method, path: &str) -> anyhow::Result<reqwest::RequestBuilder> {
        let url = self.base.join(path)?;
        ensure!(
            url.origin() == self.base.origin() && url.path() == path,
            "invalid registry path"
        );
        Ok(self
            .http
            .request(method, url)
            .basic_auth(&self.owner, Some(&self.token)))
    }

    pub(super) async fn images(&self) -> anyhow::Result<Vec<Image>> {
        let mut cursor = None;
        let mut seen = HashSet::new();
        let mut images = Vec::new();
        for _ in 0..MAX_PAGES {
            let mut request = self
                .request(Method::GET, "/v2/_manifests")?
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
            for mut image in page.manifests {
                graph::validate_image(&self.owner, &image)?;
                humantime::parse_rfc3339(&image.uploaded_at).context("read image upload time")?;
                image.tags.sort();
                images.push(image);
            }
            let Some(next) = page.cursor else {
                images.sort_by(|a, b| (&a.repository, &a.digest).cmp(&(&b.repository, &b.digest)));
                return Ok(images);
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
        let response = self.request(Method::GET, &image.path())?.send().await?;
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
        recheck: impl AsyncFn() -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let path = image.path();
        let mut seen = HashSet::new();
        let mut last = None;
        for _ in 0..MAX_PAGES {
            let mut request = self.request(Method::DELETE, &path)?;
            if let Some(cursor) = last {
                recheck()
                    .await
                    .context("manifest deletion paused after removing some tag aliases")?;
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
        let response = self.request(Method::POST, &path)?.send().await?;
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
