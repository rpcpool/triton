//! Resolves an image reference to a sha256 manifest digest with the registry v2 API.
//! It authenticates anonymously, with credentials from the Docker config or with the API credential.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::pin::Pin;

use anyhow::{Context as _, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use docker_credential::{CredentialRetrievalError, DockerCredential};
use reqwest::StatusCode;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
use serde::Deserialize;
use triton_machine_image::Digest;

use super::apicred::{ApiCredential, same_host};
use super::push::DEFAULT_REGISTRY;
use crate::kbs::http::read_bounded_as;

const MANIFEST_TYPES: &str = "application/vnd.oci.image.index.v1+json, \
application/vnd.docker.distribution.manifest.list.v2+json, \
application/vnd.oci.image.manifest.v1+json, \
application/vnd.docker.distribution.manifest.v2+json";

/// Manifests are small. This bounds what a hostile registry can make us read.
pub(super) const MAX_MANIFEST: usize = 4 * 1024 * 1024;
/// A token answer holds one or two tokens of a few kilobytes each.
const MAX_TOKEN_ANSWER: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    /// The registry host as written, with `docker.io` for Docker Hub.
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<Digest>,
}

impl Reference {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        if s.is_empty() || s.bytes().any(|b| !b.is_ascii_graphic()) {
            bail!("image reference {s:?} is empty or has spaces");
        }
        let (rest, digest) = match s.split_once('@') {
            Some((r, d)) => (
                r,
                Some(
                    d.parse::<Digest>()
                        .with_context(|| format!("image reference {s:?}"))?,
                ),
            ),
            None => (s, None),
        };
        let (name, tag) = match rest.rsplit_once(':') {
            Some((n, t)) if !t.contains('/') => (n, Some(t.to_owned())),
            _ => (rest, None),
        };
        let (registry, repository) = match name.split_once('/') {
            Some((host, path))
                if host.contains('.') || host.contains(':') || host == "localhost" =>
            {
                (host.to_owned(), path.to_owned())
            }
            Some(_) => ("docker.io".to_owned(), name.to_owned()),
            None => ("docker.io".to_owned(), format!("library/{name}")),
        };
        let host = reqwest::Url::parse(&format!("https://{registry}"))
            .with_context(|| format!("registry host {registry:?} is not valid"))?;
        ensure!(
            host.has_host()
                && host.username().is_empty()
                && host.password().is_none()
                && host.path() == "/"
                && host.query().is_none()
                && host.fragment().is_none(),
            "registry host {registry:?} is not valid"
        );
        let valid_segment = |part: &str| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
                && part.as_bytes()[0].is_ascii_alphanumeric()
                && part.as_bytes()[part.len() - 1].is_ascii_alphanumeric()
        };
        if repository.is_empty() || !repository.split('/').all(valid_segment) {
            bail!("image repository {repository:?} is not a valid name");
        }
        if let Some(tag) = &tag {
            super::push::check_tag(tag)?;
        }
        Ok(Self {
            registry,
            repository,
            tag,
            digest,
        })
    }

    /// `registry/repository@sha256:...`, the form the scheduler accepts.
    pub fn pinned(&self, digest: &Digest) -> String {
        format!("{}/{}@{digest}", self.registry, self.repository)
    }

    fn api_host(&self) -> &str {
        match self.registry.as_str() {
            "docker.io" | "index.docker.io" => "registry-1.docker.io",
            h => h,
        }
    }

    fn base_url(&self) -> String {
        self.url(false)
    }

    /// The registry API base. Loopback hosts and `plain_http` use HTTP, all others HTTPS.
    pub(super) fn url(&self, plain_http: bool) -> String {
        let host = self.api_host();
        let scheme = if is_local(host) || plain_http {
            "http"
        } else {
            "https"
        };
        format!("{scheme}://{host}")
    }
}

/// Loopback hosts, which the client reaches over plain HTTP.
pub(super) fn is_local(host: &str) -> bool {
    let (name, port) = match host.strip_prefix("[::1]") {
        Some(rest) => ("[::1]", rest),
        None => host.split_at(host.find(':').unwrap_or(host.len())),
    };
    let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    let port_ok = port.is_empty() || port.strip_prefix(':').is_some_and(digits);
    let v4 = name.parse::<std::net::Ipv4Addr>();
    port_ok
        && (name == "[::1]"
            || v4.is_ok_and(|a| a.is_loopback())
            || name.eq_ignore_ascii_case("localhost"))
}

#[derive(Clone, PartialEq, Eq)]
pub struct Creds {
    pub username: String,
    pub secret: String,
}

impl std::fmt::Debug for Creds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Creds({}, <redacted>)", self.username)
    }
}

/// What genpolicy pulls a Triton registry image with: a credential bound to that registry, if
/// any, and the caller's Docker credentials for the other images, each under its config key.
#[derive(Debug)]
pub struct GenpolicyAuth<'a> {
    api: Option<Cred<'a>>,
    /// The image's spellings of the registry, when they differ from the credential's.
    aliases: Vec<String>,
    others: Vec<(String, Creds)>,
    /// The Triton registry of the image, when no credential for it was found.
    missing: Option<String>,
}

/// A credential that the caller passed, or one bound here from the Docker config.
#[derive(Debug)]
enum Cred<'a> {
    Borrowed(&'a ApiCredential),
    Owned(ApiCredential),
}

impl std::ops::Deref for Cred<'_> {
    type Target = ApiCredential;
    fn deref(&self) -> &ApiCredential {
        match self {
            Cred::Borrowed(c) => c,
            Cred::Owned(c) => c,
        }
    }
}

impl<'a> GenpolicyAuth<'a> {
    /// `api` alone, with no other credential.
    #[cfg(test)]
    pub(super) fn only(api: &'a ApiCredential) -> Self {
        let (api, others) = (Some(Cred::Borrowed(api)), Vec::new());
        Self {
            api,
            aliases: Vec::new(),
            others,
            missing: None,
        }
    }

    /// The Docker config that genpolicy reads from a private folder.
    pub(super) fn docker_config(&self) -> anyhow::Result<Vec<u8>> {
        let own = self.api.as_deref().map(|a| (a, self.aliases.as_slice()));
        super::apicred::auth_file(own, &self.others)
    }

    /// What to tell the user when genpolicy fails without a credential for the image.
    pub(super) fn hint(&self) -> Option<String> {
        let r = self.missing.as_deref()?;
        Some(format!(
            "no credential for {r} was found, so genpolicy pulled it anonymously; if the \
             registry refused the pull, run triton registry login"
        ))
    }
}

/// How one registry session sends its requests.
pub(super) enum Access<'a> {
    /// The shared client, with the answer to a challenge when there was one.
    Shared(Option<String>),
    /// The client of the API credential: Basic, or the bearer token that the credential got.
    Api(&'a ApiCredential, Option<String>),
    /// A Docker credential for a Triton registry, bound to that registry's origin like `Api`.
    Bound(ApiCredential, Option<String>),
}

/// Whether a redirect leaves HTTPS. Such a hop could carry a credential in the clear.
fn downgrades(from: &reqwest::Url, to: &reqwest::Url) -> bool {
    from.scheme() == "https" && to.scheme() != "https"
}

/// Follows at most ten redirects, and none that leaves HTTPS.
fn redirects() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        let from = attempt.previous().last();
        if from.is_some_and(|from| downgrades(from, attempt.url())) {
            attempt.error("the registry redirects from HTTPS to plain HTTP")
        } else if attempt.previous().len() > 10 {
            attempt.error("too many redirects")
        } else {
            attempt.follow()
        }
    })
}

/// Whether two URLs have the same scheme, host and port.
pub(super) fn same_origin(a: &reqwest::Url, b: &reqwest::Url) -> bool {
    (a.scheme(), a.host_str(), a.port_or_known_default())
        == (b.scheme(), b.host_str(), b.port_or_known_default())
}

type CredsFuture = Pin<Box<dyn Future<Output = anyhow::Result<Option<Creds>>> + Send>>;

/// Finds registry credentials. The default reads the Docker config and its credential helpers.
pub type CredsLookup = Box<dyn Fn(&str) -> CredsFuture + Send + Sync>;

pub struct Resolver {
    pub(super) http: reqwest::Client,
    pub(super) creds: CredsLookup,
    /// The origin of the Triton registry, whose Docker credentials stay inside it.
    triton: reqwest::Url,
}

pub(super) struct FetchedManifest {
    pub digest: Digest,
    pub media_type: Option<String>,
    pub bytes: Vec<u8>,
}

impl Resolver {
    pub fn new() -> anyhow::Result<Self> {
        Self::with_creds(Box::new(|host: &str| {
            let host = host.to_owned();
            Box::pin(async move { docker_creds(&host).await })
        }))
    }

    pub fn with_creds(creds: CredsLookup) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(concat!("triton/", env!("CARGO_PKG_VERSION")))
            .timeout(std::time::Duration::from_secs(60))
            .connect_timeout(std::time::Duration::from_secs(30))
            .redirect(redirects())
            .build()?;
        let triton = reqwest::Url::parse(&format!("https://{DEFAULT_REGISTRY}"))?;
        Ok(Self {
            http,
            creds,
            triton,
        })
    }

    /// Points the Triton registry at a test server.
    #[cfg(test)]
    pub(super) fn set_triton(&mut self, origin: &str) {
        self.triton = reqwest::Url::parse(origin).unwrap();
    }

    /// A Docker credential bound to the Triton registry. Only tests use a plain HTTP origin.
    fn bind_triton(&self, c: &Creds) -> anyhow::Result<ApiCredential> {
        #[cfg(test)]
        if self.triton.scheme() == "http" {
            return Ok(ApiCredential::at(
                self.triton.as_str(),
                &c.username,
                &c.secret,
            ));
        }
        ApiCredential::for_origin(&self.triton, &c.username, &c.secret)
    }

    /// Whether `r` names the Triton registry, in any spelling [`same_host`] accepts.
    pub(super) fn is_triton(&self, r: &Reference) -> bool {
        super::apicred::authority(&self.triton).is_some_and(|t| same_host(&r.registry, &t))
    }

    /// Returns the image pinned by digest. A reference that already has a digest is kept.
    /// `api` serves its own registry when Docker has no credential for it.
    pub async fn resolve(
        &self,
        image: &str,
        api: Option<&ApiCredential>,
    ) -> anyhow::Result<(String, Digest)> {
        let r = Reference::parse(image)?;
        if let Some(d) = r.digest {
            return Ok((r.pinned(&d), d));
        }
        let manifest = self
            .fetch_manifest(&r, async |base, challenge| {
                self.access(&r, base, challenge, api, None).await
            })
            .await?;
        Ok((r.pinned(&manifest.digest), manifest.digest))
    }

    /// Downloads one manifest and checks the response hash against every known digest.
    pub(super) async fn fetch_manifest<'a>(
        &self,
        r: &Reference,
        authorize: impl AsyncFnOnce(&reqwest::Url, &str) -> anyhow::Result<Access<'a>>,
    ) -> anyhow::Result<FetchedManifest> {
        let selector = r.digest.map(|d| d.to_string());
        let selector = selector.as_deref().or(r.tag.as_deref()).unwrap_or("latest");
        let base = reqwest::Url::parse(&r.base_url())?;
        let url = base.join(&format!("/v2/{}/manifests/{selector}", r.repository))?;
        let mut resp = self.get(&Access::Shared(None), &url).await?;
        if resp.status() == StatusCode::UNAUTHORIZED {
            let challenge = challenge_of(&resp);
            let access = authorize(&base, &challenge).await?;
            resp = self.get(&access, &url).await?;
        }
        let status = resp.status();
        if !status.is_success() {
            bail!("registry answered {status} for the manifest at {url}");
        }
        let header = resp
            .headers()
            .get("docker-content-digest")
            .map(|v| v.to_str().map(str::to_owned))
            .transpose()
            .context("invalid registry digest header")?;
        let media_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(|value| value.trim().to_owned());
        let bytes = read_bounded_as(resp, MAX_MANIFEST, "manifest").await?;
        let digest = Digest::of(&bytes);
        if let Some(h) = header
            && h.parse::<Digest>().ok() != Some(digest)
        {
            bail!("registry digest header does not match the manifest at {url}");
        }
        ensure!(
            r.digest.is_none_or(|expected| expected == digest),
            "manifest digest {digest} does not match the pinned reference at {url}"
        );
        Ok(FetchedManifest {
            digest,
            media_type,
            bytes,
        })
    }

    /// Downloads the blob `digest` of `r`, at most `max` bytes, and checks its hash.
    pub(super) async fn fetch_blob<'a>(
        &self,
        r: &Reference,
        digest: &Digest,
        max: usize,
        authorize: impl AsyncFnOnce(&reqwest::Url, &str) -> anyhow::Result<Access<'a>>,
    ) -> anyhow::Result<Vec<u8>> {
        let base = reqwest::Url::parse(&r.base_url())?;
        let url = base.join(&format!("/v2/{}/blobs/{digest}", r.repository))?;
        let send = async |access: &Access<'_>| {
            let req = self.request(access, reqwest::Method::GET, url.clone())?;
            req.send().await.with_context(|| format!("GET {url}"))
        };
        let mut resp = send(&Access::Shared(None)).await?;
        if resp.status() == StatusCode::UNAUTHORIZED {
            let challenge = challenge_of(&resp);
            resp = send(&authorize(&base, &challenge).await?).await?;
        }
        let status = resp.status();
        if !status.is_success() {
            bail!("registry answered {status} for the blob at {url}");
        }
        let bytes = read_bounded_as(resp, max, "blob").await?;
        ensure!(
            Digest::of(&bytes) == *digest,
            "blob digest does not match {digest} at {url}"
        );
        Ok(bytes)
    }

    async fn get(
        &self,
        access: &Access<'_>,
        url: &reqwest::Url,
    ) -> anyhow::Result<reqwest::Response> {
        let req = self.request(access, reqwest::Method::GET, url.clone())?;
        let sent = req.header(ACCEPT, MANIFEST_TYPES).send().await;
        sent.with_context(|| format!("GET {url}"))
    }

    /// A request of a session. The API credential sends its own requests.
    pub(super) fn request(
        &self,
        access: &Access<'_>,
        method: reqwest::Method,
        url: reqwest::Url,
    ) -> anyhow::Result<reqwest::RequestBuilder> {
        match access {
            Access::Shared(auth) => {
                let req = self.http.request(method, url);
                Ok(match auth {
                    Some(a) => req.header(AUTHORIZATION, a),
                    None => req,
                })
            }
            Access::Api(api, bearer) => api.request(method, url, bearer.as_deref()),
            Access::Bound(cred, bearer) => cred.request(method, url, bearer.as_deref()),
        }
    }

    /// Answers the 401 `challenge` of the registry at `base`. Docker's credential wins; `api`
    /// answers for its own registry when Docker has none. `scope` replaces the challenge's.
    pub(super) async fn access<'a>(
        &self,
        r: &Reference,
        base: &reqwest::Url,
        challenge: &str,
        api: Option<&'a ApiCredential>,
        scope: Option<&str>,
    ) -> anyhow::Result<Access<'a>> {
        let docker = (self.creds)(&r.registry).await?;
        let api = api.filter(|a| a.serves(r, base));
        match (docker, api) {
            (None, Some(api)) => {
                let bearer = api.answer(r, challenge, scope).await?;
                Ok(Access::Api(api, bearer))
            }
            // A Docker credential for a Triton registry stays inside that registry's origin.
            (Some(c), api) if api.is_some() || self.is_triton(r) => {
                let cred = match api {
                    Some(api) => api.with(&c.username, &c.secret)?,
                    None => self.bind_triton(&c)?,
                };
                let bearer = cred.answer(r, challenge, scope).await?;
                Ok(Access::Bound(cred, bearer))
            }
            (docker, _) => {
                let auth = self.authorize(r, base, challenge, docker.as_ref(), scope);
                Ok(Access::Shared(Some(auth.await?)))
            }
        }
    }

    /// The private config for genpolicy to pull a Triton registry `image`: `api`, else Docker's
    /// credential, bound to the registry and checked by its realm probe. `also` keep theirs.
    pub async fn for_genpolicy<'a>(
        &self,
        image: &str,
        api: Option<&'a ApiCredential>,
        also: &[&str],
    ) -> anyhow::Result<Option<GenpolicyAuth<'a>>> {
        let r = Reference::parse(image)?;
        let base = reqwest::Url::parse(&r.base_url())?;
        let api = match api.filter(|a| a.serves(&r, &base)) {
            Some(api) => Some(Cred::Borrowed(api)),
            // Other registries keep the caller's Docker config, so Docker is not asked here.
            None if !self.is_triton(&r) => return Ok(None),
            None => match (self.creds)(&r.registry).await? {
                Some(c) => Some(Cred::Owned(self.bind_triton(&c)?)),
                None => None,
            },
        };
        if let Some(api) = &api {
            api.check_realm().await?;
        }
        let aliases = match &api {
            Some(a) if r.registry != a.registry() => vec![r.registry.clone()],
            _ => Vec::new(),
        };
        let missing = api.is_none().then(|| r.registry.clone());
        // The private config replaces the caller's, so it carries the caller's credentials too.
        let mut others = Vec::new();
        for other in also {
            let other = Reference::parse(other)?;
            let other_base = reqwest::Url::parse(&other.base_url())?;
            if api.as_ref().is_some_and(|a| a.serves(&other, &other_base)) {
                continue;
            }
            match (self.creds)(&other.registry).await {
                Ok(Some(c)) => {
                    others.extend(
                        config_keys(&other.registry)
                            .into_iter()
                            .map(|k| (k, c.clone())),
                    );
                }
                Ok(None) => {}
                Err(e) => eprintln!(
                    "note: no Docker credential for {}, so genpolicy pulls from it \
                     anonymously: {e:#}",
                    other.registry
                ),
            }
        }
        Ok(Some(GenpolicyAuth {
            api,
            aliases,
            others,
            missing,
        }))
    }

    /// Answers a 401 challenge with a Docker credential, or with none, and returns the
    /// Authorization header value.
    async fn authorize(
        &self,
        r: &Reference,
        base: &reqwest::Url,
        challenge: &str,
        creds: Option<&Creds>,
        scope: Option<&str>,
    ) -> anyhow::Result<String> {
        let basic = creds.map(|c| STANDARD.encode(format!("{}:{}", c.username, c.secret)));
        let login = self.login(r);
        let (scheme, params) = parse_challenge(challenge);
        if scheme.eq_ignore_ascii_case("basic") {
            return basic
                .map(|b| format!("Basic {b}"))
                .with_context(|| format!("{} needs credentials; run {login}", r.registry));
        }
        if !scheme.eq_ignore_ascii_case("bearer") {
            bail!("{}: unsupported registry auth {challenge:?}", r.registry);
        }
        let (realm, query) = token_request(r, &params, scope)?;
        let realm_url = validate_realm(r, base, &realm)?;
        let mut req = self.http.get(realm_url).query(&query);
        if let Some(b) = &basic {
            req = req.header(AUTHORIZATION, format!("Basic {b}"));
        }
        let token = read_token(r, req, &realm).await;
        let token = token.with_context(|| format!("{} needs credentials; run {login}", r.registry));
        Ok(format!("Bearer {}", token?))
    }

    /// The command that gives this computer credentials for the registry of `r`.
    fn login(&self, r: &Reference) -> &'static str {
        match self.is_triton(r) {
            true => "triton registry login",
            false => "docker login",
        }
    }
}

/// Validates the `realm` URL from a Bearer auth challenge of the registry at `base`. Plain HTTP
/// needs a registry on HTTP, and a realm on the same host or both on loopback.
fn validate_realm(r: &Reference, base: &reqwest::Url, realm: &str) -> anyhow::Result<reqwest::Url> {
    let url = reqwest::Url::parse(realm)
        .with_context(|| format!("{}: invalid bearer realm URL {realm:?}", r.registry))?;
    let scheme_ok = match url.scheme() {
        "https" => true,
        "http" => {
            let local = |u: &reqwest::Url| u.host_str().is_some_and(is_local);
            base.scheme() == "http"
                && (url.host_str() == base.host_str() || (local(base) && local(&url)))
        }
        _ => false,
    };
    ensure!(
        scheme_ok && url.has_host(),
        "{}: bearer realm {realm:?} must use https://",
        r.registry
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "{}: bearer realm must not contain embedded credentials",
        r.registry
    );
    Ok(url)
}

/// The `WWW-Authenticate` value of a 401 answer.
pub(super) fn challenge_of(resp: &reqwest::Response) -> String {
    let value = resp.headers().get(WWW_AUTHENTICATE);
    value
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// The realm and the query of the token request that answers a bearer challenge.
pub(super) fn token_request(
    r: &Reference,
    params: &BTreeMap<String, String>,
    scope: Option<&str>,
) -> anyhow::Result<(String, Vec<(&'static str, String)>)> {
    let realm = params
        .get("realm")
        .context("bearer challenge has no realm")?;
    let scope = match scope {
        Some(s) => s.to_owned(),
        None => params
            .get("scope")
            .cloned()
            .unwrap_or_else(|| format!("repository:{}:pull", r.repository)),
    };
    let mut query = vec![("scope", scope)];
    if let Some(s) = params.get("service") {
        query.push(("service", s.clone()));
    }
    Ok((realm.clone(), query))
}

/// Sends the token request `req` to `realm` and returns the token.
pub(super) async fn read_token(
    r: &Reference,
    req: reqwest::RequestBuilder,
    realm: &str,
) -> anyhow::Result<String> {
    let resp = req.send().await.with_context(|| format!("GET {realm}"))?;
    if !resp.status().is_success() {
        bail!("{}: token request answered {}", r.registry, resp.status());
    }
    #[derive(Deserialize)]
    struct T {
        token: Option<String>,
        access_token: Option<String>,
    }
    let body = read_bounded_as(resp, MAX_TOKEN_ANSWER, "the registry token answer").await?;
    let t: T = serde_json::from_slice(&body).context("decode registry token")?;
    t.token.or(t.access_token).context("registry sent no token")
}

/// Splits `Bearer realm="...",service="..."` into the scheme and its parameters.
pub(super) fn parse_challenge(h: &str) -> (String, BTreeMap<String, String>) {
    let (scheme, rest) = h.trim().split_once(' ').unwrap_or((h.trim(), ""));
    let mut params = BTreeMap::new();
    let mut rest = rest.trim();
    while let Some((k, v)) = rest.split_once('=') {
        let k = k.trim().trim_start_matches(',').trim().to_ascii_lowercase();
        let v = v.trim_start();
        let (val, tail) = if let Some(q) = v.strip_prefix('"') {
            match q.find('"') {
                Some(end) => (&q[..end], &q[end + 1..]),
                None => (q, ""),
            }
        } else {
            match v.find(',') {
                Some(end) => (&v[..end], &v[end..]),
                None => (v, ""),
            }
        };
        params.insert(k, val.to_owned());
        rest = tail.trim_start_matches([',', ' ']);
    }
    (scheme.to_owned(), params)
}

#[derive(Default, Deserialize)]
struct DockerConfigIndex {
    #[serde(default)]
    auths: BTreeMap<String, serde::de::IgnoredAny>,
    #[serde(default, rename = "credHelpers")]
    cred_helpers: BTreeMap<String, String>,
    #[serde(default, rename = "credsStore")]
    creds_store: Option<String>,
}

fn valid_helper_name(helper: &str) -> bool {
    helper
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(crate) fn docker_config_path() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("DOCKER_CONFIG").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(d).join("config.json"));
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".docker").join("config.json"))
}

/// Keys the Docker config may use for a registry host.
fn config_keys(host: &str) -> Vec<String> {
    if matches!(
        host,
        "docker.io" | "index.docker.io" | "registry-1.docker.io"
    ) {
        return vec![
            "https://index.docker.io/v1/".into(),
            "index.docker.io".into(),
            "docker.io".into(),
        ];
    }
    vec![
        host.to_owned(),
        format!("https://{host}"),
        format!("http://{host}"),
    ]
}

/// Reads credentials for `host` from the Docker config: a credential helper or a stored auth.
async fn docker_creds(host: &str) -> anyhow::Result<Option<Creds>> {
    let Some(path) = docker_config_path() else {
        return Ok(None);
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    let host = host.to_owned();
    let display = path.display().to_string();
    tokio::task::spawn_blocking(move || {
        creds_from_json(&text, &host)
            .with_context(|| format!("read Docker credentials from {display}"))
    })
    .await?
}

/// The credential for `host`, by its exact spelling. The default registry in another spelling
/// with no entry of its own falls back to the entry `triton registry login` writes.
fn creds_from_json(text: &str, host: &str) -> anyhow::Result<Option<Creds>> {
    let cfg: DockerConfigIndex = serde_json::from_str(text)
        .map_err(|_| anyhow::anyhow!("Docker config is not valid JSON"))?;
    let listed = config_keys(host)
        .iter()
        .any(|k| cfg.cred_helpers.contains_key(k) || cfg.auths.contains_key(k));
    let target = match listed || !same_host(host, DEFAULT_REGISTRY) {
        true => host,
        false => DEFAULT_REGISTRY,
    };
    creds_exact(&cfg, text, target)
}

fn creds_exact(cfg: &DockerConfigIndex, text: &str, host: &str) -> anyhow::Result<Option<Creds>> {
    let keys = config_keys(host);
    let helper_key = keys.iter().find(|k| cfg.cred_helpers.contains_key(*k));
    if let Some(k) = helper_key {
        let helper = &cfg.cred_helpers[k];
        if helper.is_empty() {
            // An explicit empty helper opts this host out without falling back to credsStore.
            return Ok(None);
        }
        if !valid_helper_name(helper) {
            bail!("docker credential helper name {helper:?} is not valid");
        }
    }
    if let Some(store) = cfg.creds_store.as_deref()
        && !store.is_empty()
        && !valid_helper_name(store)
    {
        bail!("docker credential helper name {store:?} is not valid");
    }
    let Some(server) = helper_key.or_else(|| keys.iter().find(|k| cfg.auths.contains_key(*k)))
    else {
        return Ok(None);
    };
    // Strip an empty `credsStore` so `docker_credential` never tries to exec `docker-credential-`.
    let sanitized;
    let reader_bytes = if cfg.creds_store.as_deref() == Some("") {
        let mut val: serde_json::Value = serde_json::from_str(text)
            .map_err(|_| anyhow::anyhow!("Docker config is not valid JSON"))?;
        if let Some(obj) = val.as_object_mut() {
            obj.remove("credsStore");
        }
        sanitized = serde_json::to_vec(&val)?;
        sanitized.as_slice()
    } else {
        text.as_bytes()
    };
    match docker_credential::get_credential_from_reader(reader_bytes, server) {
        Ok(DockerCredential::UsernamePassword(username, secret)) => {
            Ok(Some(Creds { username, secret }))
        }
        Ok(DockerCredential::IdentityToken(secret)) => Ok(Some(Creds {
            username: "<token>".into(),
            secret,
        })),
        Err(
            CredentialRetrievalError::NoCredentialConfigured
            | CredentialRetrievalError::HelperFailure { .. },
        ) => Ok(None),
        Err(e) => Err(anyhow::Error::new(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue, StatusCode as S};
    use axum::response::IntoResponse;
    use axum::routing::get;

    const D: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn parses_references() {
        let r = Reference::parse("nginx").unwrap();
        assert_eq!(
            (r.registry.as_str(), r.repository.as_str(), r.tag),
            ("docker.io", "library/nginx", None)
        );
        let r = Reference::parse("ghcr.io/rpcpool/guest:v1").unwrap();
        assert_eq!(
            r.pinned(&D.parse().unwrap()),
            format!("ghcr.io/rpcpool/guest@{D}")
        );
        assert_eq!(r.tag.as_deref(), Some("v1"));
        let r = Reference::parse("localhost:5000/a/b").unwrap();
        assert_eq!((r.registry.as_str(), r.tag), ("localhost:5000", None));
        let r = Reference::parse("user/app:1").unwrap();
        assert_eq!(r.repository, "user/app");
        let r = Reference::parse(&format!("192.0.2.50:5000/acct/app:x@{D}")).unwrap();
        assert_eq!(
            r.pinned(&r.digest.unwrap()),
            format!("192.0.2.50:5000/acct/app@{D}")
        );
        let r = Reference::parse("ghcr.io/acct/app:v1..2").unwrap();
        assert_eq!(r.tag.as_deref(), Some("v1..2"));
        for bad in [
            "",
            "a b",
            "Upper/x",
            "x@sha256:12",
            "x@md5:00",
            "registry.ontriton.io/acct/../other/app:latest",
            "registry.ontriton.io/acct/./app:latest",
            "registry.ontriton.io/acct//app:latest",
            "registry.ontriton.io/acct/app:v1?foo=bar",
            "registry.ontriton.io/acct/app:v1#frag",
            "registry.ontriton.io/acct/app:..",
            "registry.ontriton.io/acct/app:",
            "user:pass@registry.ontriton.io/acct/app:v1",
            "evil.com?x=1/acct/app:v1",
            "evil.com#x/acct/app:v1",
        ] {
            assert!(Reference::parse(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn a_docker_credential_follows_the_challenge() {
        let app = axum::Router::new().route(
            "/token",
            get(|h: HeaderMap| async move {
                let auth = h.get("authorization").and_then(|v| v.to_str().ok());
                axum::Json(serde_json::json!({"token": auth.unwrap_or("none")}))
            }),
        );
        let addr = crate::test_support::serve_host(app).await;
        // A local registry may use a plain-HTTP token realm on another local port.
        let r = Reference::parse("localhost:5000/acct/app:1").unwrap();
        let challenge = format!(r#"Bearer realm="http://{addr}/token",service="reg""#);
        let (resolver, docker) = (resolver(None), up());
        let base = r.base_url().parse().unwrap();
        let auth = resolver.authorize(&r, &base, &challenge, docker.as_ref(), None);
        assert_eq!(auth.await.unwrap(), "Bearer Basic dTpw");
    }

    #[tokio::test]
    async fn non_local_registry_refuses_http_and_userinfo_bearer_realms() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let app = axum::Router::new().route(
            "/token",
            get(move || {
                let h = h.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    axum::Json(serde_json::json!({"token": "leaked"}))
                }
            }),
        );
        let addr = crate::test_support::serve_host(app).await;
        let r = Reference::parse("ghcr.io/acct/app:1").unwrap();
        let base = r.base_url().parse().unwrap();
        let (res, docker) = (resolver(None), up());
        for realm in [
            format!("http://{addr}/token"),
            format!("ftp://{addr}/token"),
            "https://user:pass@auth.example/token".to_owned(),
            "https://user@auth.example/token".to_owned(),
            "not-a-url".to_owned(),
        ] {
            let challenge = format!(r#"Bearer realm="{realm}",service="reg""#);
            assert!(
                res.authorize(&r, &base, &challenge, docker.as_ref(), None)
                    .await
                    .is_err(),
                "{realm}"
            );
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_plain_http_realm_stays_on_the_host_of_a_plain_http_registry() {
        let r = Reference::parse("registry.example/acct/app:1").unwrap();
        for (base, realm, ok) in [
            ("http://localhost:5000", "http://127.0.0.1:5001/token", true),
            ("http://localhost:5000", "http://auth.example/token", false),
            (
                "http://192.168.1.10:5000",
                "http://192.168.1.10:5001/token",
                true,
            ),
            (
                "http://192.168.1.10:5000",
                "http://auth.example/token",
                false,
            ),
            ("http://192.168.1.10:5000", "http://localhost/token", false),
            (
                "https://registry.example",
                "http://registry.example/token",
                false,
            ),
            (
                "https://registry.example",
                "https://auth.example/token",
                true,
            ),
        ] {
            let url = validate_realm(&r, &base.parse().unwrap(), realm);
            assert_eq!(url.is_ok(), ok, "{base} {realm}");
        }
    }

    fn api(host: &str) -> ApiCredential {
        ApiCredential::at(&format!("http://{host}"), "u", "p")
    }

    #[tokio::test]
    async fn the_api_credential_resolves_a_tag_when_docker_has_none() {
        let want = Digest::of(MANIFEST);
        let host = registry(Some(want.to_string())).await;
        let image = format!("{host}/acct/app:v1");
        let (_, d) = resolver(None)
            .resolve(&image, Some(&api(&host)))
            .await
            .unwrap();
        assert_eq!(d, want);
        // Docker's credential wins, also when it is the wrong one.
        let docker = resolver(Some(Creds {
            username: "docker".into(),
            secret: "d".into(),
        }));
        assert!(docker.resolve(&image, Some(&api(&host))).await.is_err());
        // The credential of another registry is never the answer.
        let other = api("127.0.0.1:1");
        assert!(resolver(None).resolve(&image, Some(&other)).await.is_err());
    }

    /// A registry whose `/v2/` answers 401 with a bearer realm: `realm`, or its own `/token`.
    /// It records every Authorization header that it sees.
    async fn challenger(
        realm: Option<&str>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = l.local_addr().unwrap().to_string();
        let realm = realm.map_or_else(|| format!("http://{host}/token"), str::to_owned);
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let s = seen.clone();
        let app = axum::Router::new().fallback(move |h: HeaderMap| {
            let (realm, s) = (realm.clone(), s.clone());
            async move {
                if let Some(a) = h.get("authorization") {
                    s.lock().unwrap().push(a.to_str().unwrap().to_owned());
                }
                let challenge = format!(r#"Bearer realm="{realm}",service="reg""#);
                (S::UNAUTHORIZED, [("www-authenticate", challenge)])
            }
        });
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (host, seen)
    }

    /// An image in the registry at `host`, pinned by digest: `resolve` asks the registry nothing.
    fn pinned(host: &str) -> String {
        format!("{host}/acct/app@sha256:{}", "a".repeat(64))
    }

    /// The `auths` of the private config that genpolicy gets.
    fn auths(auth: &GenpolicyAuth<'_>) -> serde_json::Value {
        let v: serde_json::Value = serde_json::from_slice(&auth.docker_config().unwrap()).unwrap();
        v["auths"].clone()
    }

    fn basic(user: &str, secret: &str) -> serde_json::Value {
        serde_json::json!({"auth": STANDARD.encode(format!("{user}:{secret}"))})
    }

    #[tokio::test]
    async fn genpolicy_pulls_the_triton_registry_with_a_bound_credential() {
        // (a) A minted pull credential and a Docker push credential: genpolicy gets the pull one.
        let (host, _) = challenger(None).await;
        let (pull, image) = (api(&host), pinned(&host));
        let auth = resolver(up()).for_genpolicy(&image, Some(&pull), &[]).await;
        let auth = auth.unwrap().unwrap();
        assert_eq!(
            auths(&auth),
            serde_json::json!({ host.as_str(): basic("u", "p") })
        );
        let push = resolver(Some(Creds {
            username: "acct".into(),
            secret: "push".into(),
        }));
        let auth = push.for_genpolicy(&image, Some(&pull), &[]).await;
        assert_eq!(
            auths(&auth.unwrap().unwrap()),
            serde_json::json!({ host.as_str(): basic("u", "p") })
        );
        // (c) Another registry keeps the caller's Docker config: Docker wins there.
        let got = push
            .for_genpolicy(&pinned("ghcr.io"), Some(&pull), &[])
            .await;
        assert!(got.unwrap().is_none());
        assert!(
            push.for_genpolicy(&pinned("ghcr.io"), None, &[])
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn genpolicy_binds_a_docker_credential_for_the_triton_registry() {
        // (b) No API credential: the Docker credential goes in only after the realm probe.
        let (host, _) = challenger(None).await;
        let mut docker = resolver(up());
        docker.set_triton(&format!("http://{host}"));
        let auth = docker.for_genpolicy(&pinned(&host), None, &[]).await;
        let want = serde_json::json!({ host.as_str(): basic("u", "p") });
        assert_eq!(auths(&auth.unwrap().unwrap()), want);
        // A hostile realm: refused, nothing written, and no request to the other server.
        let (elsewhere, seen) = challenger(None).await;
        let (hostile, _) = challenger(Some(&format!("http://{elsewhere}/token"))).await;
        docker.set_triton(&format!("http://{hostile}"));
        let got = docker.for_genpolicy(&pinned(&hostile), None, &[]).await;
        assert!(format!("{:#}", got.unwrap_err()).contains("outside the registry"));
        assert!(seen.lock().unwrap().is_empty());
        // Without a Docker credential genpolicy still gets a private config, with no entry for
        // the Triton registry, so it never reads the caller's config for a Triton image.
        let mut none = resolver(None);
        none.set_triton(&format!("http://{host}"));
        let hub = Resolver::with_creds(Box::new(|registry| {
            let c = (registry == "docker.io").then(|| Creds {
                username: "hub".into(),
                secret: "h".into(),
            });
            Box::pin(async move { Ok(c) })
        }));
        let mut hub = hub.unwrap();
        hub.set_triton(&format!("http://{host}"));
        for (resolver, want) in [
            (&none, serde_json::json!({})),
            (
                &hub,
                serde_json::json!({
                    "https://index.docker.io/v1/": basic("hub", "h"),
                    "index.docker.io": basic("hub", "h"),
                    "docker.io": basic("hub", "h"),
                }),
            ),
        ] {
            let got = resolver
                .for_genpolicy(&pinned(&host), None, &["busybox:1.37"])
                .await;
            let got = got.unwrap().unwrap();
            assert_eq!(auths(&got), want);
            let hint = got.hint().unwrap();
            assert!(hint.contains("if the registry refused the pull, run triton registry login"));
        }
    }

    #[tokio::test]
    async fn genpolicy_keeps_the_docker_credentials_of_its_other_images() {
        let (host, _) = challenger(None).await;
        let (api, image) = (api(&host), pinned(&host));
        // Docker has a credential for Docker Hub alone, and its lookup fails for one registry.
        let docker = Resolver::with_creds(Box::new(|registry| {
            let found = match registry {
                "docker.io" => Ok(Some(Creds {
                    username: "hub".into(),
                    secret: "h".into(),
                })),
                "broken.example" => Err(anyhow::anyhow!("the helper failed")),
                _ => Ok(None),
            };
            Box::pin(async move { found })
        }))
        .unwrap();
        let also = [
            "docker.io/rancher/mirrored-pause:3.10.2",
            "ghcr.io/a/b:1",
            "broken.example/a/b:1",
            image.as_str(),
        ];
        let auth = docker.for_genpolicy(&image, Some(&api), &also).await;
        let config: serde_json::Value =
            serde_json::from_slice(&auth.unwrap().unwrap().docker_config().unwrap()).unwrap();
        let hub = serde_json::json!({"auth": "aHViOmg="});
        let want = serde_json::json!({"auths": {
            "https://index.docker.io/v1/": hub, "index.docker.io": hub, "docker.io": hub,
            host.as_str(): {"auth": "dTpw"},
        }});
        assert_eq!(config, want);
        // No other image: the config names the registry of the credential alone.
        let auth = docker.for_genpolicy(&image, Some(&api), &[]).await;
        let config: serde_json::Value =
            serde_json::from_slice(&auth.unwrap().unwrap().docker_config().unwrap()).unwrap();
        assert_eq!(
            config,
            serde_json::json!({"auths": {host.as_str(): {"auth": "dTpw"}}})
        );
    }

    #[tokio::test]
    async fn genpolicy_gets_no_api_credential_for_a_realm_outside_the_registry() {
        for realm in [
            "https://auth.example/token",
            "http://127.0.0.1:1/token",
            "x",
        ] {
            let (host, seen) = challenger(Some(realm)).await;
            // The image is pinned by digest, so no manifest request checked the realm before.
            let api = api(&host);
            let got = resolver(None)
                .for_genpolicy(&pinned(&host), Some(&api), &[])
                .await;
            let err = got.unwrap_err().to_string();
            assert!(err.contains("outside the registry"), "{err}");
            // The probe itself carries no credential.
            assert!(seen.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn a_redirect_never_leaves_https() {
        let url = |u: &str| reqwest::Url::parse(u).unwrap();
        let https = url("https://registry.ontriton.io/v2/");
        assert!(downgrades(
            &https,
            &url("http://registry.ontriton.io:443/v2/")
        ));
        assert!(downgrades(&https, &url("http://other.example/")));
        assert!(!downgrades(&https, &url("https://blobs.example/x")));
        // A local plain-HTTP registry may redirect as before.
        let http = url("http://127.0.0.1:5000/v2/");
        assert!(!downgrades(&http, &url("http://127.0.0.1:5001/blob")));
        assert!(!downgrades(&http, &url("https://blobs.example/x")));
    }

    #[test]
    fn parses_challenges() {
        let (s, p) = parse_challenge(
            r#"Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:a/b:pull""#,
        );
        assert_eq!(s, "Bearer");
        assert_eq!(p["realm"], "https://ghcr.io/token");
        assert_eq!(p["service"], "ghcr.io");
        assert_eq!(p["scope"], "repository:a/b:pull");
        let (s, p) = parse_challenge(r#"Basic realm="x""#);
        assert_eq!((s.as_str(), p["realm"].as_str()), ("Basic", "x"));
    }

    const MANIFEST: &[u8] = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#;

    /// A registry that needs a bearer token from its own realm, and checks basic creds there.
    async fn registry(digest_header: Option<String>) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let realm = format!("http://{addr}/token");
        let app = axum::Router::new()
            .route(
                "/v2/acct/app/manifests/{tag}",
                get(move |h: HeaderMap| {
                    let realm = realm.clone();
                    let digest_header = digest_header.clone();
                    async move {
                        if h.get("authorization").map(|v| v.as_bytes()) != Some(b"Bearer t0k") {
                            let c = format!(r#"Bearer realm="{realm}",service="reg""#);
                            let mut resp = S::UNAUTHORIZED.into_response();
                            resp.headers_mut()
                                .insert("www-authenticate", HeaderValue::from_str(&c).unwrap());
                            return resp;
                        }
                        let mut resp = MANIFEST.into_response();
                        if let Some(d) = digest_header {
                            resp.headers_mut().insert(
                                "docker-content-digest",
                                HeaderValue::from_str(&d).unwrap(),
                            );
                        }
                        resp
                    }
                }),
            )
            .route(
                "/token",
                get(|h: HeaderMap, q: axum::extract::RawQuery| async move {
                    let q = q.0.unwrap_or_default();
                    assert!(q.contains("scope=repository%3Aacct%2Fapp%3Apull"), "{q}");
                    let want = format!("Basic {}", STANDARD.encode("u:p"));
                    if h.get("authorization").and_then(|v| v.to_str().ok()) != Some(&want) {
                        return S::UNAUTHORIZED.into_response();
                    }
                    axum::Json(serde_json::json!({"token": "t0k"})).into_response()
                }),
            );
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("127.0.0.1:{}", addr.port())
    }

    fn resolver(creds: Option<Creds>) -> Resolver {
        Resolver::with_creds(Box::new(move |_| {
            let c = creds.clone();
            Box::pin(async move { Ok(c) })
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn a_docker_credential_for_a_triton_registry_stays_in_its_origin() {
        let (elsewhere, seen_elsewhere) = challenger(None).await;
        let realm = format!("http://{elsewhere}/token");
        let (host, seen) = challenger(Some(&realm)).await;
        let (image, bound) = (format!("{host}/acct/app:v1"), api(&host));
        // With the API credential for the registry, Docker's credential is bound to it.
        let err = resolver(up()).resolve(&image, Some(&bound)).await;
        assert!(format!("{:#}", err.unwrap_err()).contains("outside the registry"));
        let err = resolver(up())
            .for_genpolicy(&pinned(&host), Some(&bound), &[])
            .await;
        assert!(format!("{:#}", err.unwrap_err()).contains("outside the registry"));
        // Without it, the default Triton registry is bound by name.
        let r = Reference::parse("registry.ontriton.io/acct/app:1").unwrap();
        let base = reqwest::Url::parse(&r.base_url()).unwrap();
        let challenge = format!(r#"Bearer realm="{realm}",service="reg""#);
        let got = resolver(up())
            .access(&r, &base, &challenge, None, None)
            .await;
        assert!(format!("{:#}", got.err().unwrap()).contains("outside the registry"));
        // Every spelling of the Triton registry is bound, with and without the API credential.
        let triton = ApiCredential::new(DEFAULT_REGISTRY, "u", "p").unwrap();
        for image in [
            "Registry.OnTriton.io/acct/app:1",
            "registry.ontriton.io:443/acct/app:1",
        ] {
            let r = Reference::parse(image).unwrap();
            let base = reqwest::Url::parse(&r.base_url()).unwrap();
            for api in [None, Some(&triton)] {
                let got = resolver(up())
                    .access(&r, &base, &challenge, api, None)
                    .await;
                let err = format!("{:#}", got.err().unwrap());
                assert!(err.contains("outside the registry"), "{image}: {err}");
            }
        }
        // A registry the API names is bound in every spelling too.
        let named = ApiCredential::new("registry.example", "u", "p").unwrap();
        for image in [
            "REGISTRY.example/acct/app:1",
            "registry.example:443/acct/app:1",
        ] {
            let r = Reference::parse(image).unwrap();
            let base = reqwest::Url::parse(&r.base_url()).unwrap();
            let docker = resolver(up());
            let got = docker
                .access(&r, &base, &challenge, Some(&named), None)
                .await;
            let err = format!("{:#}", got.err().unwrap());
            assert!(err.contains("outside the registry"), "{image}: {err}");
        }
        // Another port is another registry.
        let r = Reference::parse("registry.ontriton.io:444/acct/app:1").unwrap();
        let base = reqwest::Url::parse(&r.base_url()).unwrap();
        assert!(!triton.serves(&r, &base));
        assert!(seen_elsewhere.lock().unwrap().is_empty());
        assert!(seen.lock().unwrap().is_empty());
    }

    fn up() -> Option<Creds> {
        Some(Creds {
            username: "u".into(),
            secret: "p".into(),
        })
    }

    #[tokio::test]
    async fn resolves_a_tag_through_bearer_auth() {
        let want = Digest::of(MANIFEST);
        let host = registry(Some(want.to_string())).await;
        let (pinned, d) = resolver(up())
            .resolve(&format!("{host}/acct/app:v1"), None)
            .await
            .unwrap();
        assert_eq!(d, want);
        assert_eq!(pinned, format!("{host}/acct/app@{want}"));
    }

    #[tokio::test]
    async fn rejects_a_lying_digest_header() {
        let host = registry(Some(D.into())).await;
        let err = resolver(up())
            .resolve(&format!("{host}/acct/app:v1"), None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    #[tokio::test]
    async fn fails_without_credentials_with_the_right_login_command() {
        let host = registry(None).await;
        for (is_triton, want, absent) in [
            (false, "docker login", "triton registry login"),
            (true, "run triton registry login", "docker login"),
        ] {
            let mut r = resolver(None);
            if is_triton {
                r.set_triton(&format!("http://{host}"));
            }
            let err = r
                .resolve(&format!("{host}/acct/app"), None)
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains(want) && !err.contains(absent), "{err}");
        }
    }

    #[tokio::test]
    async fn pinned_reference_needs_no_registry() {
        let (pinned, _) = resolver(None)
            .resolve(&format!("127.0.0.1:1/acct/app@{D}"), None)
            .await
            .unwrap();
        assert_eq!(pinned, format!("127.0.0.1:1/acct/app@{D}"));
    }

    #[test]
    fn the_lookup_falls_back_to_the_canonical_host() {
        let cfg = serde_json::json!({"auths": {
            "registry.ontriton.io": {"auth": STANDARD.encode("u:p")},
            "Other.Example": {"auth": STANDARD.encode("x:y")},
        }})
        .to_string();
        for host in [
            "registry.ontriton.io",
            "Registry.OnTriton.io",
            "registry.ontriton.io:443",
            "REGISTRY.ONTRITON.IO:443",
        ] {
            assert_eq!(creds_from_json(&cfg, host).unwrap(), up(), "{host}");
        }
        assert_eq!(
            creds_from_json(&cfg, "registry.ontriton.io:444").unwrap(),
            None
        );
        assert_eq!(creds_from_json(&cfg, "quay.io").unwrap(), None);
        // An entry for the exact spelling wins over the canonical one.
        let x = Some(Creds {
            username: "x".into(),
            secret: "y".into(),
        });
        assert_eq!(creds_from_json(&cfg, "Other.Example").unwrap(), x);
        assert_eq!(creds_from_json(&cfg, "other.example").unwrap(), None);
        // Only the default registry falls back: another host keeps its exact spelling.
        let cfg = serde_json::json!({"auths": {
            "other.example": {"auth": STANDARD.encode("x:y")},
        }})
        .to_string();
        for host in ["other.example:443", "Other.Example", "OTHER.EXAMPLE:443"] {
            assert_eq!(creds_from_json(&cfg, host).unwrap(), None, "{host}");
        }
    }

    #[test]
    fn only_loopback_hosts_use_plain_http() {
        let scheme = |host: &str| {
            let r = Reference::parse(&format!("{host}/acct/app:v1")).unwrap();
            let url = r.url(false);
            url.split_once("://").unwrap().0.to_owned()
        };
        for host in [
            "localhost",
            "LocalHost:5000",
            "127.0.0.1:5000",
            "127.0.0.10",
            "127.255.255.254:5000",
            "[::1]:5000",
            "[::1]",
        ] {
            assert_eq!(scheme(host), "http", "{host}");
        }
        for host in [
            "localhost.example.com",
            "127.0.0.1.example.com",
            "localhostx:5000",
            "128.0.0.1",
            "127.1",
        ] {
            assert_eq!(scheme(host), "https", "{host}");
        }
        for bad_host in ["127.0.0.256", "localhost:5000x", "[::1]x"] {
            assert!(!is_local(bad_host), "{bad_host}");
            assert!(Reference::parse(&format!("{bad_host}/acct/app:v1")).is_err());
        }
    }

    #[tokio::test]
    async fn a_triton_credential_never_goes_over_plain_http() {
        // `push --plain-http` to the default registry: the bound credential refuses HTTP URLs.
        let r = Reference::parse("registry.ontriton.io/acct/app:v1").unwrap();
        let base = reqwest::Url::parse(&r.url(true)).unwrap();
        assert_eq!(base.scheme(), "http");
        let res = resolver(up());
        let access = res.access(&r, &base, "Basic realm=\"r\"", None, None).await;
        let access = access.unwrap();
        assert!(matches!(access, Access::Bound(..)));
        let url = base.join("/v2/acct/app/manifests/v1").unwrap();
        assert!(res.request(&access, reqwest::Method::GET, url).is_err());
        let bearer = r#"Bearer realm="http://registry.ontriton.io/token",service="r""#;
        assert!(res.access(&r, &base, bearer, None, None).await.is_err());
    }

    #[test]
    fn a_loopback_host_keeps_its_exact_spelling() {
        // `localhost` is plain HTTP on port 80; `localhost:443` is another origin.
        let cfg = serde_json::json!({"auths": {
            "localhost": {"auth": STANDARD.encode("u:p")},
            "127.0.0.1": {"auth": STANDARD.encode("u:p")},
        }})
        .to_string();
        for host in [
            "localhost:443",
            "LOCALHOST:443",
            "Localhost",
            "127.0.0.1:443",
        ] {
            assert_eq!(creds_from_json(&cfg, host).unwrap(), None, "{host}");
        }
        assert_eq!(creds_from_json(&cfg, "localhost").unwrap(), up());
    }

    #[test]
    fn empty_cred_helper_opts_out_and_empty_creds_store_is_ignored() {
        // Explicit empty credHelpers entry opts out without calling credsStore.
        let opt_out = serde_json::json!({
            "credHelpers": { "other.example": "" },
            "credsStore": "nonexistent-helper-should-not-run",
            "auths": { "other.example": { "auth": STANDARD.encode("u:p") } }
        })
        .to_string();
        assert_eq!(creds_from_json(&opt_out, "other.example").unwrap(), None);

        // Empty credsStore is stripped so `docker-credential-` is never executed, while auths work.
        let empty_store = serde_json::json!({
            "credsStore": "",
            "auths": {
                "other.example": { "auth": STANDARD.encode("u:p") },
                "empty.example": {}
            }
        })
        .to_string();
        assert_eq!(
            creds_from_json(&empty_store, "other.example").unwrap(),
            up()
        );
        assert_eq!(
            creds_from_json(&empty_store, "empty.example").unwrap(),
            None
        );
    }
}
