//! Resolves an image reference to a sha256 manifest digest with the registry v2 API.
//! It authenticates anonymously or with credentials from the Docker config.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;

use anyhow::{Context as _, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::StatusCode;
use reqwest::header::{ACCEPT, WWW_AUTHENTICATE};
use serde::Deserialize;
use tokio::io::AsyncWriteExt as _;
use triton_machine_image::Digest;

const MANIFEST_TYPES: &str = "application/vnd.oci.image.index.v1+json, \
application/vnd.docker.distribution.manifest.list.v2+json, \
application/vnd.oci.image.manifest.v1+json, \
application/vnd.docker.distribution.manifest.v2+json";

/// Manifests are small. This bounds what a hostile registry can make us read.
pub(super) const MAX_MANIFEST: usize = 4 * 1024 * 1024;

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
        let valid = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-/".contains(&c);
        if repository.is_empty() || !repository.bytes().all(valid) {
            bail!("image repository {repository:?} is not a valid name");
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
        let local = host.starts_with("localhost") || host.starts_with("127.0.0.1");
        let scheme = if local || plain_http { "http" } else { "https" };
        format!("{scheme}://{host}")
    }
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

/// A credential from the Triton API for one registry host. It applies when Docker has none.
#[derive(Debug, Clone)]
pub struct Fallback {
    pub registry: String,
    pub creds: Creds,
}

/// The credential that answers a challenge, and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Picked {
    Docker(Creds),
    Api(Creds),
}

impl Picked {
    pub(super) fn creds(&self) -> &Creds {
        match self {
            Self::Docker(c) | Self::Api(c) => c,
        }
    }
}

/// Docker's credential wins. The fallback goes only to its own registry, and only over HTTPS.
fn pick_creds(r: &Reference, docker: Option<Creds>, fallback: Option<&Fallback>) -> Option<Picked> {
    docker.map(Picked::Docker).or_else(|| {
        fallback
            .filter(|f| f.applies(r))
            .map(|f| Picked::Api(f.creds.clone()))
    })
}

impl Fallback {
    /// Whether `r` is in the registry of this credential and is reached over HTTPS.
    fn applies(&self, r: &Reference) -> bool {
        self.registry == r.registry && r.base_url().starts_with("https://")
    }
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
fn same_origin(a: &reqwest::Url, b: &reqwest::Url) -> bool {
    (a.scheme(), a.host_str(), a.port_or_known_default())
        == (b.scheme(), b.host_str(), b.port_or_known_default())
}

type CredsFuture = Pin<Box<dyn Future<Output = anyhow::Result<Option<Creds>>> + Send>>;

/// Finds registry credentials. The default reads the Docker config and its credential helpers.
pub type CredsLookup = Box<dyn Fn(&str) -> CredsFuture + Send + Sync>;

pub struct Resolver {
    pub(super) http: reqwest::Client,
    pub(super) creds: CredsLookup,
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
            .redirect(redirects())
            .build()?;
        Ok(Self { http, creds })
    }

    /// Returns the image pinned by digest. A reference that already has a digest is kept.
    /// `fallback` is a credential for its own registry, for when Docker has none.
    pub async fn resolve(
        &self,
        image: &str,
        fallback: Option<&Fallback>,
    ) -> anyhow::Result<(String, Digest)> {
        let r = Reference::parse(image)?;
        if let Some(d) = r.digest {
            return Ok((r.pinned(&d), d));
        }
        let tag = r.tag.as_deref().unwrap_or("latest");
        let url = format!("{}/v2/{}/manifests/{tag}", r.base_url(), r.repository);
        let mut resp = self.get(&url, None).await?;
        if resp.status() == StatusCode::UNAUTHORIZED {
            let challenge = resp
                .headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            let picked = pick_creds(&r, (self.creds)(&r.registry).await?, fallback);
            let base = reqwest::Url::parse(&r.base_url())?;
            let api = matches!(picked, Some(Picked::Api(_))).then_some(&base);
            let creds = picked.as_ref().map(Picked::creds);
            let auth = self.authorize(&r, &challenge, creds, api, None).await?;
            resp = self.get(&url, Some(&auth)).await?;
        }
        let status = resp.status();
        if !status.is_success() {
            bail!("{image}: registry answered {status} for the manifest");
        }
        let header = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = read_capped(resp).await?;
        // The digest is the hash of the bytes we got; the header must agree.
        let digest = Digest::of(&body);
        if let Some(h) = header
            && h.parse::<Digest>().ok() != Some(digest)
        {
            bail!("{image}: registry digest header {h} does not match the manifest");
        }
        Ok((r.pinned(&digest), digest))
    }

    async fn get(&self, url: &str, auth: Option<&str>) -> anyhow::Result<reqwest::Response> {
        let mut req = self.http.get(url).header(ACCEPT, MANIFEST_TYPES);
        if let Some(a) = auth {
            req = req.header(reqwest::header::AUTHORIZATION, a);
        }
        req.send().await.with_context(|| format!("GET {url}"))
    }

    /// The fallback when it is the credential that pulls `image`: Docker has none for it and
    /// the registry asks for tokens inside its own origin.
    pub async fn api_creds(
        &self,
        image: &str,
        fallback: Option<&Fallback>,
    ) -> anyhow::Result<Option<Fallback>> {
        let r = Reference::parse(image)?;
        self.api_creds_at(&r, &r.base_url(), fallback).await
    }

    /// `api_creds` for the registry API at `base`. Docker is asked only when the fallback
    /// applies to `r`.
    async fn api_creds_at(
        &self,
        r: &Reference,
        base: &str,
        fallback: Option<&Fallback>,
    ) -> anyhow::Result<Option<Fallback>> {
        let Some(fallback) = fallback.filter(|f| f.applies(r)) else {
            return Ok(None);
        };
        if (self.creds)(&r.registry).await?.is_some() {
            return Ok(None);
        }
        self.check_realm(r, base).await?;
        Ok(Some(fallback.clone()))
    }

    /// Asks the registry at `base` for its challenge, without credentials, and refuses a
    /// bearer realm outside the registry: another program is about to send the credential.
    async fn check_realm(&self, r: &Reference, base: &str) -> anyhow::Result<()> {
        let url = format!("{base}/v2/");
        let resp = self.http.get(&url).send().await;
        let resp = resp.with_context(|| format!("GET {url}"))?;
        if resp.status() != StatusCode::UNAUTHORIZED {
            return Ok(());
        }
        let challenge = resp.headers().get(WWW_AUTHENTICATE);
        let challenge = challenge.and_then(|v| v.to_str().ok()).unwrap_or_default();
        let (scheme, params) = parse_challenge(challenge);
        if !scheme.eq_ignore_ascii_case("bearer") {
            return Ok(());
        }
        let realm = params
            .get("realm")
            .context("bearer challenge has no realm")?;
        let origin = reqwest::Url::parse(base)?;
        ensure!(
            reqwest::Url::parse(realm).is_ok_and(|u| same_origin(&u, &origin)),
            "{} asks for a token at {realm}, outside the registry: the Triton credential is \
             not sent there. Run docker login for {}",
            r.registry,
            r.registry
        );
        Ok(())
    }

    /// Answers a 401 challenge and returns the Authorization header value. `scope` replaces the
    /// challenge's scope. `api_origin` is the registry URL when `creds` came from the Triton API.
    pub(super) async fn authorize(
        &self,
        r: &Reference,
        challenge: &str,
        creds: Option<&Creds>,
        api_origin: Option<&reqwest::Url>,
        scope: Option<&str>,
    ) -> anyhow::Result<String> {
        let basic = creds.map(|c| STANDARD.encode(format!("{}:{}", c.username, c.secret)));
        let (scheme, params) = parse_challenge(challenge);
        if scheme.eq_ignore_ascii_case("basic") {
            return basic
                .map(|b| format!("Basic {b}"))
                .with_context(|| format!("{} needs credentials; run docker login", r.registry));
        }
        if !scheme.eq_ignore_ascii_case("bearer") {
            bail!("{}: unsupported registry auth {challenge:?}", r.registry);
        }
        let realm = params
            .get("realm")
            .context("bearer challenge has no realm")?;
        // A Triton API credential never leaves the origin of its registry.
        if let (Some(origin), Some(_)) = (api_origin, &basic) {
            let inside = reqwest::Url::parse(realm).is_ok_and(|u| same_origin(&u, origin));
            ensure!(
                inside,
                "{} asks for a token at {realm}, outside the registry: the Triton credential \
                 is not sent there. Run docker login for {}",
                r.registry,
                r.registry
            );
        }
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
        let mut req = self.http.get(realm).query(&query);
        if let Some(b) = &basic {
            req = req.header(reqwest::header::AUTHORIZATION, format!("Basic {b}"));
        }
        let resp = req.send().await.with_context(|| format!("GET {realm}"))?;
        if !resp.status().is_success() {
            bail!(
                "{}: token request answered {}; check docker login",
                r.registry,
                resp.status()
            );
        }
        #[derive(Deserialize)]
        struct T {
            token: Option<String>,
            access_token: Option<String>,
        }
        let t: T = resp.json().await.context("decode registry token")?;
        let token = t
            .token
            .or(t.access_token)
            .context("registry sent no token")?;
        Ok(format!("Bearer {token}"))
    }
}

pub(super) async fn read_capped(mut resp: reqwest::Response) -> anyhow::Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("read manifest")? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_MANIFEST {
            bail!("manifest is larger than {MAX_MANIFEST} bytes");
        }
    }
    Ok(body)
}

/// Splits `Bearer realm="...",service="..."` into the scheme and its parameters.
fn parse_challenge(h: &str) -> (String, BTreeMap<String, String>) {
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
struct DockerConfig {
    #[serde(default)]
    auths: BTreeMap<String, DockerAuth>,
    #[serde(default, rename = "credHelpers")]
    cred_helpers: BTreeMap<String, String>,
    #[serde(default, rename = "credsStore")]
    creds_store: Option<String>,
}

#[derive(Default, Deserialize)]
struct DockerAuth {
    auth: Option<String>,
}

fn docker_config_path() -> Option<PathBuf> {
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
    let cfg: DockerConfig = serde_json::from_str(&text)
        .map_err(|_| anyhow::anyhow!("{} is not valid JSON", path.display()))?;
    creds_from_config(&cfg, host).await
}

async fn creds_from_config(cfg: &DockerConfig, host: &str) -> anyhow::Result<Option<Creds>> {
    let keys = config_keys(host);
    if let Some(helper) = keys.iter().find_map(|k| cfg.cred_helpers.get(k)) {
        return helper_creds(helper, &keys[0]).await;
    }
    for k in &keys {
        if let Some(a) = cfg.auths.get(k).and_then(|a| a.auth.as_deref()) {
            let raw = STANDARD
                .decode(a)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .with_context(|| format!("docker config auth for {k} is not base64"))?;
            let (u, p) = raw
                .split_once(':')
                .with_context(|| format!("docker config auth for {k} is not user:password"))?;
            return Ok(Some(Creds {
                username: u.to_owned(),
                secret: p.to_owned(),
            }));
        }
    }
    match &cfg.creds_store {
        Some(store) if keys.iter().any(|k| cfg.auths.contains_key(k)) => {
            helper_creds(store, &keys[0]).await
        }
        _ => Ok(None),
    }
}

/// Runs `docker-credential-<helper> get`. A helper with no entry for the host means anonymous.
async fn helper_creds(helper: &str, server: &str) -> anyhow::Result<Option<Creds>> {
    if !helper
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("docker credential helper name {helper:?} is not valid");
    }
    let bin = format!("docker-credential-{helper}");
    let mut child = tokio::process::Command::new(&bin)
        .arg("get")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("run {bin}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(server.as_bytes()).await?;
    }
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        return Ok(None);
    }
    #[derive(Deserialize)]
    struct H {
        #[serde(rename = "Username")]
        username: String,
        #[serde(rename = "Secret")]
        secret: String,
    }
    let h: H = serde_json::from_slice(&out.stdout)
        .map_err(|_| anyhow::anyhow!("{bin} returned malformed output"))?;
    Ok(Some(Creds {
        username: h.username,
        secret: h.secret,
    }))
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
        for bad in ["", "a b", "Upper/x", "x@sha256:12", "x@md5:00"] {
            assert!(Reference::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_api_credential_goes_only_to_its_registry_over_https() {
        let creds = |name: &str| Creds {
            username: name.into(),
            secret: "s".into(),
        };
        let fallback = Fallback {
            registry: "registry.ontriton.io".into(),
            creds: creds("api"),
        };
        let own = Reference::parse("registry.ontriton.io/acct/app:1").unwrap();
        let api = Some(Picked::Api(creds("api")));
        assert_eq!(pick_creds(&own, None, Some(&fallback)), api);
        // Docker's credential wins, and no fallback means no credential.
        let docker = pick_creds(&own, Some(creds("docker")), Some(&fallback));
        assert_eq!(docker, Some(Picked::Docker(creds("docker"))));
        assert_eq!(pick_creds(&own, None, None), None);
        // Another registry, a look-alike host and a plain HTTP registry never get it.
        for other in [
            "ghcr.io/acct/app:1",
            "registry.ontriton.io.example.org/acct/app:1",
            "acct/app:1",
        ] {
            let r = Reference::parse(other).unwrap();
            assert_eq!(pick_creds(&r, None, Some(&fallback)), None, "{other}");
        }
        let local = Fallback {
            registry: "localhost:5000".into(),
            creds: creds("api"),
        };
        let r = Reference::parse("localhost:5000/acct/app:1").unwrap();
        assert_eq!(pick_creds(&r, None, Some(&local)), None);
    }

    #[tokio::test]
    async fn an_api_credential_stays_within_the_origin_of_its_registry() {
        // The token endpoint records the Authorization header of each request.
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Option<String>>::new()));
        let record = seen.clone();
        let app = axum::Router::new().route(
            "/token",
            get(move |h: HeaderMap| async move {
                let auth = h.get("authorization").and_then(|v| v.to_str().ok());
                record.lock().unwrap().push(auth.map(str::to_owned));
                axum::Json(serde_json::json!({"token": "t"}))
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let resolver = Resolver::with_creds(Box::new(|_| Box::pin(async { Ok(None) }))).unwrap();
        let r = Reference::parse("registry.ontriton.io/acct/app:1").unwrap();
        let creds = Creds {
            username: "api".into(),
            secret: "s".into(),
        };
        let challenge = format!(r#"Bearer realm="http://{addr}/token",service="reg""#);
        let own = reqwest::Url::parse(&format!("http://{addr}")).unwrap();
        // A realm of the registry's own origin gets the credential.
        let auth = resolver.authorize(&r, &challenge, Some(&creds), Some(&own), None);
        assert_eq!(auth.await.unwrap(), "Bearer t");
        // Another host, another port and another scheme get no request at all.
        for origin in [
            "https://registry.ontriton.io",
            &format!("http://127.0.0.1:{}", addr.port().wrapping_add(1)),
            &format!("https://{addr}"),
        ] {
            let origin = reqwest::Url::parse(origin).unwrap();
            let err = resolver
                .authorize(&r, &challenge, Some(&creds), Some(&origin), None)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("outside the registry"), "{err}");
        }
        assert_eq!(seen.lock().unwrap().len(), 1);
        // A Docker credential follows the challenge, as before.
        let auth = resolver.authorize(&r, &challenge, Some(&creds), None, None);
        assert_eq!(auth.await.unwrap(), "Bearer t");
        let seen = seen.lock().unwrap();
        assert!(seen.iter().all(|a| a.as_deref() == Some("Basic YXBpOnM=")));
    }

    #[tokio::test]
    async fn the_api_credential_is_named_only_when_docker_has_none() {
        let fallback = Fallback {
            registry: "registry.ontriton.io".into(),
            creds: Creds {
                username: "api".into(),
                secret: "s".into(),
            },
        };
        let r = Reference::parse("registry.ontriton.io/acct/app:1").unwrap();
        let other = Reference::parse("ghcr.io/acct/app:1").unwrap();
        // The registry asks for tokens at its own origin.
        let (base, _) = challenger(None).await;
        let none = Resolver::with_creds(Box::new(|_| Box::pin(async { Ok(None) }))).unwrap();
        let got = none.api_creds_at(&r, &base, Some(&fallback)).await.unwrap();
        assert_eq!(got.unwrap().creds, fallback.creds);
        let docker = Resolver::with_creds(Box::new(|_| {
            Box::pin(async {
                Ok(Some(Creds {
                    username: "docker".into(),
                    secret: "d".into(),
                }))
            })
        }))
        .unwrap();
        let got = docker.api_creds_at(&r, &base, Some(&fallback)).await;
        assert!(got.unwrap().is_none());
        // Without a fallback for the image, Docker is never asked: a broken config is no error.
        let broken = Resolver::with_creds(Box::new(|_| {
            Box::pin(async { Err(anyhow::anyhow!("the Docker config does not parse")) })
        }))
        .unwrap();
        assert!(
            broken
                .api_creds_at(&r, &base, None)
                .await
                .unwrap()
                .is_none()
        );
        let got = broken.api_creds_at(&other, &base, Some(&fallback)).await;
        assert!(got.unwrap().is_none());
        let image = "registry.ontriton.io/acct/app@sha256:".to_owned() + &"a".repeat(64);
        assert!(broken.api_creds(&image, None).await.unwrap().is_none());
        assert!(
            broken
                .api_creds_at(&r, &base, Some(&fallback))
                .await
                .is_err()
        );
    }

    /// A registry whose `/v2/` answers 401 with a bearer realm: `realm`, or its own `/token`.
    /// It records every Authorization header that it sees.
    async fn challenger(
        realm: Option<&str>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let realm = realm.map_or_else(|| format!("{base}/token"), str::to_owned);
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
        (base, seen)
    }

    #[tokio::test]
    async fn genpolicy_gets_no_api_credential_for_a_realm_outside_the_registry() {
        let fallback = Fallback {
            registry: "registry.ontriton.io".into(),
            creds: Creds {
                username: "api".into(),
                secret: "s".into(),
            },
        };
        // The image is pinned by digest, so no manifest request checked the realm before.
        let image = "registry.ontriton.io/acct/app@sha256:".to_owned() + &"a".repeat(64);
        let r = Reference::parse(&image).unwrap();
        let none = Resolver::with_creds(Box::new(|_| Box::pin(async { Ok(None) }))).unwrap();
        for realm in [
            "https://auth.example/token",
            "http://127.0.0.1:1/token",
            "x",
        ] {
            let (base, seen) = challenger(Some(realm)).await;
            let err = none.api_creds_at(&r, &base, Some(&fallback)).await;
            let err = err.unwrap_err().to_string();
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
    async fn fails_without_credentials() {
        let host = registry(None).await;
        let err = resolver(None)
            .resolve(&format!("{host}/acct/app"), None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("docker login"), "{err}");
    }

    #[tokio::test]
    async fn pinned_reference_needs_no_registry() {
        let (pinned, _) = resolver(None)
            .resolve(&format!("127.0.0.1:1/acct/app@{D}"), None)
            .await
            .unwrap();
        assert_eq!(pinned, format!("127.0.0.1:1/acct/app@{D}"));
    }

    #[tokio::test]
    async fn reads_docker_config_auths() {
        let cfg: DockerConfig = serde_json::from_value(serde_json::json!({
            "auths": {"ghcr.io": {"auth": STANDARD.encode("u:p")}}
        }))
        .unwrap();
        assert_eq!(creds_from_config(&cfg, "ghcr.io").await.unwrap(), up());
        assert_eq!(creds_from_config(&cfg, "quay.io").await.unwrap(), None);
    }
}
