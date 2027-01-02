//! A client for the Triton Machines scheduler API.

use anyhow::{Context as _, bail};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::config::Token;
use super::registry::is_local;
use crate::kbs::http::read_bounded_as;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spec {
    pub image: String,
    pub vcpus: u32,
    pub memory_mb: u32,
    #[serde(default, skip_serializing_if = "no_scratch")]
    pub scratch_gib: u32,
}

fn no_scratch(size: &u32) -> bool {
    *size == 0
}

/// A machine as the API returns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Machine {
    pub id: String,
    /// The hostname, which the other machines of the account resolve.
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    pub spec: Spec,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub init_data_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init_data: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CreateRequest<'a> {
    pub id: &'a str,
    pub name: &'a str,
    #[serde(flatten)]
    pub spec: &'a Spec,
    pub init_data: &'a str,
    pub region: &'a str,
}

/// The Pod template of the scheduler, and what goes in the place of each `${NAME}` in it.
#[derive(Debug, Clone, Deserialize)]
pub struct PodTemplate {
    pub ssh_authorized_keys: Option<String>,
    pub template: String,
    pub placeholders: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct Account {
    owner: String,
    #[serde(default)]
    regions: Vec<String>,
}

/// A registry token from the scheduler. The registry reads `token` as the Basic auth password.
#[derive(Serialize, Deserialize)]
pub struct RegistryToken {
    pub registry: String,
    pub username: String,
    pub token: String,
    /// RFC 3339 UTC.
    #[serde(default)]
    pub expires_at: String,
    /// `<registry>/<account>/`: the repositories the token reaches.
    #[serde(default)]
    pub repository_prefix: String,
}

/// What a registry token allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum RegistryScope {
    Push,
    Pull,
}

/// A short-lived ticket that lets the KBS accept writes to the caller's resources.
#[derive(Deserialize)]
pub struct KbsTicket {
    pub ticket: String,
    pub expires_at: i64,
}

impl std::fmt::Debug for KbsTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KbsTicket(<redacted>, expires_at {})", self.expires_at)
    }
}

/// The longest pull token the API issues: 12 hours.
pub const MAX_PULL_TTL_SECONDS: u64 = 12 * 3600;
/// The longest push token the API issues: 12 hours.
pub const MAX_PUSH_TTL_SECONDS: u64 = 12 * 3600;

/// The largest answer the client reads. A machine record carries up to 240 KiB of init-data.
const MAX_ANSWER: usize = 32 * 1024 * 1024;

/// The header the API gateway authenticates. The scheduler takes the owner from the token.
const TOKEN_HEADER: &str = "x-token";

#[derive(Clone)]
pub struct Client {
    base: String,
    region: Option<String>,
    token: Token,
    http: reqwest::Client,
}

impl Client {
    pub fn new(base: &str, token: Token) -> anyhow::Result<Self> {
        let base = base.trim_end_matches('/');
        let url = reqwest::Url::parse(base).with_context(|| format!("the API URL {base:?}"))?;
        // Every request carries the token, so plain HTTP serves a loopback host only.
        let https = url.scheme() == "https";
        let local = super::apicred::authority(&url).is_some_and(|host| is_local(&host));
        if !https && !(url.scheme() == "http" && local) {
            bail!(
                "the API URL {base:?} must be https://, because the API token is sent to it; \
                 plain http:// serves a loopback host only"
            );
        }
        let origin = url.origin();
        // Every request carries the token, so a redirect never leaves the origin of the API.
        let inside = reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.url().origin() != origin {
                attempt.error("the API redirects to another origin")
            } else if attempt.previous().len() > 10 {
                attempt.error("too many redirects")
            } else {
                attempt.follow()
            }
        });
        let http = reqwest::Client::builder()
            .user_agent(concat!("triton/", env!("CARGO_PKG_VERSION")))
            .timeout(std::time::Duration::from_secs(60))
            .connect_timeout(std::time::Duration::from_secs(30))
            .https_only(https)
            .redirect(inside)
            .build()?;
        Ok(Self {
            base: base.to_owned(),
            region: None,
            token,
            http,
        })
    }

    /// Limits the machine calls to one region. `None` covers all regions.
    pub fn with_region(self, region: Option<String>) -> Self {
        Self { region, ..self }
    }

    pub fn region(&self) -> Option<&str> {
        self.region.as_deref()
    }

    /// The owner account ID that the scheduler resolves from the token.
    pub async fn account(&self) -> anyhow::Result<String> {
        Ok(self.read_account().await?.owner)
    }

    /// The chosen region, for a new machine. Nothing else picks one, so none is an error.
    pub async fn create_region(&self) -> anyhow::Result<&str> {
        let account = self.read_account().await;
        let Some(region) = self.region() else {
            let available = match account {
                Ok(a) if !a.regions.is_empty() => {
                    format!("; available regions: {}", a.regions.join(", "))
                }
                _ => String::new(),
            };
            bail!(
                "no region: use --region, set TRITON_REGION or put region = \"...\" in the triton \
                 config file{available}"
            );
        };
        let regions = account.context("look up the regions")?.regions;
        if regions.is_empty() {
            bail!("the API returned no regions, so region {region} is not available");
        }
        if !regions.iter().any(|r| r == region) {
            bail!(
                "the API has no region {region}; available regions: {}",
                regions.join(", ")
            );
        }
        Ok(region)
    }

    async fn read_account(&self) -> anyhow::Result<Account> {
        let a: Account = self.must(Method::GET, "/v1/account", None::<&()>).await?;
        if !valid_account(&a.owner) {
            bail!("the scheduler answered an invalid account ID {:?}", a.owner);
        }
        Ok(a)
    }

    /// A push token for the caller's repositories in the machine registry.
    pub async fn registry_push_token(&self) -> anyhow::Result<RegistryToken> {
        self.registry_token(RegistryScope::Push, None).await
    }

    /// A registry token for the caller's repositories. The API picks the TTL when it is `None`.
    pub async fn registry_token(
        &self,
        scope: RegistryScope,
        ttl_seconds: Option<u64>,
    ) -> anyhow::Result<RegistryToken> {
        let mut body = serde_json::json!({ "scope": scope });
        if let Some(ttl) = ttl_seconds {
            body["ttl_seconds"] = ttl.into();
        }
        self.must(Method::POST, "/v1/registry/token", Some(&body))
            .await
    }

    /// A pull-only token for the caller's repositories, valid for `ttl_seconds`.
    pub async fn registry_pull_token(&self, ttl_seconds: u64) -> anyhow::Result<RegistryToken> {
        self.registry_token(RegistryScope::Pull, Some(ttl_seconds))
            .await
    }

    /// A KBS write ticket for the caller's account and the KBS of `series`. It is valid for
    /// five minutes, and its audience is the host name of that series.
    pub async fn kbs_ticket(&self, series: &str) -> anyhow::Result<KbsTicket> {
        let body = serde_json::json!({ "series": series });
        let t: KbsTicket = self
            .must(Method::POST, "/v1/kbs/ticket", Some(&body))
            .await?;
        if t.ticket.is_empty() || !t.ticket.bytes().all(|b| b.is_ascii_graphic()) {
            bail!("the API answered an invalid KBS write ticket");
        }
        Ok(t)
    }

    fn token_header(&self) -> anyhow::Result<reqwest::header::HeaderValue> {
        let mut value = reqwest::header::HeaderValue::from_str(self.token.expose())
            .context("token is not a valid header value")?;
        value.set_sensitive(true);
        Ok(value)
    }

    pub(super) fn endpoint(&self) -> &str {
        &self.base
    }

    pub(super) fn ssh_request(
        &self,
        id: &str,
        region: Option<&str>,
    ) -> anyhow::Result<tokio_tungstenite::tungstenite::handshake::client::Request> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

        let mut url = reqwest::Url::parse(&format!(
            "{}{}",
            self.base,
            machine_path(id, "/ssh", region)?
        ))?;
        let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
        url.set_scheme(scheme)
            .map_err(|_| anyhow::anyhow!("invalid SSH endpoint"))?;
        let mut request = url.as_str().into_client_request()?;
        request
            .headers_mut()
            .insert(TOKEN_HEADER, self.token_header()?);
        Ok(request)
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> anyhow::Result<Option<T>> {
        let url = format!("{}{path}", self.base);
        let mut req = self
            .http
            .request(method.clone(), &url)
            .header(TOKEN_HEADER, self.token_header()?);
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("{method} {url}"))?;
        let status = resp.status();
        if status == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        let bytes = read_bounded_as(resp, MAX_ANSWER, "the API answer")
            .await
            .with_context(|| format!("{method} {path}"))?;
        if !status.is_success() {
            #[derive(Deserialize)]
            struct Coded {
                code: String,
                #[serde(default)]
                id_reusable: bool,
            }
            let coded = serde_json::from_slice::<Coded>(&bytes).ok();
            return Err(Refused {
                message: format!("{method} {path}: {}", api_error(status, &bytes)),
                id_reusable: coded.as_ref().is_some_and(|c| c.id_reusable),
                code: coded.map(|c| c.code),
                status,
            }
            .into());
        }
        let v = serde_json::from_slice(&bytes)
            .with_context(|| format!("{method} {path}: decode response"))?;
        Ok(Some(v))
    }

    async fn must<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> anyhow::Result<T> {
        self.call(method.clone(), path, body)
            .await?
            .with_context(|| format!("{method} {path}: empty response"))
    }

    pub async fn create(&self, req: &CreateRequest<'_>) -> anyhow::Result<Machine> {
        let created = self.must(Method::POST, "/v1/machines", Some(req)).await;
        created.map_err(|mut err| {
            if let Some(refused) = err.downcast_mut::<Refused>() {
                refused.message += match refused.code.as_deref() {
                    Some("name_taken") => "; use another --name, or delete the machine that has it",
                    Some("id_taken" | "conflict") => {
                        "; run the command again, it makes a new machine ID"
                    }
                    _ => "",
                };
            }
            err
        })
    }

    pub async fn pod_template(&self, scratch_gib: u32) -> anyhow::Result<PodTemplate> {
        let path = match scratch_gib {
            0 => "/v1/pod-template".to_owned(),
            1..=16 => format!("/v1/pod-template?scratch_gib={scratch_gib}"),
            _ => bail!("scratch size must be between 0 and 16 GiB"),
        };
        self.must(Method::GET, &path, None::<&()>).await
    }

    /// The machines of the chosen region, or of all regions without one.
    pub async fn list(&self) -> anyhow::Result<Vec<Machine>> {
        let Some(region) = &self.region else {
            return self.list_all_regions().await;
        };
        let region = super::config::parse_region(region).map_err(anyhow::Error::msg)?;
        let path = format!("/v1/machines?region={region}");
        let machines: Vec<Machine> = self.must(Method::GET, &path, None::<&()>).await?;
        machines.into_iter().map(|m| self.in_region(m)).collect()
    }

    /// The machines of every region, also when a region is chosen.
    pub async fn list_all_regions(&self) -> anyhow::Result<Vec<Machine>> {
        self.must(Method::GET, "/v1/machines", None::<&()>).await
    }

    fn in_region(&self, m: Machine) -> anyhow::Result<Machine> {
        if self.region.is_some() && m.region != self.region {
            bail!(
                "the API answered machine {} in region {}, not {}",
                m.id,
                m.region.as_deref().unwrap_or("unknown"),
                self.region.as_deref().unwrap_or_default()
            );
        }
        Ok(m)
    }

    /// Calls a route that answers the machine `id`, and checks that the answer is that machine.
    async fn machine(&self, method: Method, id: &str, action: &str) -> anyhow::Result<Machine> {
        let path = machine_path(id, action, self.region())?;
        self.in_region(same_machine(
            id,
            self.must(method, &path, None::<&()>).await?,
        )?)
    }

    pub async fn get(&self, id: &str) -> anyhow::Result<Machine> {
        self.machine(Method::GET, id, "").await
    }

    pub async fn start(&self, id: &str) -> anyhow::Result<Machine> {
        self.machine(Method::POST, id, "/start").await
    }

    pub async fn stop(&self, id: &str) -> anyhow::Result<Machine> {
        self.machine(Method::POST, id, "/stop").await
    }

    pub async fn delete(&self, id: &str) -> anyhow::Result<()> {
        // The answer to a delete names no region, so the record confirms the chosen one first.
        if self.region.is_some() {
            self.get(id).await?;
        }
        let path = machine_path(id, "", self.region())?;
        self.call::<serde_json::Value>(Method::DELETE, &path, None::<&()>)
            .await?;
        Ok(())
    }
}

/// Whether the API refused a create for its name only, so that the same machine ID and init-data
/// can go with another name.
pub fn wants_another_name(err: &anyhow::Error) -> bool {
    err.downcast_ref::<Refused>()
        .is_some_and(|r| r.id_reusable && r.code.as_deref() == Some("name_taken"))
}

/// Whether the API says that it has no such machine.
pub fn not_found(err: &anyhow::Error) -> bool {
    err.downcast_ref::<Refused>()
        .is_some_and(|r| r.status == StatusCode::NOT_FOUND)
}

/// Whether the API refused a request and did nothing. After any other error it may have acted.
pub fn clearly_refused(err: &anyhow::Error) -> bool {
    let open = [StatusCode::REQUEST_TIMEOUT, StatusCode::TOO_MANY_REQUESTS];
    err.downcast_ref::<Refused>()
        .is_some_and(|r| r.status.is_client_error() && !open.contains(&r.status))
}

/// A machine name: a DNS label that starts with a letter. The API also refuses a taken name.
/// The hosts file of a machine holds `localhost` and several `ip6-` names.
pub fn parse_name(name: &str) -> Result<String, String> {
    let letters = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    let label = name.len() <= 63
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name.bytes().all(letters)
        && !name.ends_with('-');
    let id = name.strip_prefix("m-").is_some_and(valid_id);
    if label && !id && name != "localhost" && !name.starts_with("ip6-") {
        return Ok(name.to_owned());
    }
    Err("a name is a lowercase letter, then at most 62 lowercase letters, digits or hyphens, and does not end with a hyphen; localhost, ip6-* and m-<machine ID> are reserved".into())
}

/// Machine IDs are 16 lowercase hex characters, as the scheduler requires.
pub fn valid_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Account IDs: a lowercase UUID, the one form that the scheduler and the KBS accept.
pub fn valid_account(o: &str) -> bool {
    crate::kbs::write::valid_owner(o)
}

/// Refuses the record of another machine than `id`, the one that was asked for.
fn same_machine(id: &str, m: Machine) -> anyhow::Result<Machine> {
    if m.id != id {
        bail!("the scheduler answered machine {:?} for machine {id}", m.id);
    }
    Ok(m)
}

fn machine_path(id: &str, action: &str, region: Option<&str>) -> anyhow::Result<String> {
    if !valid_id(id) {
        bail!("machine ID must be 16 lowercase hex characters");
    }
    let query = match region {
        Some(r) => {
            let r = super::config::parse_region(r).map_err(anyhow::Error::msg)?;
            format!("?region={r}")
        }
        None => String::new(),
    };
    Ok(format!("/v1/machines/{id}{action}{query}"))
}

/// The advice after a 401 or 403 answer of the API or its gateway.
const CHECK: &str = "Check the token; a new token can take a few minutes to become active";

/// An answer of the API other than success. Some refusals carry a `code`.
#[derive(Debug)]
struct Refused {
    message: String,
    code: Option<String>,
    id_reusable: bool,
    status: StatusCode,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Refused {}

/// The text of an `{"error": "..."}` answer. It names the flag where the API names its query.
pub(super) fn error_text(body: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct E {
        error: String,
    }
    let said = serde_json::from_slice::<E>(body).ok()?.error;
    Some(said.replace("?region=", "--region ").trim_end().to_owned())
}

/// Formats an error answer. The API sends `{"error": "..."}`.
/// Other bodies, such as gateway deny pages, show the status and a short text snippet.
fn api_error(status: StatusCode, body: &[u8]) -> String {
    let own = error_text(body);
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        return match own {
            Some(e) => format!("{status}: the API refused the token: {e}. {CHECK}"),
            None => format!("{status}: the API refused the token. {CHECK}"),
        };
    }
    match own {
        Some(e) => format!("{status}: {e}"),
        None => match snippet(body) {
            s if s.is_empty() => status.to_string(),
            s => format!("{status}: {s}"),
        },
    }
}

/// Strips HTML tags, collapses whitespace and cuts the text to 200 characters.
fn snippet(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let mut plain = String::new();
    let mut in_tag = false;
    for c in text.chars() {
        match c {
            '<' => in_tag = true,
            '>' if in_tag => {
                in_tag = false;
                plain.push(' ');
            }
            _ if !in_tag => plain.push(c),
            _ => {}
        }
    }
    let words = plain.split_whitespace().collect::<Vec<_>>().join(" ");
    match words.char_indices().nth(200) {
        Some((i, _)) => format!("{}...", &words[..i]),
        None => words,
    }
}

/// A mock Triton API for the account, the KBS write ticket and registry tokens.
#[cfg(test)]
pub(crate) mod mock {
    use std::sync::{Arc, Mutex};

    use axum::Json;
    use axum::extract::Path;
    use axum::http::HeaderMap;
    use axum::routing::{get, post};
    use serde_json::{Value, json};

    use super::{Client, Token};

    pub(crate) const OWNER: &str = crate::test_support::TEST_OWNER;
    /// The registry user of every token. It differs from [`OWNER`] to show which one is used.
    pub(crate) const REGISTRY_USER: &str = "registry-user-1";
    pub(crate) const MACHINE: &str = "0123456789abcdef";

    /// Each call: its name and its JSON body.
    pub(crate) type Seen = Arc<Mutex<Vec<(String, Value)>>>;

    fn authed(h: &HeaderMap) -> bool {
        h.get("x-token").is_some_and(|v| v == "tok-1")
            && !h.contains_key("authorization")
            && !h.contains_key("x-triton-machine-owner")
    }

    /// Serves the API for [`OWNER`]. Registry tokens name `registry`.
    pub(crate) async fn serve(registry: &'static str) -> (Client, Seen) {
        serve_machine(registry, None).await
    }

    /// [`serve`] with the machine [`MACHINE`], whose record carries `init_data`.
    pub(crate) async fn serve_machine(
        registry: &'static str,
        init_data: Option<String>,
    ) -> (Client, Seen) {
        let seen = Seen::default();
        let (s1, s2, s3, s4, s5, s6) = (
            seen.clone(),
            seen.clone(),
            seen.clone(),
            seen.clone(),
            seen.clone(),
            seen.clone(),
        );
        let machine = move |status: &str| {
            Json(json!({
                "id": MACHINE, "owner": OWNER, "status": status, "init_data": init_data,
                "created_at": "2026-10-30T12:00:00Z", "init_data_sha256": "ab",
                "spec": {"image": "registry.ontriton.io/a/b@sha256:00", "vcpus": 1, "memory_mb": 512},
            }))
        };
        let (created, listed, stopped, started) = (
            machine.clone(),
            machine.clone(),
            machine.clone(),
            machine.clone(),
        );
        let app = axum::Router::new()
            .route(
                "/v1/machines",
                post(move |h: HeaderMap, Json(b): Json<Value>| {
                    let created = created.clone();
                    let s5 = s5.clone();
                    async move {
                        s5.lock().unwrap().push(("create".into(), b));
                        authed(&h)
                            .then(|| (axum::http::StatusCode::CREATED, created("pending")))
                            .ok_or(axum::http::StatusCode::UNAUTHORIZED)
                    }
                })
                .get(move || {
                    let listed = listed.clone();
                    async move { Json(json!([listed("running").0])) }
                }),
            )
            .route(
                "/v1/machines/{id}",
                get(move |Path(id): Path<String>| {
                    let machine = machine.clone();
                    async move {
                        if id == MACHINE {
                            Ok(machine("stopped"))
                        } else {
                            Err((
                                axum::http::StatusCode::NOT_FOUND,
                                Json(json!({"error": "machine not found"})),
                            ))
                        }
                    }
                })
                .delete(move |h: HeaderMap| {
                    let s6 = s6.clone();
                    async move {
                        s6.lock().unwrap().push(("delete".into(), Value::Null));
                        authed(&h)
                            .then_some(axum::http::StatusCode::NO_CONTENT)
                            .ok_or(axum::http::StatusCode::UNAUTHORIZED)
                    }
                }),
            )
            .route(
                "/v1/machines/{id}/stop",
                post(move || {
                    let stopped = stopped.clone();
                    async move { stopped("stopped") }
                }),
            )
            .route(
                "/v1/machines/{id}/start",
                post(move || {
                    let started = started.clone();
                    let s3 = s3.clone();
                    async move {
                        s3.lock().unwrap().push(("start".into(), Value::Null));
                        started("starting")
                    }
                }),
            )
            .route(
                "/v1/pod-template",
                get(move || async move {
                    s4.lock().unwrap().push(("pod-template".into(), Value::Null));
                    let served = crate::machine::template::tests::served_reformatted();
                    Json(json!({"template": served.template, "placeholders": served.placeholders, "ssh_authorized_keys": served.ssh_authorized_keys}))
                }),
            )
            .route(
                "/v1/account",
                get(|h: HeaderMap| async move {
                    authed(&h)
                        .then(|| Json(json!({ "owner": OWNER, "regions": ["ams"] })))
                        .ok_or(axum::http::StatusCode::UNAUTHORIZED)
                }),
            )
            .route(
                "/v1/kbs/ticket",
                post(move |h: HeaderMap, Json(b): Json<Value>| async move {
                    let audience = format!("kbs-{}.ontriton.io", b["series"].as_str().unwrap());
                    s1.lock().unwrap().push(("kbs-ticket".into(), b));
                    authed(&h)
                        .then(|| {
                            Json(json!({
                                "ticket": crate::kbs::write::double::ticket_for(OWNER, &audience),
                                "expires_at": 1_900_000_000,
                            }))
                        })
                        .ok_or(axum::http::StatusCode::UNAUTHORIZED)
                }),
            )
            .route(
                "/v1/registry/token",
                post(move |h: HeaderMap, Json(b): Json<Value>| async move {
                    s2.lock().unwrap().push(("registry-token".into(), b));
                    authed(&h)
                        .then(|| {
                            Json(json!({
                                "registry": registry, "username": REGISTRY_USER, "token": "pull-jwt",
                                "expires_at": "2027-01-08T12:00:00Z",
                                "repository_prefix": format!("{registry}/{OWNER}/"),
                            }))
                        })
                        .ok_or(axum::http::StatusCode::UNAUTHORIZED)
                }),
            );
        let base = crate::test_support::serve(app).await;
        let client = Client::new(&base, Token::new("tok-1").unwrap()).unwrap();
        (client, seen)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::serve as serve_app;
    use axum::Json;
    use axum::http::HeaderMap;
    use axum::routing::{get, post};
    use serde_json::json;
    use std::sync::Arc;

    const ID: &str = mock::MACHINE;
    const OWNER: &str = mock::OWNER;

    fn client(base: &str) -> Client {
        Client::new(base, Token::new("tok-1").unwrap()).unwrap()
    }

    #[test]
    fn names_are_dns_labels() {
        let longest = "a".repeat(63);
        for good in ["web", "a", "db-1", "m-1", "m-0123456789abcde", &longest] {
            assert_eq!(parse_name(good).as_deref(), Ok(good));
        }
        let long = "a".repeat(64);
        for bad in [
            "",
            "Web",
            "1a",
            "-a",
            "a-",
            "a.b",
            "a_b",
            "é",
            "localhost",
            "ip6-localhost",
            "m-0123456789abcdef",
            &long,
        ] {
            assert!(parse_name(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn lifecycle_against_mock_server() {
        let (c, seen) = mock::serve("registry.ontriton.io").await;
        let spec = Spec {
            image: "ghcr.io/a/b@sha256:00".into(),
            vcpus: 2,
            memory_mb: 2048,
            scratch_gib: 0,
        };
        let m = c
            .create(&CreateRequest {
                id: ID,
                name: "web",
                spec: &spec,
                init_data: "H4sI",
                region: "ams",
            })
            .await
            .unwrap();
        assert_eq!((m.id.as_str(), m.status.as_str()), (ID, "pending"));
        assert_eq!(c.list().await.unwrap().len(), 1);
        assert_eq!(c.get(ID).await.unwrap().status, "stopped");
        assert_eq!(c.stop(ID).await.unwrap().status, "stopped");
        assert_eq!(c.start(ID).await.unwrap().status, "starting");
        let served = c.pod_template(0).await.unwrap();
        assert!(!served.template.is_empty());
        c.delete(ID).await.unwrap();

        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].0, "create");
        assert_eq!(
            seen[0].1,
            json!({"id": ID, "name": "web", "image": "ghcr.io/a/b@sha256:00", "vcpus": 2, "memory_mb": 2048, "init_data": "H4sI", "region": "ams"})
        );
        assert_eq!(seen.last().unwrap().0, "delete");
    }

    #[tokio::test]
    async fn the_token_alone_names_the_account() {
        let (c, seen) = mock::serve("registry.ontriton.io").await;
        assert_eq!(c.account().await.unwrap(), OWNER);
        let t = c.registry_push_token().await.unwrap();
        assert_eq!(
            (t.username.as_str(), t.token.as_str()),
            (mock::REGISTRY_USER, "pull-jwt")
        );
        c.registry_pull_token(MAX_PULL_TTL_SECONDS).await.unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0], ("registry-token".into(), json!({"scope": "push"})));
        assert_eq!(
            seen[1],
            (
                "registry-token".into(),
                json!({"scope": "pull", "ttl_seconds": 43200})
            )
        );
    }

    #[tokio::test]
    async fn the_token_never_follows_a_redirect_to_another_origin() {
        use axum::response::Redirect;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let other = serve_app(axum::Router::new().fallback(move || {
            let h = h.clone();
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                axum::http::StatusCode::OK
            }
        }))
        .await;
        let out = format!("{other}/v1/account");
        let app = axum::Router::new()
            .route(
                "/v1/account",
                get(move || async move { Redirect::temporary(&out) }),
            )
            .route(
                "/v1/kbs/ticket",
                post(|| async { Redirect::temporary("/v1/moved") }),
            )
            .route(
                "/v1/moved",
                post(|h: HeaderMap| async move {
                    let token = h["x-token"].to_str().unwrap().to_owned();
                    Json(json!({"ticket": token, "expires_at": 1}))
                }),
            );
        let base = serve_app(app).await;
        let c = Client::new(&base, Token::new("tok-1").unwrap()).unwrap();
        let err = c.account().await.unwrap_err();
        assert!(format!("{err:#?}").contains("another origin"), "{err:#?}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        // A redirect inside the API keeps the token.
        assert_eq!(c.kbs_ticket("a").await.unwrap().ticket, "tok-1");
        assert!(Client::new("not a url", Token::new("t").unwrap()).is_err());
    }

    #[tokio::test]
    async fn the_kbs_ticket_comes_from_the_token_and_never_prints() {
        let (c, seen) = mock::serve("registry.ontriton.io").await;
        let t = c.kbs_ticket("b").await.unwrap();
        crate::kbs::write::check_ticket(&t.ticket, "kbs-b.ontriton.io").unwrap();
        assert!(crate::kbs::write::check_ticket(&t.ticket, "kbs-a.ontriton.io").is_err());
        assert!(!format!("{t:?}").contains(&t.ticket));
        let call = seen.lock().unwrap()[0].clone();
        assert_eq!(call, ("kbs-ticket".into(), json!({"series": "b"})));
        let bad = Client::new(&c.base, Token::new("wrong").unwrap()).unwrap();
        assert!(
            bad.kbs_ticket("a")
                .await
                .unwrap_err()
                .to_string()
                .contains("401")
        );
    }

    #[test]
    fn account_ids_are_lowercase_uuids() {
        assert!(valid_account(OWNER));
        // The KBS releases secrets to a lowercase UUID only, so no other form names an owner.
        for bad in [
            "",
            "acct-1",
            &"a".repeat(36),
            &"a".repeat(63),
            &OWNER.to_uppercase(),
            &OWNER.replace('-', ""),
            &format!("{{{OWNER}}}"),
            &format!("{OWNER}0"),
            &OWNER[1..],
            &OWNER.replace('-', "_"),
            "6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a1g",
            "../other",
        ] {
            assert!(!valid_account(bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn the_account_answer_must_be_a_lowercase_uuid() {
        // A label that is no UUID would name an owner that the KBS never releases secrets to.
        for owner in ["acct-1", "6F1C2A4E-9B3D-4C8E-A1F0-2D7E5B9C3A10", "../other"] {
            let app = axum::Router::new().route(
                "/v1/account",
                get(move || async move { Json(json!({ "owner": owner })) }),
            );
            let base = serve_app(app).await;
            let err = client(&base).account().await.unwrap_err().to_string();
            assert!(err.contains("invalid account ID"), "{owner}: {err}");
        }
    }

    #[tokio::test]
    async fn the_api_url_must_be_https_or_loopback() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let new = |base: &str| Client::new(base, Token::new("tok-1").unwrap());
        for ok in [
            "https://api.example",
            "https://api.example:8443/",
            "http://127.0.0.1:8080",
            "http://127.9.9.9",
            "http://localhost:8080/",
            "http://LOCALHOST",
            "http://[::1]:8080",
        ] {
            new(ok).unwrap_or_else(|e| panic!("{ok}: {e:#}"));
        }
        for bad in [
            "http://api.example",
            "http://api.example:443",
            "http://localhost.example",
            "http://127.0.0.1.example",
            "http://10.0.0.1",
            "http://0.0.0.0",
            "http://[::2]",
            "http://user@api.example",
            "ftp://127.0.0.1",
            "ws://localhost",
        ] {
            let err = new(bad).err().map(|e| e.to_string()).unwrap_or_default();
            assert!(err.contains("must be https://"), "{bad}: {err}");
        }
        // The HTTPS client makes no plain request, also where a redirect would ask for one.
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let plain = serve_app(axum::Router::new().fallback(move || {
            let h = h.clone();
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                axum::http::StatusCode::OK
            }
        }))
        .await;
        let c = new("https://api.example").unwrap();
        let sent = c.http.get(format!("{plain}/v1/account")).send().await;
        assert!(sent.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_answer_for_another_machine_is_refused() {
        let other = "fedcba9876543210";
        let (c, _) = mock::serve("registry.ontriton.io").await;
        // The mock answers the record of `ID` for every start and stop.
        for got in [c.start(other).await, c.stop(other).await] {
            let err = got.unwrap_err().to_string();
            assert!(err.contains("for machine fedcba9876543210"), "{err}");
        }
        let app = axum::Router::new().route(
            "/v1/machines/{id}",
            get(|| async {
                Json(json!({
                    "id": ID, "owner": OWNER, "status": "running",
                    "spec": {"image": "ghcr.io/a/b@sha256:00", "vcpus": 2, "memory_mb": 2048},
                }))
            }),
        );
        let c = client(&serve_app(app).await);
        assert!(c.get(other).await.is_err());
        assert_eq!(c.get(ID).await.unwrap().id, ID);
    }

    #[tokio::test]
    async fn an_answer_larger_than_the_limit_is_not_read() {
        let app = axum::Router::new()
            .route("/known", get(|| async { vec![b'x'; 100] }))
            .route(
                "/stream",
                get(|| async {
                    let chunks = (0..10).map(|_| Ok::<_, std::io::Error>(vec![b'x'; 10]));
                    axum::body::Body::from_stream(futures_util::stream::iter(chunks))
                }),
            );
        let base = serve_app(app).await;
        for path in ["/known", "/stream"] {
            let get = || reqwest::get(format!("{base}{path}"));
            let body = read_bounded_as(get().await.unwrap(), 100, "the answer").await;
            assert_eq!(body.unwrap().len(), 100);
            let err = read_bounded_as(get().await.unwrap(), 99, "the answer").await;
            let err = err.unwrap_err().to_string();
            assert_eq!(err, "the answer is larger than 99 bytes", "{path}");
        }
    }

    #[tokio::test]
    async fn api_errors_show_the_message() {
        let (c, _) = mock::serve("registry.ontriton.io").await;
        let err = c.get("fedcba9876543210").await.unwrap_err().to_string();
        assert!(
            err.contains("404") && err.contains("machine not found"),
            "{err}"
        );
    }

    #[test]
    fn non_json_errors_show_status_and_snippet() {
        let html = b"<html><body><h1>502 Bad Gateway</h1>\nThe upstream is down.\n</body></html>";
        let e = api_error(StatusCode::BAD_GATEWAY, html);
        assert_eq!(e, "502 Bad Gateway: 502 Bad Gateway The upstream is down.");
        let e = api_error(StatusCode::NOT_IMPLEMENTED, b"not implemented\n");
        assert_eq!(e, "501 Not Implemented: not implemented");
        assert_eq!(api_error(StatusCode::NOT_FOUND, b""), "404 Not Found");
        assert!(api_error(StatusCode::PAYLOAD_TOO_LARGE, &b"x".repeat(5000)).len() < 260);
    }

    #[tokio::test]
    async fn a_refused_token_says_so_and_keeps_the_status() {
        const GATEWAY: &str =
            r#"{"jsonrpc":"2.0","error":{"code":403,"message":"Access forbidden"}, "id": null }"#;
        for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
            let code = axum::http::StatusCode::from_u16(status.as_u16()).unwrap();
            let app = axum::Router::new().fallback(move || async move { (code, GATEWAY) });
            let base = serve_app(app).await;
            let c = Client::new(&base, Token::new("trt_secret-token").unwrap()).unwrap();
            let err = format!("{:#}", c.list().await.unwrap_err());
            assert!(err.contains(&status.to_string()), "{err}");
            assert!(err.contains("the API refused the token"), "{err}");
            assert!(err.contains("a few minutes"), "{err}");
            assert!(
                !err.contains("jsonrpc") && !err.contains("secret-token"),
                "{err}"
            );
        }
        // The message of the API itself stays.
        let e = api_error(StatusCode::FORBIDDEN, br#"{"error":"no account"}"#);
        assert!(e.contains("refused the token: no account."), "{e}");
    }

    #[tokio::test]
    async fn bad_ids_never_reach_the_server() {
        let c = client("http://127.0.0.1:1");
        for bad in ["../pod-template", "0123456789ABCDEF", ""] {
            let err = c.get(bad).await.unwrap_err().to_string();
            assert!(err.contains("16 lowercase hex"), "{err}");
        }
    }

    #[tokio::test]
    async fn invalid_region_is_rejected_before_building_urls() {
        let c = client("http://127.0.0.1:1");
        for bad in ["ams&foo=bar", "../x", "AMS", "", "ams?x=1", "ams#frag"] {
            assert!(machine_path(ID, "", Some(bad)).is_err(), "{bad}");
            assert!(c.ssh_request(ID, Some(bad)).is_err(), "{bad}");
            let scoped = c.clone().with_region(Some(bad.to_owned()));
            assert!(scoped.list().await.is_err(), "{bad}");
        }
        assert_eq!(
            machine_path(ID, "/ssh", Some("ams")).unwrap(),
            format!("/v1/machines/{ID}/ssh?region=ams")
        );
        assert!(c.ssh_request(ID, Some("ams")).is_ok());
    }
}
