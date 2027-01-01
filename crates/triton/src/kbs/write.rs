//! Writes owner resources to the KBS over TLS that ends inside the attested KBS VM. The
//! connection accepts only a leaf that the same run verified against the release policy.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::{Method, StatusCode};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use triton_approval::{GroupId, Space};
use triton_attest::check_server_name;
use triton_attest::genesis::check_issued_by;
use triton_attest::series::host_name;
use x509_cert::Certificate;
use x509_cert::der::{DecodePem as _, Encode as _};

use super::http;
use super::verify::{Checked, check_url};

/// The largest value the KBS stores.
pub const MAX_VALUE: usize = 256 * 1024;
/// The most names that the KBS stores for one account.
const MAX_NAMES: usize = 1000;
/// The issuer that the KBS writer requires in a write ticket.
pub const TICKET_ISSUER: &str = "https://api.ontriton.io";
/// The longest write ticket that the KBS writer reads.
const MAX_TICKET_LEN: usize = 4096;
/// The writer API path on the KBS listener.
pub const RESOURCE_PATH: &str = "/triton/v1/resource";
const MAX_LIST: usize = 1024 * 1024;
/// The most pages one list follows.
const MAX_PAGES: usize = 1024;
const TIMEOUT: Duration = Duration::from_secs(30);

/// The resource types of an owner. The `_` types carry the key group or the secret space.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Secret,
    /// A 32-byte key that wraps the layer keys of an encrypted image.
    ImageKey,
    /// A secret that only a Machine with an approval of this key group reads.
    ProtectedSecret(GroupId),
    /// An image key that only a Machine with an approval of this key group reads.
    ProtectedImageKey(GroupId),
    /// A secret that a Machine stored in its own space.
    Own(Space),
}

/// The type under which a Machine reads and writes its own secrets, whatever its space is.
pub const OWN_TYPE: &str = "_machine.self";

impl Kind {
    /// The key group that approves the readers of this type. None for an unprotected type.
    pub fn group(&self) -> Option<&GroupId> {
        match self {
            Kind::ProtectedSecret(g) | Kind::ProtectedImageKey(g) => Some(g),
            _ => None,
        }
    }

    pub fn is_image_key(&self) -> bool {
        matches!(self, Kind::ImageKey | Kind::ProtectedImageKey(_))
    }
}

impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Kind::Secret => f.write_str("secret"),
            Kind::ImageKey => f.write_str("image-key"),
            Kind::ProtectedSecret(g) => write!(f, "_secret.{g}"),
            Kind::ProtectedImageKey(g) => write!(f, "_image-key.{g}"),
            Kind::Own(s) => write!(f, "_machine.{s}"),
        }
    }
}

impl std::str::FromStr for Kind {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> anyhow::Result<Self> {
        Ok(match text.split_once('.') {
            None if text == "secret" => Kind::Secret,
            None if text == "image-key" => Kind::ImageKey,
            Some(("_secret", g)) => Kind::ProtectedSecret(g.parse()?),
            Some(("_image-key", g)) => Kind::ProtectedImageKey(g.parse()?),
            Some(("_machine", s)) => Kind::Own(s.parse()?),
            _ => bail!("{text:?} is not a resource type"),
        })
    }
}

/// One stored resource, by name only. The KBS never returns a value to a writer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    #[serde(rename = "type")]
    pub kind: String,
    pub tag: String,
}

#[derive(Deserialize)]
struct List {
    resources: Vec<Resource>,
    next: Option<String>,
}

/// Resource names: `[a-z0-9][a-z0-9._-]{0,62}`.
pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=63).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(c))
}

/// The account IDs that the KBS writer accepts: a lowercase UUID.
pub fn valid_owner(owner: &str) -> bool {
    let b = owner.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => matches!(c, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// The host name that a write ticket for `series` must name as its audience.
pub fn audience_of(series: &str) -> anyhow::Result<String> {
    Ok(host_name(super::domain::OFFICIAL.host_template, series)?)
}

/// The claims of a write ticket that the CLI reads. The KBS verifies the signature.
#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: Audience,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct TicketHeader {
    alg: String,
}

/// Checks that `ticket` is an ES384 JWT from the Triton API for the KBS host `audience`, so a
/// ticket for another series or for the bare name never leaves this machine.
pub fn check_ticket(ticket: &str, audience: &str) -> anyhow::Result<()> {
    ensure!(
        ticket.len() <= MAX_TICKET_LEN,
        "the KBS write ticket is longer than {MAX_TICKET_LEN} bytes"
    );
    let mut parts = ticket.split('.');
    let (Some(header), Some(claims), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        bail!("the KBS write ticket is not a signed token of three parts");
    };
    let part = |text: &str, what: &str| {
        URL_SAFE_NO_PAD
            .decode(text)
            .with_context(|| format!("decode the {what} of the KBS write ticket"))
    };
    let header: TicketHeader = serde_json::from_slice(&part(header, "header")?)
        .context("parse the header of the KBS write ticket")?;
    ensure!(
        header.alg == "ES384",
        "the KBS write ticket is signed with {}; the KBS accepts ES384 only",
        header.alg
    );
    let claims: Claims = serde_json::from_slice(&part(claims, "claims")?)
        .context("parse the claims of the KBS write ticket")?;
    ensure!(
        claims.iss == TICKET_ISSUER,
        "the KBS write ticket comes from {:?}; the KBS accepts tickets from {TICKET_ISSUER} only",
        claims.iss
    );
    let named = match &claims.aud {
        Audience::One(a) => std::slice::from_ref(a),
        Audience::Many(a) => a.as_slice(),
    };
    ensure!(
        named.iter().any(|a| a == audience),
        "the API issued a KBS write ticket for {}, and this KBS series needs one for {audience}. The API may not issue tickets for this series yet",
        named.join(", ")
    );
    Ok(())
}

/// `kbs:///<owner>/<type>/<name>`, the URI a machine reads the resource with.
pub fn uri(owner: &str, kind: &Kind, name: &str) -> String {
    format!("kbs:///{owner}/{kind}/{name}")
}

/// A client for the KBS writer API. Each call needs a write ticket from the Triton API.
pub struct Writer {
    base: String,
    /// The label of the verified series, and its host name. The KBS accepts a ticket for
    /// this audience only.
    series: String,
    audience: String,
    http: reqwest::Client,
}

impl Writer {
    /// Connects to the KBS that [`super::verify::establish`] checked. TLS accepts only a leaf
    /// that `checked` verified, so an instance that fails the policy never receives a value.
    pub fn connect(checked: &Checked) -> anyhow::Result<Self> {
        let base = check_url(&checked.url)?;
        let audience = audience_of(&checked.series)?;
        let host = reqwest::Url::parse(&base)
            .with_context(|| format!("parse {base}"))?
            .host_str()
            .with_context(|| format!("the KBS URL {base:?} names no host"))?
            .to_owned();
        let ca_pub = ca_pub(&checked.ca_certificate)?;
        let tls = tls(GenesisLeaf::new(ca_pub, host, checked.leaves.clone()))?;
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .timeout(TIMEOUT)
            .user_agent(concat!("triton/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            base,
            series: checked.series.clone(),
            audience,
            http,
        })
    }

    /// The series label in the pinned genesis doc. A write ticket names this series.
    pub fn series(&self) -> &str {
        &self.series
    }

    /// The ticket audience: `kbs-<series>.ontriton.io` of the verified series.
    pub fn audience(&self) -> &str {
        &self.audience
    }

    #[cfg(test)]
    pub(crate) fn base(&self) -> &str {
        &self.base
    }

    #[cfg(test)]
    pub(crate) fn with_client(base: &str, http: reqwest::Client) -> Self {
        Self {
            base: base.trim_end_matches('/').to_owned(),
            series: double::SERIES.to_owned(),
            audience: double::AUDIENCE.to_owned(),
            http,
        }
    }

    /// Stores `value` at `<owner>/<kind>/<name>`. It replaces an existing value.
    pub async fn put(
        &self,
        ticket: &str,
        owner: &str,
        kind: Kind,
        name: &str,
        value: Vec<u8>,
    ) -> anyhow::Result<()> {
        ensure!(
            value.len() <= MAX_VALUE,
            "the value is {} bytes; the KBS stores at most {MAX_VALUE} bytes",
            value.len()
        );
        let path = resource_path(owner, Some((&kind.to_string(), name)))?;
        let resp = self.send(Method::PUT, &path, ticket, Some(value)).await?;
        check(resp, Method::PUT, &what(&kind, name)).await.map(drop)
    }

    /// Deletes `<owner>/<kind>/<name>`. Success means the KBS holds no such name.
    pub async fn delete(
        &self,
        ticket: &str,
        owner: &str,
        kind: Kind,
        name: &str,
    ) -> anyhow::Result<()> {
        let path = resource_path(owner, Some((&kind.to_string(), name)))?;
        let resp = self.send(Method::DELETE, &path, ticket, None).await?;
        check(resp, Method::DELETE, &what(&kind, name))
            .await
            .map(drop)
    }

    /// The names of every resource the owner stored.
    pub async fn list(&self, ticket: &str, owner: &str) -> anyhow::Result<Vec<Resource>> {
        let base_path = resource_path(owner, None)?;
        let mut after: Option<String> = None;
        let mut resources = Vec::new();
        for _ in 0..MAX_PAGES {
            let path = after.as_ref().map_or_else(
                || base_path.clone(),
                |cursor| format!("{base_path}?after={cursor}"),
            );
            let resp = self.send(Method::GET, &path, ticket, None).await?;
            let body = check(resp, Method::GET, "the resource list").await?;
            let page: List =
                serde_json::from_slice(&body).context("decode the KBS resource list")?;
            let Some(next) = page.next else {
                resources.extend(page.resources);
                return Ok(resources);
            };
            let cursor = next
                .split_once('/')
                .filter(|(kind, tag)| valid_type(kind) && valid_name(tag));
            let last = page
                .resources
                .last()
                .map(|r| (r.kind.as_str(), r.tag.as_str()));
            let previous = after.as_deref().and_then(|s| s.split_once('/'));
            ensure!(
                cursor.is_some() && cursor == last && cursor > previous,
                "the KBS returned an invalid resource list cursor"
            );
            resources.extend(page.resources);
            after = Some(next);
        }
        bail!("the KBS resource list has more than {MAX_PAGES} pages")
    }

    /// Stores an own secret of this Machine with a proof from the guest's Confidential Data Hub.
    pub async fn put_attested(
        &self,
        owner: &str,
        name: &str,
        value: Vec<u8>,
        proof: &str,
    ) -> anyhow::Result<()> {
        let path = resource_path(owner, Some((OWN_TYPE, name)))?;
        ensure!(
            (1..=MAX_VALUE).contains(&value.len()),
            "invalid secret size"
        );
        let response = self
            .send_authorized(
                Method::PUT,
                &path,
                &format!("Triton-Guest {proof}"),
                Some(value),
            )
            .await?;
        match response.status() {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                bail!("the KBS refused the guest write proof")
            }
            StatusCode::CONFLICT => bail!(
                "the KBS did not store {name}: this machine no longer holds its secrets, or the \
                 account has {MAX_NAMES} names, which is the limit"
            ),
            StatusCode::NO_CONTENT => Ok(()),
            status if status.is_success() => bail!("unexpected guest write status {status}"),
            _ => check(response, Method::PUT, &format!("own secret {name}"))
                .await
                .map(drop),
        }
    }

    pub(super) async fn send(
        &self,
        method: Method,
        path: &str,
        ticket: &str,
        body: Option<Vec<u8>>,
    ) -> anyhow::Result<reqwest::Response> {
        check_ticket(ticket, &self.audience)?;
        self.send_authorized(method, path, &format!("Bearer {ticket}"), body)
            .await
    }

    /// Like [`Writer::send`], with the customer signature of the value in a header.
    pub(super) async fn send_signed(
        &self,
        path: &str,
        ticket: &str,
        signature: &str,
        value: Vec<u8>,
    ) -> anyhow::Result<reqwest::Response> {
        check_ticket(ticket, &self.audience)?;
        let request = self
            .request(Method::PUT, path, &format!("Bearer {ticket}"), Some(value))?
            .header("triton-signature", signature);
        self.finish(Method::PUT, path, request).await
    }

    async fn send_authorized(
        &self,
        method: Method,
        path: &str,
        authorization: &str,
        body: Option<Vec<u8>>,
    ) -> anyhow::Result<reqwest::Response> {
        let request = self.request(method.clone(), path, authorization, body)?;
        self.finish(method, path, request).await
    }

    fn request(
        &self,
        method: Method,
        path: &str,
        authorization: &str,
        body: Option<Vec<u8>>,
    ) -> anyhow::Result<reqwest::RequestBuilder> {
        let mut auth = reqwest::header::HeaderValue::from_str(authorization)
            .context("the write ticket is not a valid header value")?;
        auth.set_sensitive(true);
        let mut req = self
            .http
            .request(method, format!("{}{path}", self.base))
            .header(reqwest::header::AUTHORIZATION, auth);
        if let Some(b) = body {
            let content = match path.starts_with(RESOURCE_PATH) {
                true => "application/octet-stream",
                false => "application/json",
            };
            req = req.header(reqwest::header::CONTENT_TYPE, content).body(b);
        }
        Ok(req)
    }

    async fn finish(
        &self,
        method: Method,
        path: &str,
        req: reqwest::RequestBuilder,
    ) -> anyhow::Result<reqwest::Response> {
        let sent = req.send().await;
        let unknown = sent.as_ref().is_err_and(|e| !never_sent(e)) && method != Method::GET;
        let sent = sent.with_context(|| format!("{method} {}{path}", self.base));
        match unknown {
            true => sent.context(UnknownOutcome),
            false => sent,
        }
    }
}

/// Whether the request failed before any of it reached the KBS.
fn never_sent(e: &reqwest::Error) -> bool {
    e.is_connect() || e.is_builder()
}

/// The KBS or its proxy answered 502, 504 or 408 to a change: the value may or may not be stored.
#[derive(Debug)]
pub struct Unconfirmed(pub(super) String);

impl std::fmt::Display for Unconfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unconfirmed {}

/// The KBS answered 503 to a change: it takes no change at this moment and did nothing.
#[derive(Debug)]
pub struct Busy(pub(super) String);

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Busy {}

/// A change that was sent and got no answer. The KBS can still apply it after this run.
#[derive(Debug)]
pub struct UnknownOutcome;

impl std::fmt::Display for UnknownOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the request was sent and the KBS gave no answer, so the outcome is unknown: the \
             KBS may still apply the change",
        )
    }
}

/// Stored types: a name of today, or one of the `_` types.
fn valid_type(kind: &str) -> bool {
    valid_name(kind) || kind.parse::<Kind>().is_ok()
}

fn what(kind: &Kind, name: &str) -> String {
    format!("{kind} {name}")
}

pub(super) fn resource_path(owner: &str, item: Option<(&str, &str)>) -> anyhow::Result<String> {
    ensure!(
        valid_owner(owner),
        "owner {owner:?} is not a valid account ID: the KBS stores resources for a lowercase UUID"
    );
    match item {
        None => Ok(format!("{RESOURCE_PATH}/{owner}")),
        Some((kind, name)) => {
            ensure!(
                valid_name(name),
                "the name {name:?} must match [a-z0-9][a-z0-9._-]{{0,62}}"
            );
            Ok(format!("{RESOURCE_PATH}/{owner}/{kind}/{name}"))
        }
    }
}

/// Turns the writer's status codes into plain errors and returns the body of a success.
pub(super) async fn check(
    resp: reqwest::Response,
    method: Method,
    what: &str,
) -> anyhow::Result<Vec<u8>> {
    let status = resp.status();
    if status.is_success() {
        return http::read_bounded(resp, MAX_LIST).await;
    }
    match status {
        StatusCode::UNAUTHORIZED => bail!(
            "the KBS refused the write ticket for {what}: it expired, or this KBS release does \
             not trust the key that signed it. Run the command again"
        ),
        StatusCode::FORBIDDEN => {
            bail!("the KBS refused {method} {what}: the ticket is for another account")
        }
        StatusCode::NOT_FOUND => bail!(
            "the KBS answered 404 for {method} {what}: it lacks the resource write endpoint, or \
             it refuses this resource type or name. Check the KBS URL and the KBS version"
        ),
        StatusCode::CONFLICT if method == Method::PUT => bail!(
            "the KBS did not store {what}: your account has {MAX_NAMES} secrets and image keys, \
             which is the limit. Delete one with `triton secret rm`, or replace an existing one"
        ),
        StatusCode::PAYLOAD_TOO_LARGE => bail!(
            "the KBS refused {what} with HTTP 413 (Payload Too Large). The maximum value size is {} KiB",
            MAX_VALUE / 1024
        ),
        StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT | StatusCode::REQUEST_TIMEOUT
            if method == Method::GET =>
        {
            bail!("the KBS could not list your resources. Run the command again")
        }
        StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT | StatusCode::REQUEST_TIMEOUT
            if method == Method::DELETE => Err(Unconfirmed(format!(
            "{method} {what}: the KBS did not confirm the delete; the name may still exist; run \
             the command again"
        ))
        .into()),
        StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT | StatusCode::REQUEST_TIMEOUT => Err(Unconfirmed(format!(
            "{method} {what}: the KBS did not confirm the write; the value may or may not be \
             stored; run the command again"
        ))
        .into()),
        StatusCode::SERVICE_UNAVAILABLE if method == Method::DELETE => Err(Busy(format!(
            "{method} {what}: the KBS is busy and deleted nothing; run the command again"
        ))
        .into()),
        StatusCode::SERVICE_UNAVAILABLE if method == Method::PUT => Err(Busy(format!(
            "{method} {what}: the KBS is busy and stored nothing; run the command again"
        ))
        .into()),
        s => bail!("{method} {what}: the KBS answered with the unexpected status {s}"),
    }
}

/// The base64url SPKI of a PEM certificate, as the genesis doc writes `ca_pub`.
fn ca_pub(pem: &str) -> anyhow::Result<String> {
    let cert = Certificate::from_pem(pem.as_bytes()).context("parse the genesis CA certificate")?;
    let spki = cert.tbs_certificate().subject_public_key_info().to_der()?;
    Ok(URL_SAFE_NO_PAD.encode(spki))
}

/// The TLS settings of the writer connection: the provider of the verification connection.
fn tls(verifier: GenesisLeaf) -> anyhow::Result<rustls::ClientConfig> {
    Ok(
        rustls::ClientConfig::builder_with_provider(super::verify::provider())
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth(),
    )
}

/// Accepts a leaf only if the genesis CA key signed it, it names the KBS host and it is one of
/// the leaves that the verification run checked against the release policy.
#[derive(Debug)]
struct GenesisLeaf {
    ca_pub: String,
    host: String,
    leaves: Vec<Vec<u8>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl GenesisLeaf {
    /// A verifier that checks handshake signatures as the verification connection does.
    fn new(ca_pub: String, host: String, leaves: Vec<Vec<u8>>) -> Self {
        Self {
            ca_pub,
            host,
            leaves,
            algorithms: super::verify::provider().signature_verification_algorithms,
        }
    }

    fn check(&self, leaf: &[u8]) -> Result<(), rustls::Error> {
        check_issued_by(leaf, &self.ca_pub)
            .map_err(|e| rustls::Error::General(format!("the KBS leaf: {e}")))?;
        check_server_name(leaf, &self.host)
            .map_err(|e| rustls::Error::General(format!("the KBS leaf: {e}")))?;
        if !self.leaves.iter().any(|l| l == leaf) {
            return Err(rustls::Error::General(
                "the KBS presented a certificate that this run did not verify; run the command \
                 again"
                    .into(),
            ));
        }
        Ok(())
    }
}

impl ServerCertVerifier for GenesisLeaf {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// An in-process double of the KBS writer API, over plain HTTP. It answers with the writer's
/// status codes and reads the ticket claims without a signature check.
#[cfg(test)]
pub(crate) mod double {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use axum::body::Bytes;
    use axum::extract::{DefaultBodyLimit, Path, RawQuery, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, put};
    use axum::{Json, Router};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::{Value, json};

    use super::{MAX_VALUE, TICKET_ISSUER, valid_name, valid_owner, valid_type};
    use crate::kbs::protect::book;

    /// The series of the double and its audience, the host name of that series.
    pub(crate) const SERIES: &str = "a";
    pub(crate) const AUDIENCE: &str = "kbs-a.ontriton.io";

    /// What the double stores: `(owner, type, tag)` → value.
    pub(crate) type Store = Arc<Mutex<BTreeMap<(String, String, String), Vec<u8>>>>;

    /// The PUTs that reached the double, as `(type, tag, value)`.
    pub(crate) type Puts = Arc<Mutex<Vec<(String, String, Vec<u8>)>>>;

    /// The next PUTs that answer 502, whether such a PUT stores its value anyway, the next PUTs
    /// that answer 503 and store nothing, and every PUT.
    #[derive(Clone, Default)]
    pub(crate) struct Faults {
        pub(crate) busy: Arc<AtomicUsize>,
        /// The names in a list page of the double; 0 puts every name on one page.
        pub(crate) page_size: Arc<AtomicUsize>,
        pub(crate) bad_gateway: Arc<AtomicUsize>,
        /// The PUTs that answer 503 after the next 502.
        pub(crate) busy_after_gateway: Arc<AtomicUsize>,
        pub(crate) lands: Arc<AtomicBool>,
        pub(crate) puts: Puts,
        /// The groups, the approvals and the holders.
        pub(crate) book: book::Shared,
    }

    #[derive(Clone)]
    struct Double {
        store: Store,
        faults: Faults,
    }

    /// A ticket with these claims and no real signature.
    pub(crate) fn ticket_with(claims: Value) -> String {
        let part = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let header = json!({"alg": "ES384", "kid": "machine-scheduler-kbs-v1", "typ": "JWT"});
        format!("{}.{}.c2ln", part(&header), part(&claims))
    }

    /// A ticket for `owner` and the series whose host name is `audience`.
    pub(crate) fn ticket_for(owner: &str, audience: &str) -> String {
        ticket_with(json!({
            "iss": TICKET_ISSUER, "aud": audience, "sub": owner, "account_id": owner,
            "scope": "kbs:write", "iat": 1_900_000_000, "exp": 1_900_000_300, "jti": "t-1",
        }))
    }

    pub(crate) fn ticket(owner: &str) -> String {
        ticket_for(owner, AUDIENCE)
    }

    /// The owner of a ticket for this double. 401 for any other ticket, as the writer answers.
    fn owner_of(h: &HeaderMap) -> Result<String, StatusCode> {
        let claims = h
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .and_then(|t| t.split('.').nth(1))
            .and_then(|c| URL_SAFE_NO_PAD.decode(c).ok())
            .and_then(|c| serde_json::from_slice::<Value>(&c).ok())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if claims["iss"] != TICKET_ISSUER || claims["aud"] != AUDIENCE {
            return Err(StatusCode::UNAUTHORIZED);
        }
        claims["sub"]
            .as_str()
            .map(str::to_owned)
            .ok_or(StatusCode::UNAUTHORIZED)
    }

    fn checked(h: &HeaderMap, owner: &str, kind: &str, tag: &str) -> Result<(), StatusCode> {
        if !valid_owner(owner) || !valid_type(kind) || !valid_name(tag) {
            return Err(StatusCode::NOT_FOUND);
        }
        if owner_of(h)? != owner {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(())
    }

    async fn serve_double(double: Double) -> String {
        let app = Router::new()
            .route(
                "/triton/v1/resource/{owner}/{kind}/{tag}",
                put(
                    |State(d): State<Double>,
                     Path((o, k, t)): Path<(String, String, String)>,
                     h: HeaderMap,
                     body: Bytes| async move {
                        checked(&h, &o, &k, &t)?;
                        if body.len() > MAX_VALUE {
                            return Err(StatusCode::PAYLOAD_TOO_LARGE);
                        }
                        let f = &d.faults;
                        if k.starts_with('_') {
                            f.book.lock().unwrap().check_put(&o, &k, &t, &h, &body)?;
                        }
                        let busy = f
                            .busy
                            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1));
                        if busy.is_ok() {
                            return Err(StatusCode::SERVICE_UNAVAILABLE);
                        }
                        let put = (k.clone(), t.clone(), body.to_vec());
                        f.puts.lock().unwrap().push(put);
                        let mut store = d.store.lock().unwrap();
                        let key = (o, k, t);
                        let fail = f.bad_gateway.load(Ordering::Acquire) > 0;
                        if fail {
                            f.bad_gateway.fetch_sub(1, Ordering::AcqRel);
                            let after = f.busy_after_gateway.swap(0, Ordering::AcqRel);
                            f.busy.fetch_add(after, Ordering::AcqRel);
                        }
                        if !fail || f.lands.load(Ordering::Acquire) {
                            store.insert(key, body.to_vec());
                        }
                        match fail {
                            true => Err(StatusCode::BAD_GATEWAY),
                            false => Ok(StatusCode::NO_CONTENT),
                        }
                    },
                )
                .delete(
                    |State(d): State<Double>,
                     Path((o, k, t)): Path<(String, String, String)>,
                     h: HeaderMap| async move {
                        checked(&h, &o, &k, &t)?;
                        d.store.lock().unwrap().remove(&(o, k, t));
                        Ok::<_, StatusCode>(StatusCode::NO_CONTENT)
                    },
                ),
            )
            .route(
                "/triton/v1/resource/{owner}",
                get(
                    |State(d): State<Double>,
                     Path(o): Path<String>,
                     RawQuery(query): RawQuery,
                     h: HeaderMap| async move {
                        if !valid_owner(&o) {
                            return Err(StatusCode::NOT_FOUND);
                        }
                        if owner_of(&h)? != o {
                            return Err(StatusCode::FORBIDDEN);
                        }
                        let after = query
                            .as_deref()
                            .and_then(|q| q.strip_prefix("after="))
                            .and_then(|c| c.split_once('/'))
                            .map(|(k, t)| (k.to_owned(), t.to_owned()));
                        let size = d.faults.page_size.load(Ordering::Acquire);
                        let mut names: Vec<_> = d
                            .store
                            .lock()
                            .unwrap()
                            .keys()
                            .filter(|(owner, _, _)| *owner == o)
                            .map(|(_, k, t)| (k.clone(), t.clone()))
                            .filter(|name| after.as_ref().is_none_or(|a| name > a))
                            .collect();
                        names.sort();
                        let more = size > 0 && names.len() > size;
                        if more {
                            names.truncate(size);
                        }
                        let next = names
                            .last()
                            .filter(|_| more)
                            .map(|(k, t)| format!("{k}/{t}"));
                        let resources: Vec<_> = names
                            .iter()
                            .map(|(k, t)| json!({"type": k, "tag": t}))
                            .collect();
                        Ok(Json(match next {
                            Some(next) => json!({"resources": resources, "next": next}),
                            None => json!({"resources": resources}),
                        }))
                    },
                ),
            )
            .layer(DefaultBodyLimit::max(2 * MAX_VALUE))
            .with_state(double.clone())
            .merge(book::routes(double.faults.book, double.store));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{addr}")
    }

    pub(crate) async fn writer() -> (super::Writer, Store) {
        let (w, store, _) = faulty_writer().await;
        (w, store)
    }

    /// A writer double whose PUTs fail as [`Faults`] says.
    pub(crate) async fn faulty_writer() -> (super::Writer, Store, Faults) {
        let (store, faults) = (Store::default(), Faults::default());
        let double = Double {
            store: store.clone(),
            faults: faults.clone(),
        };
        let base = serve_double(double).await;
        let w = super::Writer::with_client(&base, reqwest::Client::new());
        (w, store, faults)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kbs::verify::tests::{CA, GENESIS, LEAF};
    use triton_attest::GenesisDoc;
    use x509_cert::der::{Decode as _, EncodePem as _, pem::LineEnding};

    const A: &str = "6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10";
    const B: &str = "0b7d3c2a-1e4f-4a8b-9c6d-5e2f1a0b3c4d";
    const AUD: &str = double::AUDIENCE;

    #[test]
    fn the_writer_handshake_accepts_only_ecdsa_p384_sha384_on_secp384r1() {
        let verifier = GenesisLeaf::new(String::new(), "kbs-a.ontriton.io".into(), Vec::new());
        assert_eq!(
            verifier.supported_verify_schemes(),
            [SignatureScheme::ECDSA_NISTP384_SHA384]
        );
        let config = tls(verifier).unwrap();
        let provider = config.crypto_provider();
        let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, [rustls::NamedGroup::secp384r1]);
        assert_eq!(
            provider
                .signature_verification_algorithms
                .supported_schemes(),
            [SignatureScheme::ECDSA_NISTP384_SHA384]
        );
    }

    #[test]
    fn names_follow_the_contract() {
        for good in ["a", "0", "db.password", "api_key-2", &"a".repeat(63)] {
            assert!(valid_name(good), "{good}");
        }
        for bad in [
            "",
            ".a",
            "-a",
            "_a",
            "A",
            "a/b",
            "a b",
            "ä",
            &"a".repeat(64),
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
        assert_eq!(uri(A, &Kind::Secret, "x"), format!("kbs:///{A}/secret/x"));
    }

    #[tokio::test]
    async fn put_list_delete_against_the_double() {
        let (w, store) = double::writer().await;
        let t = double::ticket(A);
        w.put(&t, A, Kind::Secret, "db", b"v1".to_vec())
            .await
            .unwrap();
        w.put(&t, A, Kind::Secret, "db", b"v2".to_vec())
            .await
            .unwrap();
        w.put(&t, A, Kind::ImageKey, "wrap", vec![0; 32])
            .await
            .unwrap();
        assert_eq!(
            store.lock().unwrap()[&(A.into(), "secret".into(), "db".into())],
            b"v2"
        );
        let l = w.list(&t, A).await.unwrap();
        let resource = |kind: &str, tag: &str| Resource {
            kind: kind.into(),
            tag: tag.into(),
        };
        assert_eq!(l, [resource("image-key", "wrap"), resource("secret", "db")]);
        // A delete succeeds whether or not the name exists.
        w.delete(&t, A, Kind::Secret, "db").await.unwrap();
        w.delete(&t, A, Kind::Secret, "db").await.unwrap();
        assert_eq!(w.list(&t, A).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn list_joins_the_pages_of_the_double_in_order() {
        let (w, _, faults) = double::faulty_writer().await;
        let t = double::ticket(A);
        for tag in ["a", "b", "c", "d", "e"] {
            w.put(&t, A, Kind::Secret, tag, b"v".to_vec())
                .await
                .unwrap();
        }
        faults
            .page_size
            .store(2, std::sync::atomic::Ordering::Release);
        let tags: Vec<_> = w
            .list(&t, A)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.tag)
            .collect();
        assert_eq!(tags, ["a", "b", "c", "d", "e"]);
    }

    #[tokio::test]
    async fn list_stops_after_too_many_pages() {
        use axum::extract::RawQuery;
        let app = axum::Router::new().fallback(|RawQuery(q): RawQuery| async move {
            let n = q.and_then(|q| q.rsplit('/').next()?.parse::<usize>().ok());
            let tag = n.map_or(0, |n| n + 1);
            axum::Json(serde_json::json!({
                "resources": [{"type": "a", "tag": format!("{tag:05}")}],
                "next": format!("a/{tag:05}"),
            }))
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let w = Writer::with_client(&base, reqwest::Client::new());
        let e = w.list(&double::ticket(A), A).await.unwrap_err();
        assert!(e.to_string().contains("more than 1024 pages"), "{e}");
    }

    #[tokio::test]
    async fn list_follows_pages_and_rejects_a_repeated_cursor() {
        use axum::extract::RawQuery;
        use serde_json::json;

        let first = json!({"resources": [{"type": "a", "tag": "db"}], "next": "a/db"});
        let second = json!({"resources": [{"type": "a.b", "tag": "db"}], "next": "a.b/db"});
        let last = json!({"resources": [{"type": "secret", "tag": "x"}]});
        let app = axum::Router::new().fallback(move |RawQuery(query): RawQuery| {
            let page = match query.as_deref() {
                None => first.clone(),
                Some("after=a/db") => second.clone(),
                Some("after=a.b/db") => last.clone(),
                _ => panic!("unexpected query {query:?}"),
            };
            async move { axum::Json(page) }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let writer = Writer::with_client(&base, reqwest::Client::new());
        let ticket = double::ticket(A);
        let resources = writer.list(&ticket, A).await.unwrap();
        assert_eq!(
            resources
                .iter()
                .map(|r| r.kind.as_str())
                .collect::<Vec<_>>(),
            ["a", "a.b", "secret"]
        );

        let app = axum::Router::new().fallback(|| async {
            axum::Json(json!({"resources": [{"type": "a", "tag": "db"}], "next": "a/db"}))
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let writer = Writer::with_client(&base, reqwest::Client::new());
        let error = tokio::time::timeout(Duration::from_secs(5), writer.list(&ticket, A))
            .await
            .expect("the list kept following the repeated cursor")
            .unwrap_err();
        assert!(error.to_string().contains("invalid resource list cursor"));
    }

    #[tokio::test]
    async fn writer_errors_are_plain() {
        let (w, _) = double::writer().await;
        let e = w
            .put(&double::ticket(B), A, Kind::Secret, "db", b"v".to_vec())
            .await
            .unwrap_err();
        assert!(e.to_string().contains("another account"), "{e}");
        let e = w
            .put("forged", A, Kind::Secret, "db", b"v".to_vec())
            .await
            .unwrap_err();
        assert!(e.to_string().contains("three parts"), "{e}");
        let e = w.list(&double::ticket(B), A).await.unwrap_err();
        assert!(e.to_string().contains("another account"), "{e}");
    }

    #[test]
    fn a_ticket_must_name_the_series_host() {
        assert_eq!(audience_of("a").unwrap(), "kbs-a.ontriton.io");
        assert_eq!(audience_of("b2").unwrap(), "kbs-b2.ontriton.io");
        assert!(audience_of("kbs").is_ok() && audience_of("A").is_err());
        check_ticket(&double::ticket(A), "kbs-a.ontriton.io").unwrap();
        let both = serde_json::json!({
            "iss": TICKET_ISSUER, "aud": ["kbs-a.ontriton.io", "kbs-b.ontriton.io"],
        });
        check_ticket(&double::ticket_with(both), "kbs-b.ontriton.io").unwrap();
        // A ticket for another series, and one for the bare name that is no KBS.
        for aud in ["kbs-b.ontriton.io", "kbs.ontriton.io"] {
            let e = check_ticket(&double::ticket_for(A, aud), "kbs-a.ontriton.io").unwrap_err();
            let e = e.to_string();
            assert!(e.contains(aud) && e.contains("kbs-a.ontriton.io"), "{e}");
        }
        let other_issuer = serde_json::json!({"iss": "https://example.org", "aud": AUD});
        let e = check_ticket(&double::ticket_with(other_issuer), AUD).unwrap_err();
        assert!(e.to_string().contains("https://api.ontriton.io"), "{e}");
        let no_audience = serde_json::json!({"iss": TICKET_ISSUER});
        assert!(check_ticket(&double::ticket_with(no_audience), AUD).is_err());
        // Another algorithm, and a ticket longer than the writer reads.
        let claims = double::ticket(A);
        let claims = claims.split('.').nth(1).unwrap();
        let es256 = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","kid":"k","typ":"JWT"}"#);
        let e = check_ticket(&format!("{es256}.{claims}.c2ln"), AUD).unwrap_err();
        assert!(e.to_string().contains("ES384 only"), "{e}");
        let long = format!("{}.{}", double::ticket(A), "a".repeat(MAX_TICKET_LEN));
        assert!(check_ticket(&long, AUD).is_err());
    }

    #[tokio::test]
    async fn a_change_without_an_answer_has_an_unknown_outcome() {
        // This KBS takes the request and never answers.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((socket, _)) = l.accept().await {
                open.push(socket);
            }
        });
        let quick = || {
            let timeout = Duration::from_millis(300);
            reqwest::Client::builder().timeout(timeout).build().unwrap()
        };
        let w = Writer::with_client(&silent, quick());
        let t = double::ticket(A);
        let unknown = |e: &anyhow::Error| e.downcast_ref::<UnknownOutcome>().is_some();
        let e = w.put(&t, A, Kind::Secret, "db", b"v".to_vec()).await;
        let e = e.unwrap_err();
        assert!(unknown(&e), "{e:#}");
        assert!(format!("{e:#}").contains("outcome is unknown"), "{e:#}");
        let e = w.delete(&t, A, Kind::Secret, "db").await.unwrap_err();
        assert!(unknown(&e), "{e:#}");
        // A list changes nothing, so its failure is a plain error.
        assert!(!unknown(&w.list(&t, A).await.unwrap_err()));
        // A request that never left is a plain error too: the KBS holds what it held.
        let refused = Writer::with_client("http://127.0.0.1:1", quick());
        let e = refused.put(&t, A, Kind::Secret, "db", b"v".to_vec()).await;
        assert!(!unknown(&e.unwrap_err()));
        assert!(!unknown(
            &refused.delete(&t, A, Kind::Secret, "db").await.unwrap_err()
        ));
    }

    #[tokio::test]
    async fn a_ticket_for_another_series_is_never_sent() {
        let (w, store) = double::writer().await;
        assert_eq!((w.series(), w.audience()), (double::SERIES, AUD));
        let bare = double::ticket_for(A, "kbs.ontriton.io");
        let e = w
            .put(&bare, A, Kind::Secret, "db", b"v".to_vec())
            .await
            .unwrap_err();
        assert!(e.to_string().contains("needs one for kbs-a"), "{e}");
        assert!(w.list(&bare, A).await.is_err());
        assert!(w.delete(&bare, A, Kind::Secret, "db").await.is_err());
        assert!(store.lock().unwrap().is_empty());
        // No request left: a server that is not there gives the same error.
        let down = Writer::with_client("http://127.0.0.1:1", reqwest::Client::new());
        let e = down.list(&bare, A).await.unwrap_err();
        assert!(e.to_string().contains("needs one for kbs-a"), "{e}");
    }

    /// A writer that answers every request with `status`.
    async fn answering(status: u16) -> Writer {
        let status = axum::http::StatusCode::from_u16(status).unwrap();
        let app = axum::Router::new().fallback(move || async move { status });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        Writer::with_client(&format!("http://{addr}"), reqwest::Client::new())
    }

    #[tokio::test]
    async fn writer_statuses_follow_the_contract() {
        let t = double::ticket(A);
        async fn put(w: &Writer) -> anyhow::Result<()> {
            let t = double::ticket(A);
            w.put(&t, A, Kind::Secret, "db", b"v".to_vec()).await
        }
        let w = answering(404).await;
        let e = put(&w).await.unwrap_err().to_string();
        assert!(e.contains("lacks the resource write endpoint"), "{e}");
        let e = put(&answering(409).await).await.unwrap_err();
        assert!(e.to_string().contains("1000 secrets and image keys"), "{e}");
        assert!(!e.is::<Unconfirmed>() && !e.is::<Busy>(), "{e:#}");
        // A 502 leaves the outcome open for a change, and is a plain error for a list.
        let w = answering(502).await;
        let e = put(&w).await.unwrap_err();
        assert!(e.is::<Unconfirmed>(), "{e:#}");
        assert!(e.to_string().contains("may or may not be stored"), "{e}");
        let e = w.delete(&t, A, Kind::Secret, "db").await.unwrap_err();
        assert!(e.is::<Unconfirmed>(), "{e:#}");
        assert!(e.to_string().contains("did not confirm the delete"), "{e}");
        let e = w.list(&t, A).await.unwrap_err();
        assert!(!e.is::<Unconfirmed>() && e.to_string().contains("could not list"));
        // The front proxy's 504 and 408 leave the outcome open in the same way.
        for proxy in [504, 408] {
            let w = answering(proxy).await;
            let e = put(&w).await.unwrap_err();
            assert!(e.is::<Unconfirmed>(), "{proxy}: {e:#}");
            let e = w.delete(&t, A, Kind::Secret, "db").await.unwrap_err();
            assert!(e.is::<Unconfirmed>(), "{proxy}: {e:#}");
            let e = w.list(&t, A).await.unwrap_err();
            assert!(!e.is::<Unconfirmed>() && e.to_string().contains("could not list"));
        }
        // A 503 means nothing happened, for a PUT and for a DELETE.
        let w = answering(503).await;
        let e = put(&w).await.unwrap_err();
        assert!(e.is::<Busy>() && !e.is::<Unconfirmed>(), "{e:#}");
        assert!(e.to_string().contains("busy and stored nothing"), "{e}");
        let e = w.delete(&t, A, Kind::Secret, "db").await.unwrap_err();
        assert!(e.is::<Busy>(), "{e:#}");
        assert!(e.to_string().contains("busy and deleted nothing"), "{e}");
        let e = w.list(&t, A).await.unwrap_err();
        assert!(
            !e.is::<Busy>() && e.to_string().contains("unexpected status"),
            "{e:#}"
        );
        for other in [400, 500] {
            let e = put(&answering(other).await).await.unwrap_err().to_string();
            assert!(e.contains("unexpected status"), "{other}: {e}");
        }
        // The double stores a value behind a 502 when told to, and a retry then gets 204.
        let (w, store, faults) = double::faulty_writer().await;
        faults
            .bad_gateway
            .store(1, std::sync::atomic::Ordering::Release);
        faults
            .lands
            .store(true, std::sync::atomic::Ordering::Release);
        assert!(put(&w).await.unwrap_err().is::<Unconfirmed>());
        put(&w).await.unwrap();
        assert_eq!(store.lock().unwrap().len(), 1);
        assert_eq!(faults.puts.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn bad_input_never_reaches_the_kbs() {
        let w = Writer::with_client("http://127.0.0.1:1", reqwest::Client::new());
        let t = double::ticket(A);
        let big = vec![0u8; MAX_VALUE + 1];
        let e = w.put(&t, A, Kind::Secret, "db", big).await.unwrap_err();
        assert!(e.to_string().contains("at most 262144"), "{e}");
        let e = w
            .put(&t, A, Kind::Secret, "../x", b"v".to_vec())
            .await
            .unwrap_err();
        assert!(e.to_string().contains("must match"), "{e}");
        for other in ["../other", "acct-1"] {
            let e = w.list(&t, other).await.unwrap_err();
            assert!(e.to_string().contains("lowercase UUID"), "{e}");
        }
    }

    #[tokio::test]
    async fn the_writer_stores_an_empty_value_and_an_image_key() {
        let (w, store) = double::writer().await;
        let t = double::ticket(A);
        w.put(&t, A, Kind::Secret, "empty", vec![]).await.unwrap();
        w.put(&t, A, Kind::ImageKey, "img", b"k".to_vec())
            .await
            .unwrap();
        let store = store.lock().unwrap();
        let key = |kind: &str, tag: &str| (A.to_owned(), kind.to_owned(), tag.to_owned());
        assert!(store[&key("secret", "empty")].is_empty());
        assert_eq!(store[&key("image-key", "img")], b"k");
    }

    #[tokio::test]
    async fn put_sends_a_256_kib_value() {
        let (writer, store) = double::writer().await;
        let value = vec![0xAB; 256 * 1024];
        writer
            .put(&double::ticket(A), A, Kind::Secret, "db", value.clone())
            .await
            .unwrap();
        assert_eq!(
            store.lock().unwrap()[&(A.into(), "secret".into(), "db".into())],
            value
        );
    }

    #[tokio::test]
    async fn put_reports_the_kbs_http_413() {
        let app = axum::Router::new().route(
            "/triton/v1/resource/{owner}/secret/db",
            axum::routing::put(|| async { StatusCode::PAYLOAD_TOO_LARGE }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let writer = Writer::with_client(&base, reqwest::Client::new());
        let error = writer
            .put(&double::ticket(A), A, Kind::Secret, "db", vec![1])
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "the KBS refused secret db with HTTP 413 (Payload Too Large). The maximum value size is 256 KiB"
        );
    }

    #[test]
    fn tls_accepts_only_a_genesis_leaf_for_the_host() {
        let doc = GenesisDoc::from_canonical_json(GENESIS).unwrap();
        let pem = Certificate::from_der(CA)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap();
        assert_eq!(ca_pub(&pem).unwrap(), doc.ca_pub);
        let algorithms = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        let good = GenesisLeaf {
            ca_pub: doc.ca_pub.clone(),
            host: "kbs-a.ontriton.io".into(),
            leaves: vec![LEAF.to_vec()],
            algorithms,
        };
        good.check(LEAF).unwrap();
        let other_host = GenesisLeaf {
            host: "other.ontriton.io".into(),
            ..good
        };
        assert!(other_host.check(LEAF).is_err());
        let other_ca = GenesisLeaf {
            ca_pub: URL_SAFE_NO_PAD.encode(b"not a key"),
            host: "kbs-a.ontriton.io".into(),
            ..other_host
        };
        assert!(other_ca.check(LEAF).is_err());
        let mut good = GenesisLeaf {
            ca_pub: doc.ca_pub,
            ..other_ca
        };
        let other_leaf: &[u8] = include_bytes!("testdata/other-leaf.der");
        assert!(good.check(other_leaf).is_err());
        // A genesis leaf for the host that this run did not verify is refused.
        for leaves in [vec![], vec![other_leaf.to_vec()]] {
            let unverified = GenesisLeaf { leaves, ..good };
            let err = unverified.check(LEAF).unwrap_err().to_string();
            assert!(err.contains("did not verify"), "{err}");
            good = GenesisLeaf {
                leaves: vec![LEAF.to_vec()],
                ..unverified
            };
        }
        good.check(LEAF).unwrap();
    }
}
