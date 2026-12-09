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
use triton_attest::check_server_name;
use triton_attest::genesis::check_issued_by;
use x509_cert::Certificate;
use x509_cert::der::{DecodePem as _, Encode as _};

use super::http;
use super::verify::{Checked, check_url};

/// The largest value the KBS stores.
pub const MAX_VALUE: usize = 64 * 1024;
/// The writer API path on the KBS listener.
pub const RESOURCE_PATH: &str = "/triton/v1/resource";
const MAX_LIST: usize = 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);

/// The resource types an owner can write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Registry,
    Secret,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Registry => "registry",
            Kind::Secret => "secret",
        }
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
}

/// Resource names: `[a-z0-9][a-z0-9._-]{0,62}`.
pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=63).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(c))
}

/// `kbs:///<owner>/<type>/<name>`, the URI a machine reads the resource with.
pub fn uri(owner: &str, kind: Kind, name: &str) -> String {
    format!("kbs:///{owner}/{}/{name}", kind.as_str())
}

/// A client for the KBS writer API. Each call needs a write ticket from the Triton API.
pub struct Writer {
    base: String,
    http: reqwest::Client,
}

impl Writer {
    /// Connects to the KBS that [`super::verify::establish`] checked. TLS accepts only a leaf
    /// that `checked` verified, so an instance that fails the policy never receives a value.
    pub fn connect(checked: &Checked) -> anyhow::Result<Self> {
        let base = check_url(&checked.url)?;
        let host = reqwest::Url::parse(&base)
            .with_context(|| format!("parse {base}"))?
            .host_str()
            .with_context(|| format!("the KBS URL {base:?} names no host"))?
            .to_owned();
        let verifier = Arc::new(GenesisLeaf {
            ca_pub: ca_pub(&checked.ca_certificate)?,
            host,
            leaves: checked.leaves.clone(),
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        });
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .timeout(TIMEOUT)
            .user_agent(concat!("triton/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self { base, http })
    }

    #[cfg(test)]
    pub(crate) fn with_client(base: &str, http: reqwest::Client) -> Self {
        Self {
            base: base.trim_end_matches('/').to_owned(),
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
        ensure!(!value.is_empty(), "the value is empty");
        ensure!(
            value.len() <= MAX_VALUE,
            "the value is {} bytes; the KBS stores at most {MAX_VALUE} bytes",
            value.len()
        );
        let path = resource_path(owner, Some((kind, name)))?;
        let resp = self.send(Method::PUT, &path, ticket, Some(value)).await?;
        check(resp, Method::PUT, kind, name).await.map(drop)
    }

    /// Deletes `<owner>/<kind>/<name>`. False when the KBS holds no such resource.
    pub async fn delete(
        &self,
        ticket: &str,
        owner: &str,
        kind: Kind,
        name: &str,
    ) -> anyhow::Result<bool> {
        let path = resource_path(owner, Some((kind, name)))?;
        let resp = self.send(Method::DELETE, &path, ticket, None).await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(false);
        }
        check(resp, Method::DELETE, kind, name).await.map(|_| true)
    }

    /// The names of every resource the owner stored.
    pub async fn list(&self, ticket: &str, owner: &str) -> anyhow::Result<Vec<Resource>> {
        let path = resource_path(owner, None)?;
        let resp = self.send(Method::GET, &path, ticket, None).await?;
        let body = check(resp, Method::GET, Kind::Secret, "").await?;
        let list: List = serde_json::from_slice(&body).context("decode the KBS resource list")?;
        Ok(list.resources)
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        ticket: &str,
        body: Option<Vec<u8>>,
    ) -> anyhow::Result<reqwest::Response> {
        let mut auth = reqwest::header::HeaderValue::from_str(&format!("Bearer {ticket}"))
            .context("the write ticket is not a valid header value")?;
        auth.set_sensitive(true);
        let mut req = self
            .http
            .request(method.clone(), format!("{}{path}", self.base))
            .header(reqwest::header::AUTHORIZATION, auth);
        if let Some(b) = body {
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(b);
        }
        req.send()
            .await
            .with_context(|| format!("{method} {}{path}", self.base))
    }
}

fn resource_path(owner: &str, item: Option<(Kind, &str)>) -> anyhow::Result<String> {
    ensure!(
        crate::machine::api::valid_account(owner),
        "owner {owner:?} is not a valid account ID"
    );
    match item {
        None => Ok(format!("{RESOURCE_PATH}/{owner}")),
        Some((kind, name)) => {
            ensure!(
                valid_name(name),
                "the name {name:?} must match [a-z0-9][a-z0-9._-]{{0,62}}"
            );
            Ok(format!("{RESOURCE_PATH}/{owner}/{}/{name}", kind.as_str()))
        }
    }
}

/// Turns the writer's status codes into plain errors and returns the body of a success.
async fn check(
    resp: reqwest::Response,
    method: Method,
    kind: Kind,
    name: &str,
) -> anyhow::Result<Vec<u8>> {
    let status = resp.status();
    if status.is_success() {
        return http::read_bounded(resp, MAX_LIST).await;
    }
    let what = if name.is_empty() {
        "the resource list".to_owned()
    } else {
        format!("{} {name}", kind.as_str())
    };
    match status {
        StatusCode::UNAUTHORIZED => {
            bail!(
                "the KBS refused the write ticket for {what}; it may have expired, so run the command again"
            )
        }
        StatusCode::FORBIDDEN => {
            bail!("the KBS refused {method} {what}: the ticket is for another account")
        }
        StatusCode::NOT_FOUND => {
            bail!(
                "the KBS answered 404 for {method} {what}; this KBS release may not accept writes"
            )
        }
        StatusCode::PAYLOAD_TOO_LARGE => {
            bail!("the KBS refused {what}: the value is larger than {MAX_VALUE} bytes")
        }
        s => bail!("{method} {what}: the KBS answered {s}"),
    }
}

/// The base64url SPKI of a PEM certificate, as the genesis doc writes `ca_pub`.
fn ca_pub(pem: &str) -> anyhow::Result<String> {
    let cert = Certificate::from_pem(pem.as_bytes()).context("parse the genesis CA certificate")?;
    let spki = cert.tbs_certificate().subject_public_key_info().to_der()?;
    Ok(URL_SAFE_NO_PAD.encode(spki))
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

/// An in-process double of the KBS writer API, over plain HTTP. A ticket is `ticket:<owner>`.
#[cfg(test)]
pub(crate) mod double {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use axum::body::Bytes;
    use axum::extract::{DefaultBodyLimit, Path, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, put};
    use axum::{Json, Router};

    use super::{MAX_VALUE, valid_name};

    /// What the double stores: `(owner, type, tag)` → value.
    pub(crate) type Store = Arc<Mutex<BTreeMap<(String, String, String), Vec<u8>>>>;

    pub(crate) fn ticket(owner: &str) -> String {
        format!("ticket:{owner}")
    }

    fn owner_of(h: &HeaderMap) -> Result<String, StatusCode> {
        h.get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer ticket:"))
            .map(str::to_owned)
            .ok_or(StatusCode::UNAUTHORIZED)
    }

    fn checked(h: &HeaderMap, owner: &str, kind: &str, tag: &str) -> Result<(), StatusCode> {
        if owner_of(h)? != owner {
            return Err(StatusCode::FORBIDDEN);
        }
        if !matches!(kind, "registry" | "secret") || !valid_name(tag) {
            return Err(StatusCode::NOT_FOUND);
        }
        Ok(())
    }

    pub(crate) async fn serve() -> (String, Store) {
        let store = Store::default();
        let app = Router::new()
            .route(
                "/triton/v1/resource/{owner}/{kind}/{tag}",
                put(
                    |State(s): State<Store>,
                     Path((o, k, t)): Path<(String, String, String)>,
                     h: HeaderMap,
                     body: Bytes| async move {
                        checked(&h, &o, &k, &t)?;
                        if body.len() > MAX_VALUE {
                            return Err(StatusCode::PAYLOAD_TOO_LARGE);
                        }
                        s.lock().unwrap().insert((o, k, t), body.to_vec());
                        Ok(StatusCode::NO_CONTENT)
                    },
                )
                .delete(
                    |State(s): State<Store>,
                     Path((o, k, t)): Path<(String, String, String)>,
                     h: HeaderMap| async move {
                        checked(&h, &o, &k, &t)?;
                        match s.lock().unwrap().remove(&(o, k, t)) {
                            Some(_) => Ok(StatusCode::NO_CONTENT),
                            None => Err(StatusCode::NOT_FOUND),
                        }
                    },
                ),
            )
            .route(
                "/triton/v1/resource/{owner}",
                get(
                    |State(s): State<Store>, Path(o): Path<String>, h: HeaderMap| async move {
                        if owner_of(&h)? != o {
                            return Err(StatusCode::FORBIDDEN);
                        }
                        let resources: Vec<_> = s
                            .lock()
                            .unwrap()
                            .keys()
                            .filter(|(owner, _, _)| *owner == o)
                            .map(|(_, k, t)| serde_json::json!({"type": k, "tag": t}))
                            .collect();
                        Ok(Json(serde_json::json!({ "resources": resources })))
                    },
                ),
            )
            .layer(DefaultBodyLimit::max(2 * MAX_VALUE))
            .with_state(store.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://{addr}"), store)
    }

    pub(crate) async fn writer() -> (super::Writer, Store) {
        let (base, store) = serve().await;
        (
            super::Writer::with_client(&base, reqwest::Client::new()),
            store,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kbs::verify::tests::{CA, GENESIS, LEAF};
    use triton_attest::GenesisRecord;
    use x509_cert::der::{Decode as _, EncodePem as _, pem::LineEnding};

    const A: &str = "6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10";
    const B: &str = "0b7d3c2a-1e4f-4a8b-9c6d-5e2f1a0b3c4d";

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
        assert_eq!(uri(A, Kind::Secret, "x"), format!("kbs:///{A}/secret/x"));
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
        w.put(&t, A, Kind::Registry, "auth", b"{}".to_vec())
            .await
            .unwrap();
        assert_eq!(
            store.lock().unwrap()[&(A.into(), "secret".into(), "db".into())],
            b"v2"
        );
        let mut l = w.list(&t, A).await.unwrap();
        l.sort_by(|a, b| a.tag.cmp(&b.tag));
        assert_eq!(
            l,
            vec![
                Resource {
                    kind: "registry".into(),
                    tag: "auth".into()
                },
                Resource {
                    kind: "secret".into(),
                    tag: "db".into()
                }
            ]
        );
        assert!(w.delete(&t, A, Kind::Secret, "db").await.unwrap());
        assert!(!w.delete(&t, A, Kind::Secret, "db").await.unwrap());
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
        assert!(e.to_string().contains("ticket"), "{e}");
        let e = w.list(&double::ticket(B), A).await.unwrap_err();
        assert!(e.to_string().contains("another account"), "{e}");
    }

    #[tokio::test]
    async fn bad_input_never_reaches_the_kbs() {
        let w = Writer::with_client("http://127.0.0.1:1", reqwest::Client::new());
        let t = double::ticket(A);
        let big = vec![0u8; MAX_VALUE + 1];
        let e = w.put(&t, A, Kind::Secret, "db", big).await.unwrap_err();
        assert!(e.to_string().contains("at most 65536"), "{e}");
        let e = w.put(&t, A, Kind::Secret, "db", vec![]).await.unwrap_err();
        assert!(e.to_string().contains("empty"), "{e}");
        let e = w
            .put(&t, A, Kind::Secret, "../x", b"v".to_vec())
            .await
            .unwrap_err();
        assert!(e.to_string().contains("must match"), "{e}");
        let e = w.list(&t, "../other").await.unwrap_err();
        assert!(e.to_string().contains("account ID"), "{e}");
        // The largest value passes the local check.
        let e = w
            .put(&t, A, Kind::Secret, "db", vec![0u8; MAX_VALUE])
            .await
            .unwrap_err();
        assert!(e.to_string().contains("PUT"), "{e}");
    }

    #[test]
    fn tls_accepts_only_a_genesis_leaf_for_the_host() {
        let record = GenesisRecord::from_json(GENESIS).unwrap();
        let pem = Certificate::from_der(CA)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap();
        assert_eq!(ca_pub(&pem).unwrap(), record.doc.ca_pub);
        let algorithms = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        let good = GenesisLeaf {
            ca_pub: record.doc.ca_pub.clone(),
            host: "kbs.ontriton.io".into(),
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
            host: "kbs.ontriton.io".into(),
            ..other_host
        };
        assert!(other_ca.check(LEAF).is_err());
        let mut good = GenesisLeaf {
            ca_pub: record.doc.ca_pub,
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
