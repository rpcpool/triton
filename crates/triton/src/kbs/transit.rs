//! Native Transit requests for KBS trust signing.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Certificate, Client, Url};
use zeroize::{Zeroize as _, Zeroizing};

const MAX_TOKEN: usize = 16 * 1024;
const MAX_CA_BUNDLE: usize = 1024 * 1024;
const MAX_RESPONSE: usize = 16 * 1024;

pub(super) struct Transit {
    client: Client,
    address: Url,
}

impl Transit {
    pub(super) fn from_environment() -> anyhow::Result<Self> {
        let address = std::env::var("VAULT_ADDR")
            .map_err(|_| anyhow!("set VAULT_ADDR to the HTTPS origin of the Transit server"))?;
        let address = https_origin(&address)?;
        let token = session_token(std::env::var("VAULT_TOKEN"), std::env::home_dir)?;
        let namespace = match std::env::var("VAULT_NAMESPACE") {
            Ok(namespace) => Some(namespace),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => bail!("VAULT_NAMESPACE is not UTF-8"),
        };
        let ca = std::env::var_os("VAULT_CACERT")
            .filter(|path| !path.is_empty())
            .map(|path| read_file(Path::new(&path), MAX_CA_BUNDLE))
            .transpose()
            .context("read the CA bundle from VAULT_CACERT")?;
        Self::with_origin(address, &token, namespace.as_deref(), ca.as_deref())
    }

    fn with_origin(
        address: Url,
        token: &str,
        namespace: Option<&str>,
        ca: Option<&[u8]>,
    ) -> anyhow::Result<Self> {
        let token = token.trim();
        ensure!(
            !token.is_empty()
                && token.len() <= MAX_TOKEN
                && token.bytes().all(|byte| byte.is_ascii_graphic()),
            "invalid Transit token"
        );
        let mut token =
            HeaderValue::from_str(token).map_err(|_| anyhow!("invalid Transit token"))?;
        token.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert("x-vault-token", token);
        if let Some(namespace) = namespace.filter(|value| !value.is_empty()) {
            let mut value = HeaderValue::from_str(namespace)
                .map_err(|_| anyhow!("invalid VAULT_NAMESPACE header value"))?;
            value.set_sensitive(true);
            headers.insert("x-vault-namespace", value);
        }
        let mut builder = Client::builder()
            .https_only(address.scheme() == "https")
            .default_headers(headers)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never());
        if let Some(ca) = ca {
            let roots = Certificate::from_pem_bundle(ca)
                .map_err(|_| anyhow!("invalid PEM certificate bundle in VAULT_CACERT"))?;
            ensure!(!roots.is_empty(), "VAULT_CACERT contains no certificates");
            builder = builder.tls_built_in_root_certs(false);
            for root in roots {
                builder = builder.add_root_certificate(root);
            }
        }
        let client = builder.build().context("build the Transit HTTP client")?;
        Ok(Self { client, address })
    }

    pub(super) async fn sign(
        &self,
        key: &str,
        version: u32,
        message: &[u8],
    ) -> anyhow::Result<String> {
        #[derive(serde::Deserialize)]
        struct Answer {
            data: Signature,
        }
        #[derive(serde::Deserialize)]
        struct Signature {
            signature: String,
        }
        let endpoint = self.address.join(&format!("/v1/transit/sign/{key}"))?;
        let response = self
            .client
            .post(endpoint)
            .json(&serde_json::json!({
                "hash_algorithm": "sha2-384",
                "input": STANDARD.encode(message),
                "key_version": version,
                "marshaling_algorithm": "jws",
                "prehashed": false,
            }))
            .send()
            .await
            .map_err(|err| {
                if err.is_timeout() {
                    anyhow!("the Transit signing request timed out")
                } else {
                    anyhow!("the Transit signing request failed")
                }
            })?;
        ensure!(
            response.status().is_success(),
            "Transit signing returned HTTP {}",
            response.status().as_u16()
        );
        let body = super::http::read_bounded(response, MAX_RESPONSE)
            .await
            .map_err(|_| {
                anyhow!("failed to read the Transit response within {MAX_RESPONSE} bytes")
            })?;
        let answer: Answer = serde_json::from_slice(&body)
            .map_err(|_| anyhow!("the Transit response has no valid signature field"))?;
        Ok(answer.data.signature)
    }

    #[cfg(test)]
    pub(super) fn at_fixture(address: Url, token: &str, namespace: &str) -> anyhow::Result<Self> {
        Self::with_origin(address, token, Some(namespace), None)
    }
}

fn https_origin(address: &str) -> anyhow::Result<Url> {
    let invalid = || anyhow!("VAULT_ADDR must be an HTTPS origin without credentials or a path");
    let address = Url::parse(address).map_err(|_| invalid())?;
    if address.scheme() != "https"
        || address.host().is_none()
        || !address.username().is_empty()
        || address.password().is_some()
        || address.path() != "/"
        || address.query().is_some()
        || address.fragment().is_some()
    {
        return Err(invalid());
    }
    Ok(address)
}

fn session_token(
    env: Result<String, std::env::VarError>,
    home_dir: impl FnOnce() -> Option<PathBuf>,
) -> anyhow::Result<Zeroizing<String>> {
    match env {
        Ok(token) if !token.is_empty() => Ok(Zeroizing::new(token)),
        Ok(_) | Err(std::env::VarError::NotPresent) => {
            let path = home_dir()
                .context("can't locate the home directory for ~/.vault-token")?
                .join(".vault-token");
            let bytes = read_file(&path, MAX_TOKEN)
                .context("read the cached session in ~/.vault-token or set VAULT_TOKEN")?;
            match String::from_utf8(bytes) {
                Ok(token) => Ok(Zeroizing::new(token)),
                Err(err) => {
                    let mut raw = err.into_bytes();
                    raw.zeroize();
                    bail!("~/.vault-token is not UTF-8");
                }
            }
        }
        Err(std::env::VarError::NotUnicode(_)) => bail!("VAULT_TOKEN is not UTF-8"),
    }
}

fn read_file(path: &Path, max: usize) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= max, "file exceeds {max} bytes");
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_must_be_an_https_origin() {
        assert!(https_origin("https://signer.example:8200/").is_ok());
        for invalid in [
            "http://127.0.0.1:8200",
            "https://mock-token@signer.example",
            "https://signer.example/mock-token",
            "https://signer.example?mock-token",
            "https://signer.example#mock-token",
        ] {
            let err = https_origin(invalid).unwrap_err().to_string();
            assert!(err.contains("must be an HTTPS origin"), "{err}");
            assert!(!err.contains("mock-token"), "{err}");
        }
    }

    #[test]
    fn ca_bundle_must_contain_certificates() {
        let address = https_origin("https://signer.example").unwrap();
        let error =
            Transit::with_origin(address.clone(), "fixture-token", None, Some(b"invalid-pem"))
                .err()
                .unwrap();
        assert!(error.to_string().contains("VAULT_CACERT"));

        // A valid PEM bundle builds cleanly with built-in roots disabled.
        let ca_pem = include_bytes!("../../../triton-attest/tests/data/test-ark.pem");
        assert!(Transit::with_origin(address, "fixture-token", None, Some(ca_pem)).is_ok());
    }

    #[test]
    fn the_session_uses_the_environment_before_the_bounded_cache_file() {
        let token = session_token(Ok("env-fixture".into()), || panic!("read the cache"));
        assert_eq!(token.unwrap().as_str(), "env-fixture");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".vault-token");
        let from_cache = || {
            session_token(Err(std::env::VarError::NotPresent), || {
                Some(dir.path().to_owned())
            })
        };
        std::fs::write(&path, "cache-fixture").unwrap();
        assert_eq!(from_cache().unwrap().as_str(), "cache-fixture");
        std::fs::write(&path, vec![b'a'; MAX_TOKEN + 1]).unwrap();
        assert!(format!("{:#}", from_cache().unwrap_err()).contains("file exceeds"));
    }

    #[tokio::test]
    async fn a_redirect_does_not_replay_the_signing_request() {
        use axum::http::StatusCode;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let hits = Arc::new(AtomicUsize::new(0));
        let probe = Arc::clone(&hits);
        let app = axum::Router::new()
            .route(
                "/v1/transit/sign/example-approval",
                axum::routing::post(|| async {
                    axum::response::Redirect::temporary("/redirected")
                }),
            )
            .route(
                "/redirected",
                axum::routing::post(move || async move {
                    probe.fetch_add(1, Ordering::SeqCst);
                    StatusCode::FORBIDDEN
                }),
            );
        let address = crate::test_support::serve(app).await.parse().unwrap();
        let transit = Transit::at_fixture(address, "fixture-token", "test-namespace").unwrap();
        let err = transit
            .sign("example-approval", 1, b"fixture")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("HTTP 307"));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }
}
