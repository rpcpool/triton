//! Client for the Aegis daemon, the registration service of Triton's shred delivery network.

use std::future::Future;
use std::time::Duration;

use anyhow::{Context as _, bail};
use base64::Engine as _;
use serde::Serialize;

/// The Aegis calls the receive loop makes. Tests replace it with a fake.
pub trait Aegis: Send + Sync + 'static {
    fn register(&self, ip: &str) -> impl Future<Output = anyhow::Result<()>> + Send;
    fn heartbeat(&self) -> impl Future<Output = anyhow::Result<()>> + Send;
    fn deregister(&self) -> impl Future<Output = anyhow::Result<()>> + Send;
    /// Asks Aegis to send `nonce` over UDP to the registered IP and port.
    fn verify(&self, nonce: &[u8]) -> impl Future<Output = anyhow::Result<()>> + Send;
}

#[derive(Serialize)]
pub(crate) struct RegisterBody<'a> {
    pub subscriber_id: &'a str,
    pub ip: &'a str,
    pub port: u16,
}

#[derive(Serialize)]
pub(crate) struct SubscriberBody<'a> {
    pub subscriber_id: &'a str,
}

#[derive(Serialize)]
pub(crate) struct VerifyBody<'a> {
    pub subscriber_id: &'a str,
    pub nonce: String,
}

pub struct HttpAegis {
    http: reqwest::Client,
    base_url: String,
    subscriber_id: String,
    port: u16,
}

fn is_loopback(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return ip.is_loopback();
    }
    if let Some(v6) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Ok(ip) = v6.parse::<std::net::Ipv6Addr>()
    {
        return ip.is_loopback();
    }
    false
}

impl HttpAegis {
    pub fn new(base_url: &str, subscriber_id: &str, port: u16) -> anyhow::Result<Self> {
        let base_url = base_url.trim_end_matches('/');
        // The URL can hold a password, so no error shows it.
        let url = reqwest::Url::parse(base_url).context("invalid Aegis server URL")?;
        let https = url.scheme() == "https";
        let local = is_loopback(&url);
        if !url.has_host() || (!https && !(url.scheme() == "http" && local)) {
            bail!(
                "the Aegis server URL must be https://; \
                 plain http:// serves a loopback host only"
            );
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .https_only(https)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            http,
            base_url: base_url.to_owned(),
            subscriber_id: subscriber_id.to_owned(),
            port,
        })
    }

    async fn post(&self, path: &str, body: &impl Serialize) -> anyhow::Result<()> {
        let resp = self
            .http
            .post(format!("{}{path}", self.base_url))
            .json(body)
            .send()
            .await
            .with_context(|| format!("aegis {path}"))?;
        if !resp.status().is_success() {
            bail!("aegis {path}: unexpected status {}", resp.status().as_u16());
        }
        Ok(())
    }

    fn subscriber(&self) -> SubscriberBody<'_> {
        SubscriberBody {
            subscriber_id: &self.subscriber_id,
        }
    }
}

impl Aegis for HttpAegis {
    async fn register(&self, ip: &str) -> anyhow::Result<()> {
        self.post(
            "/v1/register",
            &RegisterBody {
                subscriber_id: &self.subscriber_id,
                ip,
                port: self.port,
            },
        )
        .await
    }

    async fn heartbeat(&self) -> anyhow::Result<()> {
        self.post("/v1/heartbeat", &self.subscriber()).await
    }

    async fn deregister(&self) -> anyhow::Result<()> {
        self.post("/v1/deregister", &self.subscriber()).await
    }

    async fn verify(&self, nonce: &[u8]) -> anyhow::Result<()> {
        let nonce = base64::engine::general_purpose::STANDARD.encode(nonce);
        self.post(
            "/v1/verify",
            &VerifyBody {
                subscriber_id: &self.subscriber_id,
                nonce,
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::routing::post;
    use std::sync::{Arc, Mutex};

    type Seen = Arc<Mutex<Vec<(String, serde_json::Value)>>>;

    async fn serve(status: StatusCode) -> (String, Seen) {
        let seen: Seen = Arc::default();
        let record = |path: &'static str| {
            move |State(seen): State<Seen>, body: axum::Json<serde_json::Value>| async move {
                seen.lock().unwrap().push((path.to_owned(), body.0));
                status
            }
        };
        let app = Router::new()
            .route("/v1/register", post(record("/v1/register")))
            .route("/v1/heartbeat", post(record("/v1/heartbeat")))
            .route("/v1/deregister", post(record("/v1/deregister")))
            .route("/v1/verify", post(record("/v1/verify")))
            .with_state(seen.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}"), seen)
    }

    #[tokio::test]
    async fn sends_the_iris_request_bodies() {
        let (url, seen) = serve(StatusCode::OK).await;
        let aegis = HttpAegis::new(&format!("{url}/"), "node-1", 8001).unwrap();
        aegis.register("203.0.113.10").await.unwrap();
        aegis.heartbeat().await.unwrap();
        aegis.verify(&[1, 2, 3]).await.unwrap();
        aegis.deregister().await.unwrap();
        let seen = seen.lock().unwrap().clone();
        let want = [
            (
                "/v1/register",
                serde_json::json!({ "subscriber_id": "node-1", "ip": "203.0.113.10", "port": 8001 }),
            ),
            (
                "/v1/heartbeat",
                serde_json::json!({ "subscriber_id": "node-1" }),
            ),
            (
                "/v1/verify",
                serde_json::json!({ "subscriber_id": "node-1", "nonce": "AQID" }),
            ),
            (
                "/v1/deregister",
                serde_json::json!({ "subscriber_id": "node-1" }),
            ),
        ];
        assert_eq!(seen.len(), want.len());
        for ((path, body), (want_path, want_body)) in seen.iter().zip(want) {
            assert_eq!((path.as_str(), body), (want_path, &want_body));
        }
    }

    #[tokio::test]
    async fn non_success_status_is_an_error() {
        let (url, _) = serve(StatusCode::NOT_FOUND).await;
        let aegis = HttpAegis::new(&url, "node-1", 8001).unwrap();
        let err = aegis.heartbeat().await.unwrap_err().to_string();
        assert!(err.contains("unexpected status 404"), "{err}");
    }

    #[test]
    fn server_url_must_be_https_or_loopback() {
        for ok in [
            "https://aegis.example",
            "https://aegis.example:8443/",
            "http://127.0.0.1:8080",
            "http://127.9.9.9",
            "http://localhost:8080",
            "http://LOCALHOST",
            "http://[::1]:8080",
        ] {
            HttpAegis::new(ok, "node-1", 8001).unwrap_or_else(|e| panic!("{ok}: {e:#}"));
        }
        for bad in [
            "http://aegis.example",
            "http://aegis.example:443",
            "http://localhost.example",
            "http://127.0.0.1.example",
            "http://10.0.0.1",
            "http://0.0.0.0",
            "http://[::2]",
            "ftp://127.0.0.1",
            "not-a-url",
        ] {
            assert!(HttpAegis::new(bad, "node-1", 8001).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn does_not_follow_redirects() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let target_hits = Arc::new(AtomicUsize::new(0));
        let hits = target_hits.clone();
        let target_app = Router::new().fallback(move || {
            let hits = hits.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }
        });
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(target_listener, target_app).await.unwrap() });

        let dest = format!("http://{target_addr}/v1/heartbeat");
        let redirect_app = Router::new().route(
            "/v1/heartbeat",
            post(move || {
                let dest = dest.clone();
                async move { axum::response::Redirect::temporary(&dest) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, redirect_app).await.unwrap() });

        let aegis = HttpAegis::new(&format!("http://{addr}"), "node-1", 8001).unwrap();
        let err = aegis.heartbeat().await.unwrap_err().to_string();
        assert!(err.contains("unexpected status 307"), "{err}");
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
    }
}
