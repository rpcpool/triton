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

impl HttpAegis {
    pub fn new(base_url: &str, subscriber_id: &str, port: u16) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_owned(),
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
}
