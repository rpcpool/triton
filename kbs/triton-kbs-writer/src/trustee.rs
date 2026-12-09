//! The client for Trustee's admin resource API on loopback. It writes, deletes and lists names.
//! It has no call that reads a resource value: Trustee serves values only to attested guests.

use std::net::SocketAddr;
use std::time::Duration;

use axum::body::{Body, Bytes, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::admin::AdminKey;
use crate::api::Resource;

/// The largest name list that the writer reads from Trustee.
const MAX_LIST: usize = 4 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("Trustee is unreachable: {0}")]
    Unreachable(String),
    #[error("Trustee answered {0}")]
    Status(StatusCode),
    #[error("Trustee answered a bad name list")]
    BadList,
}

pub struct Trustee {
    addr: SocketAddr,
    admin: AdminKey,
    timeout: Duration,
}

impl Trustee {
    pub fn new(addr: SocketAddr, admin: AdminKey) -> Self {
        Self {
            addr,
            admin,
            timeout: Duration::from_secs(10),
        }
    }

    /// Stores `value` under `resource`, replacing any stored value.
    pub async fn put(&self, resource: &Resource, value: Bytes, now: i64) -> Result<(), StoreError> {
        self.call(Method::POST, &resource.trustee_path(), value, now)
            .await
            .map(drop)
    }

    /// Deletes `resource`. Trustee treats a missing resource as deleted.
    pub async fn delete(&self, resource: &Resource, now: i64) -> Result<(), StoreError> {
        self.call(Method::DELETE, &resource.trustee_path(), Bytes::new(), now)
            .await
            .map(drop)
    }

    /// Every stored resource name, as `<repo>/<type>/<tag>`.
    pub async fn list(&self, now: i64) -> Result<Vec<String>, StoreError> {
        let body = self
            .call(Method::GET, "/kbs/v0/resource", Bytes::new(), now)
            .await?;
        serde_json::from_slice(&body).map_err(|_| StoreError::BadList)
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Bytes,
        now: i64,
    ) -> Result<Bytes, StoreError> {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, self.addr.to_string())
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", self.admin.token(now)),
            )
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(Body::from(body))
            .map_err(|e| StoreError::Unreachable(e.to_string()))?;
        let (status, body) = timeout(self.timeout, self.send(request))
            .await
            .map_err(|_| StoreError::Unreachable("timeout".into()))??;
        if status != StatusCode::OK {
            return Err(StoreError::Status(status));
        }
        Ok(body)
    }

    async fn send(&self, request: Request<Body>) -> Result<(StatusCode, Bytes), StoreError> {
        let err = |e: &dyn std::fmt::Display| StoreError::Unreachable(e.to_string());
        let tcp = TcpStream::connect(self.addr).await.map_err(|e| err(&e))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .map_err(|e| err(&e))?;
        let conn = tokio::spawn(conn);
        let result = async {
            let response = sender.send_request(request).await.map_err(|e| err(&e))?;
            let status = response.status();
            let body = to_bytes(Body::new(response.into_body()), MAX_LIST)
                .await
                .map_err(|e| err(&e))?;
            Ok((status, body))
        }
        .await;
        conn.abort();
        result
    }
}
