//! The client for Trustee's admin resource API on loopback. It writes, deletes and lists names.
//! It has no call that reads a resource value: Trustee serves values only to attested guests.

use std::future::poll_fn;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use axum::body::{Body, Bytes, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use hyper::body::Body as _;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::admin::AdminKey;
use crate::api::Resource;

/// The largest answer to a write or a delete. Trustee answers both with an empty body.
const MAX_REPLY: usize = 64 * 1024;
/// The longest stored name that can be a writer resource: owner, type and tag with two `/`.
const MAX_NAME: usize = 36 + 1 + 8 + 1 + 63;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("Trustee is unreachable: {0}")]
    Unreachable(String),
    #[error("Trustee answered {0}")]
    Status(StatusCode),
    #[error("Trustee answered a bad name list")]
    BadList,
    #[error("the index stopped taking names")]
    Stopped,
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

    /// The same with another time limit, for the tests.
    #[cfg(test)]
    pub(crate) fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Stores `value` under `resource`, replacing any stored value.
    pub async fn put(&self, resource: &Resource, value: Bytes, now: i64) -> Result<(), StoreError> {
        self.call(Method::POST, &resource.trustee_path(), value, now, None)
            .await
    }

    /// Deletes `resource`. Trustee treats a missing resource as deleted.
    pub async fn delete(&self, resource: &Resource, now: i64) -> Result<(), StoreError> {
        self.call(
            Method::DELETE,
            &resource.trustee_path(),
            Bytes::new(),
            now,
            None,
        )
        .await
    }

    /// Sends every stored name to `names`, as Trustee lists them. Only [`crate::api::reconcile`]
    /// calls this, when the writer starts. The answer is read as a stream, and the names of one
    /// piece wait in memory until `names` takes them.
    pub async fn names(
        &self,
        now: i64,
        names: tokio::sync::mpsc::Sender<String>,
    ) -> Result<(), StoreError> {
        let mut filter = NameFilter::new("");
        self.call(
            Method::GET,
            "/kbs/v0/resource",
            Bytes::new(),
            now,
            Some((&mut filter, &names)),
        )
        .await?;
        filter.finish().map(drop)
    }

    /// Sends one admin request. With `names` the answer goes through the filter to the channel;
    /// without, it is at most `MAX_REPLY` bytes and dropped. The time limit bounds the whole
    /// call, or with `names` each wait for Trustee, so a slow index does not fail the list.
    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Bytes,
        now: i64,
        names: Option<(&mut NameFilter, &tokio::sync::mpsc::Sender<String>)>,
    ) -> Result<(), StoreError> {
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
        if names.is_some() {
            return self.send(request, names).await;
        }
        self.step(self.send(request, None)).await?
    }

    /// Waits for `future` for at most the time limit.
    async fn step<T>(&self, future: impl std::future::Future<Output = T>) -> Result<T, StoreError> {
        timeout(self.timeout, future)
            .await
            .map_err(|_| StoreError::Unreachable("timeout".into()))
    }

    async fn send(
        &self,
        request: Request<Body>,
        names: Option<(&mut NameFilter, &tokio::sync::mpsc::Sender<String>)>,
    ) -> Result<(), StoreError> {
        let err = |e: &dyn std::fmt::Display| StoreError::Unreachable(e.to_string());
        let tcp = self
            .step(TcpStream::connect(self.addr))
            .await?
            .map_err(|e| err(&e))?;
        let (mut sender, conn) = self
            .step(hyper::client::conn::http1::handshake(TokioIo::new(tcp)))
            .await?
            .map_err(|e| err(&e))?;
        let conn = tokio::spawn(conn);
        let result = async {
            let response = self
                .step(sender.send_request(request))
                .await?
                .map_err(|e| err(&e))?;
            if response.status() != StatusCode::OK {
                return Err(StoreError::Status(response.status()));
            }
            let mut body = response.into_body();
            let Some((filter, names)) = names else {
                return to_bytes(Body::new(body), MAX_REPLY)
                    .await
                    .map(drop)
                    .map_err(|e| err(&e));
            };
            while let Some(frame) = self
                .step(poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)))
                .await?
            {
                if let Some(data) = frame.map_err(|e| err(&e))?.data_ref() {
                    filter.feed(data)?;
                }
                // The index takes the names at its own pace. Only the waits for Trustee have a limit.
                for name in filter.take() {
                    names.send(name).await.map_err(|_| StoreError::Stopped)?;
                }
            }
            Ok(())
        }
        .await;
        conn.abort();
        result
    }
}

/// Reads a JSON array of strings in pieces and keeps the strings that start with a prefix:
/// `<owner>/` for one owner, or nothing for every name. A string longer than a resource name
/// is dropped as it is read.
pub(crate) struct NameFilter {
    prefix: String,
    kept: Vec<String>,
    /// The bytes of the string being read. `None` between strings.
    name: Option<Vec<u8>>,
    /// The string being read cannot be a resource name: it has an escape or is too long.
    skip: bool,
    escape: bool,
    opened: bool,
    closed: bool,
}

impl NameFilter {
    /// A filter for the names of `owner`. An empty owner keeps every name.
    pub(crate) fn new(owner: &str) -> Self {
        let prefix = if owner.is_empty() {
            String::new()
        } else {
            format!("{owner}/")
        };
        Self {
            prefix,
            kept: Vec::new(),
            name: None,
            skip: false,
            escape: false,
            opened: false,
            closed: false,
        }
    }

    pub(crate) fn feed(&mut self, data: &[u8]) -> Result<(), StoreError> {
        for &b in data {
            let Some(name) = &mut self.name else {
                match b {
                    b'[' if !self.opened => self.opened = true,
                    b']' if self.opened && !self.closed => self.closed = true,
                    b'"' if self.opened && !self.closed => {
                        self.name = Some(Vec::new());
                        self.skip = false;
                    }
                    b',' if self.opened && !self.closed => {}
                    b' ' | b'\t' | b'\r' | b'\n' => {}
                    _ => return Err(StoreError::BadList),
                }
                continue;
            };
            if self.escape {
                self.escape = false;
            } else if b == b'\\' {
                self.escape = true;
                self.skip = true;
            } else if b == b'"' {
                if !self.skip && name.starts_with(self.prefix.as_bytes()) {
                    let name = String::from_utf8(std::mem::take(name));
                    self.kept.push(name.map_err(|_| StoreError::BadList)?);
                }
                self.name = None;
            } else if !self.skip {
                name.push(b);
                if name.len() > MAX_NAME {
                    self.skip = true;
                    name.clear();
                }
            }
        }
        Ok(())
    }

    /// The names kept so far. The filter keeps none of them.
    pub(crate) fn take(&mut self) -> Vec<String> {
        std::mem::take(&mut self.kept)
    }

    pub(crate) fn finish(self) -> Result<Vec<String>, StoreError> {
        if self.closed && self.name.is_none() {
            Ok(self.kept)
        } else {
            Err(StoreError::BadList)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: &str = "00000000-0000-4000-8000-000000000001";

    fn filter(pieces: &[&[u8]]) -> Result<Vec<String>, StoreError> {
        let mut f = NameFilter::new(OWNER);
        for p in pieces {
            f.feed(p)?;
        }
        f.finish()
    }

    #[test]
    fn the_filter_keeps_one_owner_from_a_list_in_pieces() {
        let other = "00000000-0000-4000-8000-000000000002";
        let list = serde_json::to_vec(&[
            format!("{other}/secret/a"),
            format!("{OWNER}/secret/a"),
            "default/key/1".to_string(),
            format!("{OWNER}/secret/q\"uote"),
            format!("{OWNER}/secret/{}", "x".repeat(200)),
            format!("{OWNER}/registry/auth"),
            format!("{OWNER}0/secret/b"),
        ])
        .unwrap();
        let want = vec![
            format!("{OWNER}/secret/a"),
            format!("{OWNER}/registry/auth"),
        ];
        assert_eq!(filter(&[&list]).unwrap(), want);
        // Every split point gives the same names.
        for at in 0..list.len() {
            assert_eq!(filter(&[&list[..at], &list[at..]]).unwrap(), want, "{at}");
        }
        let bytes: Vec<&[u8]> = list.chunks(1).collect();
        assert_eq!(filter(&bytes).unwrap(), want);
        assert_eq!(filter(&[b" [ ]\n"]).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn the_filter_refuses_what_is_not_a_whole_array_of_strings() {
        for bad in [
            &b""[..],
            b"[",
            b"[\"a\"",
            b"[\"a",
            b"{\"a\":1}",
            b"[1]",
            b"[null]",
            b"[\"a\"]]",
            b"[\"a\"][",
            b"\"a\"",
            b"[\"a\"] x",
        ] {
            assert!(
                matches!(filter(&[bad]), Err(StoreError::BadList)),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn the_filter_holds_only_the_owner_names_of_a_list_over_4_mib() {
        let mut f = NameFilter::new(OWNER);
        f.feed(b"[").unwrap();
        let other = format!(
            "\"00000000-0000-4000-8000-000000000002/secret/{}\",",
            "t".repeat(63)
        );
        let mut fed = 1;
        while fed < 5 * 1024 * 1024 {
            f.feed(other.as_bytes()).unwrap();
            fed += other.len();
        }
        f.feed(format!("\"{OWNER}/secret/mine\"]").as_bytes())
            .unwrap();
        assert_eq!(f.finish().unwrap(), vec![format!("{OWNER}/secret/mine")]);
    }
}
