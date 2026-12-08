//! Forwards the KBS protocol paths from the public TLS listener to Trustee on loopback.
//! Only an allowlist of methods and paths passes; every other request gets 404 here.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// Request headers that reach Trustee. Everything else is dropped.
const REQUEST_HEADERS: [header::HeaderName; 4] = [
    header::ACCEPT,
    header::AUTHORIZATION,
    header::CONTENT_TYPE,
    header::COOKIE,
];

/// Response headers that reach the client. Everything else is dropped.
const RESPONSE_HEADERS: [header::HeaderName; 3] = [
    header::CONTENT_TYPE,
    header::SET_COOKIE,
    header::WWW_AUTHENTICATE,
];

/// Bounds on the forwarded requests.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// The largest request body. Larger bodies get 413.
    pub max_request_body: usize,
    /// The largest Trustee response body. Larger bodies get 502.
    pub max_response_body: usize,
    /// Requests in flight to Trustee. The rest get 503. A request takes a slot only after its
    /// body has arrived.
    pub max_in_flight: usize,
    /// Time to receive the request body. Slower clients get 408.
    pub body_timeout: Duration,
    /// Time to connect to Trustee.
    pub connect_timeout: Duration,
    /// Time from connect to the full Trustee response. Slower answers get 504.
    pub response_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_request_body: 256 * 1024,
            max_response_body: 1024 * 1024,
            max_in_flight: 64,
            body_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(2),
            response_timeout: Duration::from_secs(30),
        }
    }
}

struct Proxy {
    upstream: SocketAddr,
    limits: Limits,
    slots: Arc<Semaphore>,
}

/// A router whose fallback forwards allowed requests to `upstream`.
pub fn router(upstream: SocketAddr, limits: Limits) -> Router {
    let proxy = Proxy {
        upstream,
        limits,
        slots: Arc::new(Semaphore::new(limits.max_in_flight)),
    };
    Router::new().fallback(forward).with_state(Arc::new(proxy))
}

/// One path segment of a resource URI: ASCII letters, digits, `.`, `_` and `-`, not `.` or `..`.
fn segment_ok(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The KBS protocol requests that Trustee may see: the RCAR handshake and resource reads.
/// No admin path, no query string and no other method passes.
pub fn allowed(method: &Method, uri: &Uri) -> bool {
    if uri.query().is_some() {
        return false;
    }
    let path = uri.path();
    if *method == Method::POST {
        return path == "/kbs/v0/auth" || path == "/kbs/v0/attest";
    }
    if *method == Method::GET
        && let Some(rest) = path.strip_prefix("/kbs/v0/resource/")
    {
        let parts: Vec<&str> = rest.split('/').collect();
        return parts.len() == 3 && parts.iter().all(|p| segment_ok(p));
    }
    false
}

fn copy_headers(from: &HeaderMap, to: &mut HeaderMap, names: &[header::HeaderName]) {
    for name in names {
        for value in from.get_all(name) {
            to.append(name.clone(), value.clone());
        }
    }
}

async fn forward(State(proxy): State<Arc<Proxy>>, request: Request) -> Response {
    if !allowed(request.method(), request.uri()) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let (parts, body) = request.into_parts();
    let body = match timeout(
        proxy.limits.body_timeout,
        to_bytes(body, proxy.limits.max_request_body),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    let Ok(_permit) = proxy.slots.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(uri) = Uri::builder().path_and_query(parts.uri.path()).build() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let mut upstream = Request::new(Body::from(body));
    *upstream.method_mut() = parts.method;
    *upstream.uri_mut() = uri;
    copy_headers(&parts.headers, upstream.headers_mut(), &REQUEST_HEADERS);
    if let Ok(host) = HeaderValue::from_str(&proxy.upstream.to_string()) {
        upstream.headers_mut().insert(header::HOST, host);
    }
    match timeout(proxy.limits.response_timeout, send(&proxy, upstream)).await {
        Ok(Ok(response)) => response,
        Ok(Err(status)) => status.into_response(),
        Err(_) => StatusCode::GATEWAY_TIMEOUT.into_response(),
    }
}

async fn send(proxy: &Proxy, request: Request) -> Result<Response, StatusCode> {
    let tcp = timeout(
        proxy.limits.connect_timeout,
        TcpStream::connect(proxy.upstream),
    )
    .await
    .map_err(|_| StatusCode::BAD_GATEWAY)?
    .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let conn = tokio::spawn(conn);
    let result = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        let (parts, body) = response.into_parts();
        let body = to_bytes(Body::new(body), proxy.limits.max_response_body)
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        let mut out = Response::new(Body::from(body));
        *out.status_mut() = parts.status;
        copy_headers(&parts.headers, out.headers_mut(), &RESPONSE_HEADERS);
        Ok(out)
    }
    .await;
    conn.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(method: Method, uri: &str) -> bool {
        allowed(&method, &uri.parse().unwrap())
    }

    #[test]
    fn only_the_protocol_paths_pass() {
        assert!(ok(Method::POST, "/kbs/v0/auth"));
        assert!(ok(Method::POST, "/kbs/v0/attest"));
        assert!(ok(Method::GET, "/kbs/v0/resource/repo/type/tag"));
        for (method, uri) in [
            (Method::GET, "/kbs/v0/auth"),
            (Method::POST, "/kbs/v0/auth?x=1"),
            (Method::POST, "/kbs/v0/auth/"),
            (Method::POST, "/kbs/v0/resource/repo/type/tag"),
            (Method::PUT, "/kbs/v0/resource/repo/type/tag"),
            (Method::DELETE, "/kbs/v0/resource/repo/type/tag"),
            (Method::GET, "/kbs/v0/resource/repo/type"),
            (Method::GET, "/kbs/v0/resource/repo/type/tag/x"),
            (Method::GET, "/kbs/v0/resource/repo/../tag"),
            (Method::GET, "/kbs/v0/resource/repo/./tag"),
            (Method::GET, "/kbs/v0/resource/repo//tag"),
            (Method::GET, "/kbs/v0/resource/repo/%2e%2e/tag"),
            (Method::GET, "/kbs/v0/resource/repo/type/tag?version=1"),
            (Method::POST, "/kbs/v0/resource-policy"),
            (Method::GET, "/kbs/v0/resource-policy"),
            (Method::POST, "/kbs/v0/attestation-policy"),
            (Method::GET, "/kbs/v0/reference-value/x"),
            (Method::POST, "/kbs/v0/reference-value"),
            (Method::GET, "/metrics"),
            (Method::GET, "/healthz"),
            (Method::GET, "/"),
        ] {
            assert!(!ok(method.clone(), uri), "{method} {uri}");
        }
    }
}
