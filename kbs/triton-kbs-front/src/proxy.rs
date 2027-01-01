//! Forwards the KBS protocol paths from the public TLS listener to Trustee on loopback, and the
//! writer API under `/triton/v1/` to `triton-kbs-writer`. Only an allowlist of methods and paths
//! passes; every other request, Trustee's admin API included, gets 404 here.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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

/// The customer's signature for a protected secret. It reaches the writer and never Trustee.
const SIGNATURE: header::HeaderName = header::HeaderName::from_static("triton-signature");

/// Response headers that reach the client. Everything else is dropped.
const RESPONSE_HEADERS: [header::HeaderName; 3] = [
    header::CONTENT_TYPE,
    header::SET_COOKIE,
    header::WWW_AUTHENTICATE,
];

/// Paths of the handoff listener and of the release chain. The proxy answers 404 for them and
/// never forwards them, so no upstream can take these names.
pub const RESERVED_HANDOFF_PREFIX: &str = "/.well-known/triton-kbs/handoff";
pub const RESERVED_CHAIN_PATH: &str = "/.well-known/triton-kbs/chain";

/// Bounds on the forwarded requests.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// The largest request body. Larger bodies get 413.
    pub max_request_body: usize,
    /// The largest request body for the writer: one resource value.
    pub max_writer_body: usize,
    /// The largest upstream response body. Larger bodies get 502.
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
            max_request_body: 512 * 1024,
            max_writer_body: 256 * 1024,
            max_response_body: 1024 * 1024,
            max_in_flight: 512,
            body_timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(2),
            response_timeout: Duration::from_secs(30),
        }
    }
}

/// The loopback services behind the proxy.
#[derive(Debug, Clone, Copy)]
pub struct Upstreams {
    pub trustee: SocketAddr,
    pub writer: SocketAddr,
}

struct Proxy {
    upstreams: Upstreams,
    limits: Limits,
    slots: Arc<Semaphore>,
    /// Counts writer requests. The count is the request ID in the audit line.
    writer_requests: AtomicU64,
}

/// A router whose fallback forwards allowed requests to Trustee or the writer.
pub fn router(upstreams: Upstreams, limits: Limits) -> Router {
    let proxy = Proxy {
        upstreams,
        limits,
        slots: Arc::new(Semaphore::new(limits.max_in_flight)),
        writer_requests: AtomicU64::new(1),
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

/// True for a reserved path: the handoff prefix and anything under it, or the chain path.
pub fn reserved(uri: &Uri) -> bool {
    let path = uri.path();
    let under = |prefix: &str| {
        path.strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    under(RESERVED_HANDOFF_PREFIX) || under(RESERVED_CHAIN_PATH)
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

/// The usage totals of every owner. The writer answers a usage ticket alone.
const USAGE_PATH: &str = "/triton/v1/usage";

/// Allows the paths of the writer. The list and the usage take a cursor, and no other path a query.
pub fn writer_allowed(method: &Method, uri: &Uri) -> bool {
    if uri.path() == USAGE_PATH {
        return *method == Method::GET && uri.query().is_none_or(usage_query_allowed);
    }
    let Some(rest) = uri.path().strip_prefix("/triton/v1/") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    if !parts.iter().all(|p| segment_ok(p)) {
        return false;
    }
    if let (["resource", _], Some(query)) = (&parts[..], uri.query()) {
        return *method == Method::GET && list_query_allowed(query);
    }
    let methods: &[Method] = match parts[..] {
        ["resource" | "approval" | "holder" | "group", _] => &[Method::GET],
        ["resource" | "approval", _, _, _] => &[Method::PUT, Method::DELETE],
        ["group", _, _] => &[Method::PUT],
        ["machine", _, _, _, _] => &[Method::DELETE],
        _ => &[],
    };
    uri.query().is_none() && methods.contains(method)
}

/// A cursor of the usage: an owner, which the writer checks in full.
fn usage_query_allowed(query: &str) -> bool {
    let after = query.strip_prefix("after=");
    after.is_some_and(|owner| owner.len() == 36 && segment_ok(owner))
}

fn list_query_allowed(query: &str) -> bool {
    let Some(cursor) = query.strip_prefix("after=") else {
        return false;
    };
    cursor
        .split_once('/')
        .or_else(|| cursor.split_once("%2F"))
        .or_else(|| cursor.split_once("%2f"))
        .is_some_and(|(kind, tag)| [kind, tag].iter().all(|s| s.len() <= 63 && segment_ok(s)))
}

fn copy_headers(from: &HeaderMap, to: &mut HeaderMap, names: &[header::HeaderName]) {
    for name in names {
        for value in from.get_all(name) {
            to.append(name.clone(), value.clone());
        }
    }
}

async fn forward(State(proxy): State<Arc<Proxy>>, request: Request) -> Response {
    if reserved(request.uri()) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if writer_namespace(request.uri()) {
        let op = writer_op(request.method(), request.uri());
        let rid = format!(
            "{:x}",
            proxy.writer_requests.fetch_add(1, Ordering::Relaxed)
        );
        if !writer_allowed(request.method(), request.uri()) {
            log_line(writer_refusal(op, &rid, StatusCode::NOT_FOUND));
            return StatusCode::NOT_FOUND.into_response();
        }
        let limit = proxy.limits.max_writer_body;
        let upstream = proxy.upstreams.writer;
        return match relay(&proxy, upstream, limit, request, Some(&rid)).await {
            Ok(response) => response,
            Err(e) => {
                log_line(writer_failure(op, &rid, e));
                e.status.into_response()
            }
        };
    }
    if !allowed(request.method(), request.uri()) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let limit = proxy.limits.max_request_body;
    relay(&proxy, proxy.upstreams.trustee, limit, request, None)
        .await
        .unwrap_or_else(|e| e.status.into_response())
}

/// True for every path under the writer API, allowed or not. Each such request gets an audit line.
fn writer_namespace(uri: &Uri) -> bool {
    uri.path()
        .strip_prefix("/triton/v1")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn writer_op(method: &Method, uri: &Uri) -> &'static str {
    match *method {
        Method::GET if uri.path() == USAGE_PATH => "usage",
        Method::PUT => "put",
        Method::DELETE => "delete",
        Method::GET => "list",
        _ => "-",
    }
}

/// The header that names a writer request for the writer. Its audit line repeats the ID as `rid=`.
const WRITER_REQUEST_ID: header::HeaderName =
    header::HeaderName::from_static("x-triton-request-id");

/// The writer's audit line for a request that never reaches the writer. The writer logs the rest.
fn writer_refusal(op: &str, rid: &str, status: StatusCode) -> String {
    format!(
        "triton-kbs-writer: op={op} owner=- type=- tag=- size=0 jti=- rid={rid} status={}",
        status.as_u16()
    )
}

/// The log line of a failed writer request. A request that was sent on may have the writer's
/// own audit line, so its line is a proxy line with the same `rid`, and not a second audit line.
/// A proxy line whose `rid` has no audit line is a request that the writer did not finish.
fn writer_failure(op: &str, rid: &str, e: RelayError) -> String {
    if e.dispatched {
        let status = e.status.as_u16();
        format!(
            "triton-kbs-front: proxy: writer request {op} rid={rid} failed after dispatch, answered {status}"
        )
    } else {
        writer_refusal(op, rid, e.status)
    }
}

/// Writes one log line in one write, so it stays whole next to the writer's own lines.
fn log_line(line: String) {
    triton_kbs_sandbox::console!("{line}");
}

/// A request that the proxy answers itself. `dispatched` is true when the request was sent on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RelayError {
    status: StatusCode,
    dispatched: bool,
}

/// A refusal before the request leaves the proxy.
fn refused(status: StatusCode) -> RelayError {
    RelayError {
        status,
        dispatched: false,
    }
}

/// Reads the body, forwards the request to `upstream` and returns its answer. A writer request
/// carries its ID in `WRITER_REQUEST_ID`; a client cannot set that header.
async fn relay(
    proxy: &Proxy,
    upstream: SocketAddr,
    max_body: usize,
    request: Request,
    writer_request: Option<&str>,
) -> Result<Response, RelayError> {
    let (parts, body) = request.into_parts();
    let body = match timeout(proxy.limits.body_timeout, to_bytes(body, max_body)).await {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => return Err(refused(StatusCode::PAYLOAD_TOO_LARGE)),
        Err(_) => return Err(refused(StatusCode::REQUEST_TIMEOUT)),
    };
    let Ok(_permit) = proxy.slots.clone().try_acquire_owned() else {
        return Err(refused(StatusCode::SERVICE_UNAVAILABLE));
    };
    let Some(path_and_query) = parts.uri.path_and_query().cloned() else {
        return Err(refused(StatusCode::BAD_REQUEST));
    };
    let mut request = Request::new(Body::from(body));
    *request.method_mut() = parts.method;
    *request.uri_mut() = path_and_query.into();
    copy_headers(&parts.headers, request.headers_mut(), &REQUEST_HEADERS);
    if let Some(Ok(id)) = writer_request.map(HeaderValue::from_str) {
        request.headers_mut().insert(WRITER_REQUEST_ID, id);
        copy_headers(&parts.headers, request.headers_mut(), &[SIGNATURE]);
    }
    if let Ok(host) = HeaderValue::from_str(&upstream.to_string()) {
        request.headers_mut().insert(header::HOST, host);
    }
    let dispatched = AtomicBool::new(false);
    let sent = timeout(
        proxy.limits.response_timeout,
        send(proxy, upstream, request, &dispatched),
    )
    .await
    .unwrap_or(Err(StatusCode::GATEWAY_TIMEOUT));
    sent.map_err(|status| RelayError {
        status,
        dispatched: dispatched.load(Ordering::Relaxed),
    })
}

/// Sets `dispatched` just before the request goes to the upstream.
async fn send(
    proxy: &Proxy,
    upstream: SocketAddr,
    request: Request,
    dispatched: &AtomicBool,
) -> Result<Response, StatusCode> {
    // A service that does not listen restarts.
    let tcp = timeout(proxy.limits.connect_timeout, TcpStream::connect(upstream))
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let conn = tokio::spawn(conn);
    let result = async {
        dispatched.store(true, Ordering::Relaxed);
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

    fn writer(method: Method, uri: &str) -> bool {
        writer_allowed(&method, &uri.parse().unwrap())
    }

    const OWNER: &str = "00000000-0000-4000-8000-000000000001";

    #[test]
    fn only_the_writer_api_reaches_the_writer() {
        assert!(writer(Method::GET, &format!("/triton/v1/resource/{OWNER}")));
        assert!(writer(
            Method::GET,
            &format!("/triton/v1/resource/{OWNER}?after=secret%2Fa.b")
        ));
        assert!(writer(
            Method::PUT,
            &format!("/triton/v1/resource/{OWNER}/secret/a.b")
        ));
        assert!(writer(
            Method::DELETE,
            &format!("/triton/v1/resource/{OWNER}/registry/auth")
        ));
        assert!(writer(Method::GET, "/triton/v1/usage"));
        let after = format!("/triton/v1/usage?after={OWNER}");
        assert!(writer(Method::GET, &after));
        // The operator's name for an owner has three segments, as every resource has.
        for method in [Method::PUT, Method::DELETE] {
            let uri = format!("/triton/v1/resource/triton-op/{OWNER}/registry-auth");
            assert!(writer(method, &uri));
        }
        assert!(ok(
            Method::GET,
            &format!("/kbs/v0/resource/triton-op/{OWNER}/registry-auth")
        ));
        assert!(!writer(
            Method::PUT,
            &format!("/triton/v1/resource/triton-op/{OWNER}/registry-auth/x")
        ));
        for (method, path) in [
            (Method::PUT, "resource/o/_secret.ab/db"),
            (Method::PUT, "resource/o/_machine.self/db"),
            (Method::DELETE, "machine/o/ab/cd/db"),
            (Method::GET, "approval/o"),
            (Method::PUT, "approval/o/ab/cd"),
            (Method::DELETE, "approval/o/ab/cd"),
            (Method::GET, "holder/o"),
            (Method::GET, "group/o"),
            (Method::PUT, "group/o/ab"),
        ] {
            let uri = format!("/triton/v1/{path}");
            assert!(writer(method.clone(), &uri), "{method} {path}");
            let query = format!("{uri}?record=_holder.ab&current=");
            assert!(!writer(method.clone(), &query), "{method} {path}");
            assert!(!writer(Method::POST, &uri), "{path}");
        }
        for (method, uri) in [
            (Method::DELETE, "/triton/v1/group/o/ab".to_string()),
            (Method::PUT, "/triton/v1/holder/o/ab".to_string()),
            (Method::GET, "/triton/v1/approval/o/ab/cd".to_string()),
            (
                Method::POST,
                format!("/triton/v1/resource/{OWNER}/secret/a"),
            ),
            (Method::GET, format!("/triton/v1/resource/{OWNER}/secret/a")),
            (Method::PUT, format!("/triton/v1/resource/{OWNER}")),
            (Method::DELETE, format!("/triton/v1/resource/{OWNER}")),
            (
                Method::PUT,
                format!("/triton/v1/resource/{OWNER}/secret/a?x=1"),
            ),
            (Method::GET, format!("/triton/v1/resource/{OWNER}?x=1")),
            (
                Method::GET,
                format!("/triton/v1/resource/{OWNER}?after=secret/"),
            ),
            (
                Method::GET,
                format!("/triton/v1/resource/{OWNER}?after=secret/a&x=1"),
            ),
            (
                Method::GET,
                format!("/triton/v1/resource/{OWNER}?after=secret/a/b"),
            ),
            (
                Method::GET,
                format!(
                    "/triton/v1/resource/{OWNER}?after=secret/{}",
                    "a".repeat(64)
                ),
            ),
            (
                Method::DELETE,
                format!("/triton/v1/resource/{OWNER}/secret/a?after=secret/a"),
            ),
            (Method::PUT, format!("/triton/v1/resource/{OWNER}/secret")),
            (
                Method::PUT,
                format!("/triton/v1/resource/{OWNER}/secret/a/b"),
            ),
            (Method::PUT, format!("/triton/v1/resource/{OWNER}/../a")),
            (Method::PUT, format!("/triton/v1/resource/{OWNER}//a")),
            (
                Method::PUT,
                format!("/triton/v1/resource/{OWNER}/secret/%2e%2e"),
            ),
            (Method::PUT, "/triton/v1/usage".into()),
            (Method::POST, "/triton/v1/usage".into()),
            (Method::DELETE, "/triton/v1/usage".into()),
            (Method::GET, "/triton/v1/usage/".into()),
            (Method::GET, format!("/triton/v1/usage/{OWNER}")),
            (Method::GET, "/triton/v1/usage?".into()),
            (Method::GET, "/triton/v1/usage?after=".into()),
            (Method::GET, "/triton/v1/usage?after=a".into()),
            (Method::GET, format!("/triton/v1/usage?after={OWNER}&x=1")),
            (
                Method::GET,
                format!("/triton/v1/usage?usage=1&after={OWNER}"),
            ),
            (Method::GET, "/triton/v1/resource/".into()),
            (Method::GET, "/triton/v1/resource".into()),
            (Method::GET, "/triton/v1/".into()),
            (Method::GET, "/triton/v2/resource/x".into()),
        ] {
            assert!(!writer(method.clone(), &uri), "{method} {uri}");
        }
        // Trustee's admin paths reach neither upstream.
        for (method, uri) in [
            (Method::POST, "/internal/guest"),
            (Method::GET, "/kbs/v0/resource"),
            (Method::POST, "/kbs/v0/resource/a/b/c"),
            (Method::DELETE, "/kbs/v0/resource/a/b/c"),
        ] {
            assert!(
                !writer(method.clone(), uri) && !ok(method.clone(), uri),
                "{method} {uri}"
            );
        }
    }

    /// No allowlist takes a reserved path, and the writer prefix cannot shadow one.
    #[test]
    fn reserved_paths_match_no_allowlist() {
        let methods = [Method::GET, Method::POST, Method::PUT, Method::DELETE];
        for path in [
            "/.well-known/triton-kbs/handoff",
            "/.well-known/triton-kbs/handoff/",
            "/.well-known/triton-kbs/handoff/offer",
            "/.well-known/triton-kbs/handoff/a/b/c",
            "/.well-known/triton-kbs/chain",
            "/.well-known/triton-kbs/chain/1",
        ] {
            let uri: Uri = path.parse().unwrap();
            assert!(reserved(&uri), "{path}");
            for method in &methods {
                assert!(!allowed(method, &uri), "{method} {path}");
                assert!(!writer_allowed(method, &uri), "{method} {path}");
            }
        }
        for path in [
            "/.well-known/triton-kbs/genesis",
            "/.well-known/triton-kbs/evidence",
            "/.well-known/triton-kbs/chains",
            "/kbs/v0/auth",
            "/triton/v1/resource/a",
        ] {
            assert!(!reserved(&path.parse().unwrap()), "{path}");
        }
        assert!(!RESERVED_HANDOFF_PREFIX.starts_with("/triton/v1/"));
        assert!(!RESERVED_CHAIN_PATH.starts_with("/triton/v1/"));
        // A writer path that names a reserved path in its segments stays a writer path or a 404.
        for path in [
            "/triton/v1/resource/.well-known/triton-kbs/chain",
            "/triton/v1/resource/../../.well-known/triton-kbs/chain",
            "/triton/v1/../.well-known/triton-kbs/handoff/offer",
        ] {
            let uri: Uri = path.parse().unwrap();
            for method in &methods {
                assert!(!allowed(method, &uri), "{method} {path}");
            }
            assert!(!writer_allowed(&Method::GET, &uri), "{path}");
        }
    }

    #[test]
    fn a_proxy_refusal_logs_the_writer_audit_line() {
        let uri: Uri = format!("/triton/v1/resource/{OWNER}").parse().unwrap();
        let op = |method: Method| writer_op(&method, &uri);
        let usage: Uri = USAGE_PATH.parse().unwrap();
        assert_eq!(writer_op(&Method::GET, &usage), "usage");
        assert_eq!(
            writer_refusal(op(Method::PUT), "2a", StatusCode::PAYLOAD_TOO_LARGE),
            "triton-kbs-writer: op=put owner=- type=- tag=- size=0 jti=- rid=2a status=413"
        );
        assert_eq!(op(Method::DELETE), "delete");
        assert_eq!(op(Method::GET), "list");
        assert_eq!(op(Method::POST), "-");
        // A failure after dispatch is a proxy line, so the writer's own line stays the only audit line.
        let late = RelayError {
            status: StatusCode::BAD_GATEWAY,
            dispatched: true,
        };
        let line = writer_failure("list", "2b", late);
        assert!(line.starts_with("triton-kbs-front: proxy: ") && !line.contains("op="));
        assert!(line.contains(" rid=2b "));
        assert_eq!(
            writer_failure("list", "2c", refused(StatusCode::SERVICE_UNAVAILABLE)),
            "triton-kbs-writer: op=list owner=- type=- tag=- size=0 jti=- rid=2c status=503"
        );
    }

    #[test]
    fn the_writer_namespace_covers_every_refused_writer_path() {
        for path in [
            "/triton/v1",
            "/triton/v1/",
            "/triton/v1/resource",
            "/triton/v1/resource/o/secret/x?x=1",
            "/triton/v1/resource/o/secret",
            "/triton/v1/resource/o/../x",
            "/triton/v1/other",
        ] {
            let uri: Uri = path.parse().unwrap();
            assert!(writer_namespace(&uri), "{path}");
            assert!(!writer_allowed(&Method::PUT, &uri), "{path}");
        }
        for path in [
            "/triton/v10/x",
            "/triton/v2/resource/o",
            "/kbs/v0/auth",
            "/",
        ] {
            assert!(!writer_namespace(&path.parse().unwrap()), "{path}");
        }
    }

    /// The proxy passes the writer's status on as it is, with its empty body.
    #[tokio::test]
    async fn a_status_of_the_writer_passes_through() {
        for status in [204u16, 400, 409, 413, 503] {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let writer = l.local_addr().unwrap();
            let app = Router::new().fallback(move || async move {
                StatusCode::from_u16(status).unwrap().into_response()
            });
            tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
            let upstreams = Upstreams {
                trustee: "127.0.0.1:1".parse().unwrap(),
                writer,
            };
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = l.local_addr().unwrap();
            let app = router(upstreams, Limits::default());
            tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut tcp = TcpStream::connect(front).await.unwrap();
            let head = format!(
                "PUT /triton/v1/resource/{OWNER}/image-key/default HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 32\r\n\r\n"
            );
            tcp.write_all(head.as_bytes()).await.unwrap();
            tcp.write_all(&[7; 32]).await.unwrap();
            let mut raw = Vec::new();
            let _ = tcp.read_to_end(&mut raw).await;
            let r = String::from_utf8_lossy(&raw).into_owned();
            assert!(r.starts_with(&format!("HTTP/1.1 {status} ")), "{r}");
            assert!(r.ends_with("\r\n\r\n"), "{r}");
        }
    }

    /// The proxy forwards the writer API to the writer, caps its bodies at 256 KiB and still
    /// answers 404 for Trustee's admin API.
    #[tokio::test]
    async fn the_writer_api_goes_to_the_writer() {
        use axum::extract::Request as Req;
        async fn named(name: &'static str, req: Req) -> String {
            if let Some(query) = req.uri().query() {
                return format!("{name} {query}");
            }
            let len = to_bytes(req.into_body(), 1 << 20).await.unwrap().len();
            format!("{name} {len}")
        }
        let mut addrs = Vec::new();
        for name in ["trustee", "writer"] {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            addrs.push(l.local_addr().unwrap());
            let app = Router::new().fallback(move |req: Req| named(name, req));
            tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        }
        let upstreams = Upstreams {
            trustee: addrs[0],
            writer: addrs[1],
        };
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front = l.local_addr().unwrap();
        let app = router(upstreams, Limits::default());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

        let call = |method: &'static str, path: String, body: usize| async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut tcp = TcpStream::connect(front).await.unwrap();
            let head = format!(
                "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {body}\r\n\r\n"
            );
            tcp.write_all(head.as_bytes()).await.unwrap();
            tcp.write_all(&vec![b'a'; body]).await.unwrap();
            let mut raw = Vec::new();
            let _ = tcp.read_to_end(&mut raw).await;
            String::from_utf8_lossy(&raw).into_owned()
        };
        let put = format!("/triton/v1/resource/{OWNER}/secret/a");
        let r = call("PUT", put.clone(), 256 * 1024).await;
        assert!(
            r.starts_with("HTTP/1.1 200") && r.ends_with("writer 262144"),
            "{r}"
        );
        let r = call("PUT", put, 256 * 1024 + 1).await;
        assert!(r.starts_with("HTTP/1.1 413"), "{r}");
        let r = call("GET", format!("/triton/v1/resource/{OWNER}"), 0).await;
        assert!(r.ends_with("writer 0"), "{r}");
        let r = call(
            "GET",
            format!("/triton/v1/resource/{OWNER}?after=secret/a.b"),
            0,
        )
        .await;
        assert!(r.ends_with("writer after=secret/a.b"), "{r}");
        let r = call("POST", "/kbs/v0/auth".into(), 10).await;
        assert!(r.ends_with("trustee 10"), "{r}");
        // The reserved handoff and chain paths get 404 here and reach neither upstream.
        for method in ["GET", "POST", "PUT", "DELETE"] {
            for path in [
                format!("{RESERVED_HANDOFF_PREFIX}/offer"),
                format!("{RESERVED_HANDOFF_PREFIX}/grant/1"),
                RESERVED_CHAIN_PATH.to_string(),
            ] {
                let r = call(method, path.clone(), 1).await;
                assert!(r.starts_with("HTTP/1.1 404"), "{method} {path}: {r}");
                assert!(!r.contains("trustee") && !r.contains("writer"), "{r}");
            }
        }
        for (method, path) in [
            ("GET", "/kbs/v0/resource".to_string()),
            ("POST", "/kbs/v0/resource/a/b/c".into()),
            ("DELETE", "/kbs/v0/resource/a/b/c".into()),
            ("POST", "/kbs/v0/resource-policy".into()),
        ] {
            let r = call(method, path.clone(), 1).await;
            assert!(r.starts_with("HTTP/1.1 404"), "{method} {path}: {r}");
        }
    }
}
