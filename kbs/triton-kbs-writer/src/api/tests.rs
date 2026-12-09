//! The writer API against a fake Trustee that checks admin tokens as Trustee's `bearer_jwt`
//! and `regex_acl` do, and records every call.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::ecdsa::signature::Verifier as _;
use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::admin::{self, AdminKey};
use crate::testing::{self, Claims, OTHER_OWNER, TEST_OWNER};
use crate::ticket::Keys;
use crate::trustee::Trustee;

const NOW: i64 = 1_765_280_100;

thread_local! {
    /// The clock of one test. The test runtime runs the writer and the fake Trustee on the test's thread.
    static CLOCK: std::cell::Cell<i64> = const { std::cell::Cell::new(NOW) };
}

fn clock() -> i64 {
    CLOCK.get()
}

#[derive(Default)]
struct Fake {
    store: BTreeMap<String, Vec<u8>>,
    calls: Vec<(Method, String, bool)>,
    /// Answers the name list with 500, as Trustee does when its store cannot list.
    list_fails: bool,
}

type Shared = Arc<(Mutex<Fake>, VerifyingKey)>;

/// Trustee's admin check: an ES384 JWT from the admin key, the issuer, audience and role from
/// `kbs.toml`, an unexpired `exp`, and the ACL path regex.
fn admin_ok(key: &VerifyingKey, request: &Request) -> bool {
    let Some(token) = request
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return false;
    };
    let parts: Vec<&str> = token.split('.').collect();
    let [h, c, s] = parts[..] else { return false };
    let Ok(sig) = Signature::from_slice(&URL_SAFE_NO_PAD.decode(s).unwrap_or_default()) else {
        return false;
    };
    if key.verify(format!("{h}.{c}").as_bytes(), &sig).is_err() {
        return false;
    }
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h).unwrap()).unwrap();
    if header["alg"] != "ES384" {
        return false;
    }
    let claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(c).unwrap()).unwrap();
    let path = request.uri().path();
    let acl = path == "/kbs/v0/resource"
        || path
            .strip_prefix("/kbs/v0/resource/")
            .is_some_and(|r| r.split('/').count() == 3 && !r.split('/').any(str::is_empty));
    claims["iss"] == admin::ISSUER
        && claims["aud"] == admin::AUDIENCE
        && claims["role"] == admin::ROLE
        && claims["exp"].as_i64().is_some_and(|e| e > clock())
        && request.uri().query().is_none()
        && acl
}

async fn fake_trustee(State(shared): State<Shared>, request: Request) -> (StatusCode, Bytes) {
    let (fake, key) = &*shared;
    let admin = admin_ok(key, &request);
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let body = axum::body::to_bytes(request.into_body(), 1 << 20)
        .await
        .unwrap();
    let mut fake = fake.lock().unwrap();
    fake.calls.push((method.clone(), path.clone(), admin));
    let rest = path.strip_prefix("/kbs/v0/resource");
    match (method, rest) {
        (Method::GET, Some("")) if admin && fake.list_fails => {
            (StatusCode::INTERNAL_SERVER_ERROR, Bytes::new())
        }
        (Method::GET, Some("")) if admin => {
            let names: Vec<&String> = fake.store.keys().collect();
            (StatusCode::OK, serde_json::to_vec(&names).unwrap().into())
        }
        (Method::POST, Some(r)) if admin => {
            fake.store.insert(r[1..].to_owned(), body.to_vec());
            (StatusCode::OK, Bytes::new())
        }
        (Method::DELETE, Some(r)) if admin => {
            fake.store.remove(&r[1..]);
            (StatusCode::OK, Bytes::new())
        }
        _ => (StatusCode::UNAUTHORIZED, Bytes::new()),
    }
}

struct Harness {
    writer: SocketAddr,
    shared: Shared,
    app: Arc<App>,
}

async fn harness() -> Harness {
    let admin = SigningKey::from_slice(&[0x33; 48]).unwrap();
    let shared: Shared = Arc::new((Mutex::new(Fake::default()), *admin.verifying_key()));
    let trustee = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trustee_addr = trustee.local_addr().unwrap();
    let fake = Router::new()
        .fallback(fake_trustee)
        .with_state(shared.clone());
    tokio::spawn(async move { axum::serve(trustee, fake).await.unwrap() });
    let app = Arc::new(App {
        keys: Keys::from_json(testing::TEST_TICKET_KEYS).unwrap(),
        trustee: Trustee::new(trustee_addr, AdminKey::from_signing_key(admin)),
        clock,
        puts: Default::default(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let writer = listener.local_addr().unwrap();
    let served = app.clone();
    tokio::spawn(async move { axum::serve(listener, router(served)).await.unwrap() });
    Harness {
        writer,
        shared,
        app,
    }
}

struct Answer {
    status: u16,
    head: String,
    body: String,
}

async fn call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: &[u8],
) -> Answer {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: kbs.ontriton.io\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(auth) = auth {
        head.push_str(&format!("Authorization: {auth}\r\n"));
    }
    head.push_str("\r\n");
    tcp.write_all(head.as_bytes()).await.unwrap();
    tcp.write_all(body).await.unwrap();
    let mut raw = Vec::new();
    let _ = tcp.read_to_end(&mut raw).await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    Answer {
        status: head.split_whitespace().nth(1).unwrap().parse().unwrap(),
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

fn bearer(owner: &str) -> String {
    format!("Bearer {}", testing::ticket(&Claims::new(owner, NOW - 10)))
}

fn path(owner: &str, kind: &str, tag: &str) -> String {
    format!("/triton/v1/resource/{owner}/{kind}/{tag}")
}

impl Harness {
    fn stored(&self) -> BTreeMap<String, Vec<u8>> {
        self.shared.0.lock().unwrap().store.clone()
    }

    fn calls(&self) -> Vec<(Method, String, bool)> {
        self.shared.0.lock().unwrap().calls.clone()
    }

    /// The writer never asks Trustee for a value, and every call carries a valid admin token.
    fn check_calls(&self) {
        for (method, path, admin) in self.calls() {
            assert!(admin, "{method} {path} without a valid admin token");
            let segments = path
                .trim_start_matches("/kbs/v0/resource")
                .split('/')
                .count();
            assert!(
                !(method == Method::GET && segments > 1),
                "the writer read a value: {path}"
            );
        }
    }
}

#[tokio::test]
async fn write_list_delete() {
    let h = harness().await;
    let auth = bearer(TEST_OWNER);
    let value = br#"{"auths":{"registry.ontriton.io":{"auth":"eDp5"}}}"#;
    let a = call(
        h.writer,
        "PUT",
        &path(TEST_OWNER, "registry", "auth"),
        Some(&auth),
        value,
    )
    .await;
    assert_eq!(a.status, 204);
    let a = call(
        h.writer,
        "PUT",
        &path(TEST_OWNER, "secret", "db.password-1"),
        Some(&auth),
        b"s3cret",
    )
    .await;
    assert_eq!(a.status, 204);
    // A second PUT replaces the value.
    let a = call(
        h.writer,
        "PUT",
        &path(TEST_OWNER, "secret", "db.password-1"),
        Some(&auth),
        b"v2",
    )
    .await;
    assert_eq!(a.status, 204);
    let stored = h.stored();
    assert_eq!(stored[&format!("{TEST_OWNER}/registry/auth")], value);
    assert_eq!(stored[&format!("{TEST_OWNER}/secret/db.password-1")], b"v2");

    let a = call(
        h.writer,
        "GET",
        &format!("/triton/v1/resource/{TEST_OWNER}"),
        Some(&auth),
        b"",
    )
    .await;
    assert_eq!(a.status, 200);
    assert!(
        a.head
            .to_ascii_lowercase()
            .contains("content-type: application/json")
    );
    assert_eq!(
        a.body,
        r#"{"resources":[{"type":"registry","tag":"auth"},{"type":"secret","tag":"db.password-1"}]}"#
    );
    assert!(!a.body.contains("s3cret") && !a.body.contains("v2"));

    let a = call(
        h.writer,
        "DELETE",
        &path(TEST_OWNER, "registry", "auth"),
        Some(&auth),
        b"",
    )
    .await;
    assert_eq!(a.status, 204);
    let a = call(
        h.writer,
        "DELETE",
        &path(TEST_OWNER, "registry", "auth"),
        Some(&auth),
        b"",
    )
    .await;
    assert_eq!(a.status, 404);
    let a = call(
        h.writer,
        "GET",
        &format!("/triton/v1/resource/{TEST_OWNER}"),
        Some(&auth),
        b"",
    )
    .await;
    assert_eq!(
        a.body,
        r#"{"resources":[{"type":"secret","tag":"db.password-1"}]}"#
    );
    h.check_calls();
}

#[tokio::test]
async fn owners_are_isolated() {
    let h = harness().await;
    let mine = bearer(TEST_OWNER);
    let theirs = bearer(OTHER_OWNER);
    assert_eq!(
        call(
            h.writer,
            "PUT",
            &path(OTHER_OWNER, "secret", "x"),
            Some(&theirs),
            b"b"
        )
        .await
        .status,
        204
    );
    for (method, p) in [
        ("PUT", path(OTHER_OWNER, "secret", "x")),
        ("DELETE", path(OTHER_OWNER, "secret", "x")),
        ("GET", format!("/triton/v1/resource/{OTHER_OWNER}")),
    ] {
        let a = call(h.writer, method, &p, Some(&mine), b"a").await;
        assert_eq!(a.status, 403, "{method} {p}");
    }
    assert_eq!(h.stored()[&format!("{OTHER_OWNER}/secret/x")], b"b");
    // The list holds only the caller's names.
    call(
        h.writer,
        "PUT",
        &path(TEST_OWNER, "secret", "y"),
        Some(&mine),
        b"a",
    )
    .await;
    let a = call(
        h.writer,
        "GET",
        &format!("/triton/v1/resource/{TEST_OWNER}"),
        Some(&mine),
        b"",
    )
    .await;
    assert_eq!(a.body, r#"{"resources":[{"type":"secret","tag":"y"}]}"#);
    h.check_calls();
}

#[tokio::test]
async fn bad_tickets_get_401() {
    let h = harness().await;
    let p = path(TEST_OWNER, "secret", "x");
    let forged = testing::sign(
        &testing::forged_key(),
        &testing::header(testing::TEST_KID),
        &Claims::new(TEST_OWNER, NOW).to_value(),
    );
    let expired = testing::ticket(&Claims::new(TEST_OWNER, NOW - 1000));
    let mut read_scope = Claims::new(TEST_OWNER, NOW);
    read_scope.scope = serde_json::json!("pull");
    let read_scope = testing::ticket(&read_scope);
    for auth in [
        None,
        Some(format!("Bearer {forged}")),
        Some(format!("Bearer {expired}")),
        Some(format!("Bearer {read_scope}")),
        Some("Bearer".to_string()),
        Some("Bearer ".to_string()),
        Some(format!(
            "Basic {}",
            testing::ticket(&Claims::new(TEST_OWNER, NOW))
        )),
    ] {
        for (method, p) in [
            ("PUT", p.clone()),
            ("DELETE", p.clone()),
            ("GET", format!("/triton/v1/resource/{TEST_OWNER}")),
        ] {
            let a = call(h.writer, method, &p, auth.as_deref(), b"v").await;
            assert_eq!(a.status, 401, "{method} {p} {auth:?}");
            assert!(
                a.head
                    .to_ascii_lowercase()
                    .contains("www-authenticate: bearer")
            );
        }
    }
    assert!(h.stored().is_empty());
    assert!(h.calls().is_empty(), "a refused ticket reached Trustee");
}

#[tokio::test]
async fn sizes_and_names_are_checked() {
    let h = harness().await;
    let auth = bearer(TEST_OWNER);
    let max = vec![b'a'; MAX_VALUE];
    assert_eq!(
        call(
            h.writer,
            "PUT",
            &path(TEST_OWNER, "secret", "max"),
            Some(&auth),
            &max
        )
        .await
        .status,
        204
    );
    let over = vec![b'a'; MAX_VALUE + 1];
    assert_eq!(
        call(
            h.writer,
            "PUT",
            &path(TEST_OWNER, "secret", "over"),
            Some(&auth),
            &over
        )
        .await
        .status,
        413
    );
    assert_eq!(
        call(
            h.writer,
            "PUT",
            &path(TEST_OWNER, "secret", "empty"),
            Some(&auth),
            b""
        )
        .await
        .status,
        400
    );
    let long = "a".repeat(64);
    for p in [
        path(TEST_OWNER, "image-kek", "x"),
        path(TEST_OWNER, "Secret", "x"),
        path(TEST_OWNER, "secret", "X"),
        path(TEST_OWNER, "secret", ".x"),
        path(TEST_OWNER, "secret", "-x"),
        path(TEST_OWNER, "secret", &long),
        path(TEST_OWNER, "secret", "a%2fb"),
        path(TEST_OWNER, "secret", "a%20b"),
        path("default", "secret", "x"),
        path(&TEST_OWNER.replace('0', "A"), "secret", "x"),
        format!("/triton/v1/resource/{TEST_OWNER}/secret"),
        format!("/triton/v1/resource/{TEST_OWNER}/secret/x/y"),
        "/triton/v1/resource".to_string(),
        "/triton/v1/resource/".to_string(),
        "/kbs/v0/resource".to_string(),
        "/".to_string(),
    ] {
        let a = call(h.writer, "PUT", &p, Some(&auth), b"v").await;
        assert!(matches!(a.status, 404 | 405), "{p}: {}", a.status);
    }
    assert!(tag_ok(&"a".repeat(63)));
    assert_eq!(h.stored().len(), 1);
    h.check_calls();
}

#[tokio::test]
async fn trustee_down_is_502() {
    let app = Arc::new(App {
        keys: Keys::from_json(testing::TEST_TICKET_KEYS).unwrap(),
        trustee: Trustee::new(
            "127.0.0.1:1".parse().unwrap(),
            AdminKey::from_signing_key(SigningKey::from_slice(&[0x33; 48]).unwrap()),
        ),
        clock,
        puts: Default::default(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let writer = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router(app)).await.unwrap() });
    let auth = bearer(TEST_OWNER);
    assert_eq!(
        call(
            writer,
            "PUT",
            &path(TEST_OWNER, "secret", "x"),
            Some(&auth),
            b"v"
        )
        .await
        .status,
        502
    );
    assert_eq!(
        call(
            writer,
            "GET",
            &format!("/triton/v1/resource/{TEST_OWNER}"),
            Some(&auth),
            b""
        )
        .await
        .status,
        502
    );
}

#[tokio::test]
async fn delete_works_when_trustee_cannot_list() {
    let h = harness().await;
    let auth = bearer(TEST_OWNER);
    let p = path(TEST_OWNER, "secret", "x");
    assert_eq!(
        call(h.writer, "PUT", &p, Some(&auth), b"v").await.status,
        204
    );
    h.shared.0.lock().unwrap().list_fails = true;
    let list = format!("/triton/v1/resource/{TEST_OWNER}");
    assert_eq!(
        call(h.writer, "GET", &list, Some(&auth), b"").await.status,
        502
    );
    // Another owner's ticket still gets 403, and the resource stays.
    let other = bearer(OTHER_OWNER);
    assert_eq!(
        call(h.writer, "DELETE", &p, Some(&other), b"").await.status,
        403
    );
    assert_eq!(h.stored().len(), 1);
    assert_eq!(
        call(h.writer, "DELETE", &p, Some(&auth), b"").await.status,
        204
    );
    assert!(h.stored().is_empty());
    h.check_calls();
}

#[tokio::test]
async fn an_owner_has_a_resource_limit() {
    let h = harness().await;
    let auth = bearer(TEST_OWNER);
    {
        let mut fake = h.shared.0.lock().unwrap();
        for i in 0..MAX_RESOURCES_PER_OWNER - 1 {
            fake.store
                .insert(format!("{TEST_OWNER}/secret/s{i}"), vec![1]);
        }
    }
    let put = |tag: &'static str, auth: String| async move {
        let p = path(
            if tag == "other" {
                OTHER_OWNER
            } else {
                TEST_OWNER
            },
            "secret",
            tag,
        );
        call(h.writer, "PUT", &p, Some(&auth), b"v").await.status
    };
    assert_eq!(put("last", auth.clone()).await, 204);
    assert_eq!(put("over", auth.clone()).await, 409);
    // An existing name is still replaced, another owner still writes, and a delete frees a place.
    assert_eq!(put("last", auth.clone()).await, 204);
    assert_eq!(put("other", bearer(OTHER_OWNER)).await, 204);
    let p = path(TEST_OWNER, "secret", "s0");
    assert_eq!(
        call(h.writer, "DELETE", &p, Some(&auth), b"").await.status,
        204
    );
    assert_eq!(put("over", auth.clone()).await, 204);
    assert_eq!(h.stored().len(), MAX_RESOURCES_PER_OWNER + 1);
    // Without the name list the limit cannot be checked, so the put fails.
    h.shared.0.lock().unwrap().list_fails = true;
    assert_eq!(put("last", auth).await, 502);
    h.check_calls();
}

#[tokio::test]
async fn a_put_that_waited_uses_a_fresh_admin_token() {
    let h = harness().await;
    let auth = bearer(TEST_OWNER);
    let queue = h.app.puts.lock().await;
    let p = path(TEST_OWNER, "secret", "x");
    let writer = h.writer;
    let put = tokio::spawn(async move { call(writer, "PUT", &p, Some(&auth), b"v").await.status });
    // The put passes the ticket check and waits for the lock. Then the clock moves past the
    // 60 s life of an admin token made before the wait.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(h.calls().is_empty());
    CLOCK.set(NOW + 120);
    drop(queue);
    assert_eq!(put.await.unwrap(), 204);
    h.check_calls();
}

#[tokio::test]
async fn the_list_has_no_size_limit_for_other_owners() {
    let h = harness().await;
    {
        // More than 4 MiB of other owners' names.
        let mut fake = h.shared.0.lock().unwrap();
        for owner in 0..40 {
            for i in 0..1000 {
                let name = format!(
                    "00000000-0000-4000-8000-0000000001{owner:02}/secret/{i:04}{}",
                    "t".repeat(59)
                );
                fake.store.insert(name, vec![1]);
            }
        }
        let size: usize = fake.store.keys().map(|k| k.len() + 3).sum();
        assert!(size > 4 * 1024 * 1024);
    }
    let auth = bearer(TEST_OWNER);
    let p = path(TEST_OWNER, "secret", "x");
    assert_eq!(
        call(h.writer, "PUT", &p, Some(&auth), b"v").await.status,
        204
    );
    let list = format!("/triton/v1/resource/{TEST_OWNER}");
    let a = call(h.writer, "GET", &list, Some(&auth), b"").await;
    assert_eq!(a.status, 200);
    assert!(
        a.body
            .contains(r#"{"resources":[{"type":"secret","tag":"x"}]}"#)
    );
    assert_eq!(
        call(h.writer, "DELETE", &p, Some(&auth), b"").await.status,
        204
    );
    assert_eq!(
        call(h.writer, "DELETE", &p, Some(&auth), b"").await.status,
        404
    );
    h.check_calls();
}

#[test]
fn request_ids_are_short_hex() {
    for ok in ["0", "2a", "0123456789abcdef"] {
        assert!(request_id_ok(ok), "{ok}");
    }
    for bad in ["", "-", "2A", "a b", "status=200", "0123456789abcdef0"] {
        assert!(!request_id_ok(bad), "{bad}");
    }
}

#[test]
fn audit_line_is_one_line_with_the_error_as_reason() {
    let r = Resource::parse(TEST_OWNER, "secret", "x").unwrap();
    let ok = audit_line(
        "put",
        TEST_OWNER,
        Some(&r),
        3,
        ("j1", "2a"),
        None,
        StatusCode::NO_CONTENT,
    );
    assert_eq!(
        ok,
        format!(
            "triton-kbs-writer: op=put owner={TEST_OWNER} type=secret tag=x size=3 jti=j1 rid=2a status=204"
        )
    );
    let e = crate::trustee::StoreError::Unreachable("connect: refused\n(os error 111)".into());
    let line = audit_line(
        "list",
        TEST_OWNER,
        None,
        0,
        ("j1", "-"),
        Some(&e),
        StatusCode::BAD_GATEWAY,
    );
    assert_eq!(
        line,
        format!(
            "triton-kbs-writer: op=list owner={TEST_OWNER} type=- tag=- size=0 jti=j1 rid=- \
             reason=Trustee_is_unreachable:_connect:_refused__os_error_111_ status=502"
        )
    );
    let long = crate::trustee::StoreError::Unreachable("x y=z ".repeat(100));
    let line = audit_line(
        "put",
        "-",
        None,
        0,
        ("-", "-"),
        Some(&long),
        StatusCode::BAD_GATEWAY,
    );
    assert_eq!(line.matches(' ').count(), 9);
    assert_eq!(line.matches('=').count(), 9);
    assert!(line.ends_with(" status=502") && line.len() < 256);
}

#[test]
fn names_of_filters_by_owner_and_shape() {
    let stored: Vec<String> = [
        format!("{TEST_OWNER}/secret/b"),
        format!("{TEST_OWNER}/registry/auth"),
        format!("{OTHER_OWNER}/secret/a"),
        format!("{TEST_OWNER}/image-kek/k"),
        format!("{TEST_OWNER}/secret"),
        format!("{TEST_OWNER}/secret/a/b"),
        "default/secret/a".to_string(),
    ]
    .into();
    let names = names_of(TEST_OWNER, &stored);
    assert_eq!(
        serde_json::to_string(&names).unwrap(),
        r#"[{"type":"registry","tag":"auth"},{"type":"secret","tag":"b"}]"#
    );
}

#[test]
fn admin_tokens_verify_with_the_admin_key() {
    let key = SigningKey::from_slice(&[0x33; 48]).unwrap();
    let token = AdminKey::from_signing_key(key.clone()).token(NOW);
    let request = Request::builder()
        .uri("/kbs/v0/resource")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    assert!(admin_ok(key.verifying_key(), &request));
    let request = Request::builder()
        .uri("/kbs/v0/resource-policy")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    assert!(!admin_ok(key.verifying_key(), &request));
}
