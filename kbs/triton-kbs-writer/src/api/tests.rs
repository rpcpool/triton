//! The writer API against a fake Trustee that checks admin tokens as Trustee's `bearer_jwt`
//! and `regex_acl` do, and records every call and the markers that the name had at that call.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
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

mod image_key;
use crate::admin::{self, AdminKey};
use crate::index::Index;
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
    /// Answers every write and delete with 500 and changes nothing.
    writes_fail: bool,
    /// Answers this many next writes with 500 and changes nothing.
    fail_next_writes: u32,
    /// Removes the value at a delete and then answers 500.
    deletes_land_and_fail: bool,
    /// Sends the name list in pieces of this size, with a short wait before each, as a large
    /// list arrives from Trustee.
    list_pieces: Option<usize>,
    /// The writer's index directory, and for each write or delete whether the name had its
    /// listed marker and its pending marker.
    index: std::path::PathBuf,
    marked: Vec<(Method, bool, bool)>,
    /// For each write or delete, whether the store held the name when the call arrived.
    stored_before: Vec<bool>,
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

/// A body that sends its pieces one at a time, with a wait of 2 ms before each.
struct Pieces {
    pieces: std::collections::VecDeque<Bytes>,
    wait: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl hyper::body::Body for Pieces {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        use std::future::Future as _;
        let this = &mut *self;
        let wait = this.wait.get_or_insert_with(|| {
            Box::pin(tokio::time::sleep(std::time::Duration::from_millis(2)))
        });
        if wait.as_mut().poll(cx).is_pending() {
            return std::task::Poll::Pending;
        }
        this.wait = None;
        std::task::Poll::Ready(
            this.pieces
                .pop_front()
                .map(|p| Ok(hyper::body::Frame::data(p))),
        )
    }
}

async fn fake_trustee(State(shared): State<Shared>, request: Request) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let pieces = {
        let (fake, _) = &*shared;
        fake.lock().unwrap().list_pieces
    };
    let (status, body) = fake_answer(shared, request).await;
    match pieces {
        Some(size) if status == StatusCode::OK && body.len() > size => {
            let pieces = body.chunks(size).map(Bytes::copy_from_slice).collect();
            let body = axum::body::Body::new(Pieces { pieces, wait: None });
            (status, body).into_response()
        }
        _ => (status, body).into_response(),
    }
}

async fn fake_answer(shared: Shared, request: Request) -> (StatusCode, Bytes) {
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
    if let Some(name) = rest.filter(|r| r.len() > 1) {
        let listed = fake.index.join(&name[1..]);
        let pending = listed.with_file_name(format!(
            ".{}",
            listed.file_name().unwrap().to_str().unwrap()
        ));
        fake.marked
            .push((method.clone(), listed.is_file(), pending.is_file()));
        let stored = fake.store.contains_key(&name[1..]);
        fake.stored_before.push(stored);
        if fake.writes_fail {
            return (StatusCode::INTERNAL_SERVER_ERROR, Bytes::new());
        }
        if method == Method::POST && fake.fail_next_writes > 0 {
            fake.fail_next_writes -= 1;
            return (StatusCode::INTERNAL_SERVER_ERROR, Bytes::new());
        }
        if method == Method::DELETE && fake.deletes_land_and_fail {
            fake.store.remove(&name[1..]);
            return (StatusCode::INTERNAL_SERVER_ERROR, Bytes::new());
        }
    }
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
    index: std::path::PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.index);
    }
}

/// A new empty index directory for one test.
fn index_dir() -> std::path::PathBuf {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("writer-index-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A writer on a new index and an empty fake Trustee, reconciled as at its start.
async fn harness() -> Harness {
    let h = harness_on(index_dir(), BTreeMap::new()).await;
    reconcile(&h.app).await.map_err(|e| e.to_string()).unwrap();
    h.shared.0.lock().unwrap().calls.clear();
    h
}

/// A writer on the index at `index` and a fake Trustee that holds `store`. Not reconciled.
async fn harness_on(index: std::path::PathBuf, store: BTreeMap<String, Vec<u8>>) -> Harness {
    harness_with(index, store, std::time::Duration::from_secs(10)).await
}

/// The same with a Trustee time limit of `limit`.
async fn harness_with(
    index: std::path::PathBuf,
    store: BTreeMap<String, Vec<u8>>,
    limit: std::time::Duration,
) -> Harness {
    let admin = SigningKey::from_slice(&[0x33; 48]).unwrap();
    let fake = Fake {
        store,
        index: index.clone(),
        ..Fake::default()
    };
    let shared: Shared = Arc::new((Mutex::new(fake), *admin.verifying_key()));
    let trustee = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trustee_addr = trustee.local_addr().unwrap();
    let fake = Router::new()
        .fallback(fake_trustee)
        .with_state(shared.clone());
    tokio::spawn(async move { axum::serve(trustee, fake).await.unwrap() });
    let app = App::new(
        Keys::from_json(testing::TEST_TICKET_KEYS)
            .and_then(|keys| keys.for_audience(testing::TEST_AUDIENCE))
            .unwrap(),
        Trustee::new(trustee_addr, AdminKey::from_signing_key(admin)).with_timeout(limit),
        clock,
        Index::open(&index).unwrap(),
    );
    let app = Arc::new(app.unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let writer = listener.local_addr().unwrap();
    let served = app.clone();
    tokio::spawn(async move { axum::serve(listener, router(served)).await.unwrap() });
    Harness {
        writer,
        shared,
        app,
        index,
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

    /// For each write or delete, whether Trustee stored the name when the call arrived.
    fn stored_at_calls(&self) -> Vec<bool> {
        self.shared.0.lock().unwrap().stored_before.clone()
    }

    /// The marker files of the index, as `<owner>/<type>/<tag>`, sorted.
    fn markers(&self) -> Vec<String> {
        let all = self.app.index.all().unwrap();
        all.iter()
            .map(|r| format!("{}/{}/{}", r.owner, r.kind, r.tag))
            .collect()
    }

    async fn put(&self, owner: &str, tag: &str) -> u16 {
        let auth = bearer(owner);
        let p = path(owner, "secret", tag);
        call(self.writer, "PUT", &p, Some(&auth), b"v").await.status
    }

    async fn delete(&self, owner: &str, tag: &str) -> u16 {
        let auth = bearer(owner);
        let p = path(owner, "secret", tag);
        call(self.writer, "DELETE", &p, Some(&auth), b"")
            .await
            .status
    }

    async fn list(&self, owner: &str) -> Answer {
        let auth = bearer(owner);
        let p = format!("/triton/v1/resource/{owner}");
        call(self.writer, "GET", &p, Some(&auth), b"").await
    }

    /// The writer never asks Trustee for a value or for its list, every call carries a valid
    /// admin token, and a write or a delete finds one marker. A delete of a stored name finds
    /// it listed.
    fn check_calls(&self) {
        let stored = self.stored_at_calls();
        let fake = self.shared.0.lock().unwrap();
        for ((method, listed, pending), stored) in fake.marked.iter().zip(stored) {
            assert!(
                listed != pending,
                "{method} ran with listed={listed} pending={pending}"
            );
            assert!(
                *method != Method::DELETE || !stored || *listed,
                "DELETE of a stored name ran on a name that was not listed"
            );
        }
        drop(fake);
        for (method, path, admin) in self.calls() {
            assert!(admin, "{method} {path} without a valid admin token");
            let segments = path
                .trim_start_matches("/kbs/v0/resource")
                .split('/')
                .count();
            assert!(
                method != Method::GET,
                "the writer read from Trustee: {path}"
            );
            assert_eq!(segments, 4, "{path}");
        }
    }
}

/// Sends `head` lines and `sent` as they are and returns the status. The request may stay open.
async fn raw_put(addr: SocketAddr, path: &str, auth: &str, head: &str, sent: &[u8]) -> u16 {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "PUT {path} HTTP/1.1\r\nHost: kbs.ontriton.io\r\nAuthorization: {auth}\r\n{head}\r\n\r\n"
    );
    tcp.write_all(head.as_bytes()).await.unwrap();
    tcp.write_all(sent).await.unwrap();
    let mut raw = [0u8; 12];
    let read = tokio::time::timeout(std::time::Duration::from_secs(10), tcp.read_exact(&mut raw));
    read.await
        .expect("no answer while the body is open")
        .unwrap();
    String::from_utf8_lossy(&raw[9..12]).parse().unwrap()
}

/// A value over the cap of its type is refused at the cap: 400 for an image key, whose length
/// is fixed, and 413 for the other types. The writer reads no body that declares more.
#[tokio::test]
async fn a_value_over_the_cap_of_its_type_is_refused_at_the_cap() {
    let h = harness().await;
    let auth = bearer(TEST_OWNER);
    let key = path(TEST_OWNER, "image-key", "default");
    let secret = path(TEST_OWNER, "secret", "s");
    let put = |p: &str, len: usize| {
        let (p, auth, writer) = (p.to_owned(), auth.clone(), h.writer);
        async move {
            call(writer, "PUT", &p, Some(&auth), &vec![7; len])
                .await
                .status
        }
    };
    for len in [33, MAX_VALUE, MAX_VALUE + 1, 4 * MAX_VALUE] {
        assert_eq!(put(&key, len).await, 400, "an image key of {len} bytes");
    }
    assert_eq!(put(&secret, MAX_VALUE + 1).await, 413);
    assert_eq!(put(&secret, 4 * MAX_VALUE).await, 413);
    assert!(h.calls().is_empty() && h.stored().is_empty());
    assert!(!h.index.join(TEST_OWNER).exists());

    // A declared length over the cap gets its answer while no byte of the body has arrived.
    let declared = |n: usize| format!("Content-Length: {n}");
    assert_eq!(
        raw_put(h.writer, &key, &auth, &declared(33), b"").await,
        400
    );
    assert_eq!(
        raw_put(h.writer, &key, &auth, &declared(1 << 40), b"").await,
        400
    );
    let over = declared(MAX_VALUE + 1);
    assert_eq!(raw_put(h.writer, &secret, &auth, &over, b"").await, 413);
    // A chunked body has no length. The answer comes at the first byte over the cap.
    let chunked = "Transfer-Encoding: chunked";
    let chunk = |len: usize| {
        [
            format!("{len:x}\r\n").into_bytes(),
            vec![7; len],
            b"\r\n".to_vec(),
        ]
        .concat()
    };
    assert_eq!(
        raw_put(h.writer, &key, &auth, chunked, &chunk(33)).await,
        400
    );
    // One large frame ends the read as well: the writer keeps none of it.
    for len in [4096, MAX_VALUE + 1] {
        let frame = chunk(len);
        assert_eq!(raw_put(h.writer, &key, &auth, chunked, &frame).await, 400);
    }
    let split = [chunk(32), chunk(1)].concat();
    assert_eq!(raw_put(h.writer, &key, &auth, chunked, &split).await, 400);
    let long = chunk(MAX_VALUE + 1);
    assert_eq!(raw_put(h.writer, &secret, &auth, chunked, &long).await, 413);
    assert!(h.calls().is_empty() && h.stored().is_empty());

    // At the cap each type stores: 32 bytes chunked for the key, 64 KiB for a secret.
    let whole = |len: usize| [chunk(len), b"0\r\n\r\n".to_vec()].concat();
    let close = format!("{chunked}\r\nConnection: close");
    assert_eq!(
        raw_put(h.writer, &key, &auth, &close, &whole(32)).await,
        204
    );
    assert_eq!(
        raw_put(h.writer, &key, &auth, &close, &whole(31)).await,
        400
    );
    assert_eq!(put(&secret, MAX_VALUE).await, 204);
    assert_eq!(
        h.stored()[&format!("{TEST_OWNER}/image-key/default")],
        [7; 32]
    );
    assert_eq!(
        h.stored()[&format!("{TEST_OWNER}/secret/s")].len(),
        MAX_VALUE
    );
}

/// An image key is exactly 32 bytes. Any other length stores nothing and marks nothing.
#[tokio::test]
async fn an_image_key_is_exactly_32_bytes() {
    let h = harness().await;
    let auth = bearer(TEST_OWNER);
    let key = path(TEST_OWNER, "image-key", "default");
    let name = format!("{TEST_OWNER}/image-key/default");
    let put = |p: String, value: Vec<u8>| {
        let auth = auth.clone();
        let writer = h.writer;
        async move { call(writer, "PUT", &p, Some(&auth), &value).await.status }
    };
    for len in [1, 16, 31, 33, 64, 4096] {
        assert_eq!(put(key.clone(), vec![7; len]).await, 400, "{len} bytes");
    }
    assert_eq!(put(key.clone(), Vec::new()).await, 400);
    assert!(h.calls().is_empty() && h.stored().is_empty());
    assert!(!h.index.join(TEST_OWNER).exists());
    assert_eq!(put(key.clone(), vec![7; 32]).await, 204);
    assert_eq!(h.stored()[&name], [7; 32]);
    // A stored key keeps its value when a put of another length comes.
    for len in [31, 33] {
        assert_eq!(put(key.clone(), vec![9; len]).await, 400, "{len} bytes");
    }
    assert_eq!(h.stored()[&name], [7; 32]);
    assert_eq!(put(key.clone(), vec![9; 32]).await, 412);
    assert_eq!(h.stored()[&name], [7; 32]);
    // The ticket of another owner writes no key of this one.
    let other = bearer(OTHER_OWNER);
    let a = call(h.writer, "PUT", &key, Some(&other), &[1; 32]).await;
    assert_eq!(a.status, 403);
    // The other types take any length from one byte, as before.
    for (kind, len) in [
        ("secret", 31),
        ("secret", 32),
        ("secret", 33),
        ("registry", 32),
    ] {
        let p = path(TEST_OWNER, kind, &format!("n{len}"));
        assert_eq!(put(p, vec![1; len]).await, 204, "{kind} {len}");
    }
    // The list names the key under the rules of every type, and a delete removes it.
    let list = h.list(TEST_OWNER).await;
    assert_eq!(
        list.body,
        r#"{"resources":[{"type":"image-key","tag":"default","fingerprint":"e191b4cb135aa45d"},{"type":"registry","tag":"n32"},{"type":"secret","tag":"n31"},{"type":"secret","tag":"n32"},{"type":"secret","tag":"n33"}]}"#
    );
    let a = call(h.writer, "DELETE", &key, Some(&auth), b"").await;
    assert_eq!(a.status, 204);
    assert!(!h.stored().contains_key(&name));
    assert!(!h.index.join(TEST_OWNER).join("image-key").exists());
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

/// With Trustee down a put and a delete fail with 502. The list still answers from the index,
/// and it leaves out the name whose write failed.
#[tokio::test]
async fn trustee_down_is_502_for_writes_and_the_list_still_answers() {
    let index = index_dir();
    let app = App::new(
        Keys::from_json(testing::TEST_TICKET_KEYS)
            .and_then(|keys| keys.for_audience(testing::TEST_AUDIENCE))
            .unwrap(),
        Trustee::new(
            "127.0.0.1:1".parse().unwrap(),
            AdminKey::from_signing_key(SigningKey::from_slice(&[0x33; 48]).unwrap()),
        ),
        clock,
        Index::open(&index).unwrap(),
    );
    let app = Arc::new(app.unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let writer = listener.local_addr().unwrap();
    let served = app.clone();
    tokio::spawn(async move { axum::serve(listener, router(served)).await.unwrap() });
    let auth = bearer(TEST_OWNER);
    let p = path(TEST_OWNER, "secret", "x");
    let list = format!("/triton/v1/resource/{TEST_OWNER}");
    // An empty index does not cover the store until it is reconciled once.
    assert!(reconcile(&app).await.is_err());
    for (method, p) in [("PUT", &p), ("DELETE", &p), ("GET", &list)] {
        assert_eq!(call(writer, method, p, Some(&auth), b"v").await.status, 503);
    }
    assert!(app.index.all().unwrap().is_empty() && !app.index.complete().unwrap());
    app.ready.store(true, Ordering::Release);
    assert_eq!(call(writer, "PUT", &p, Some(&auth), b"v").await.status, 502);
    let a = call(writer, "GET", &list, Some(&auth), b"").await;
    assert_eq!(a.status, 200);
    assert_eq!(a.body, r#"{"resources":[]}"#);
    assert_eq!(
        call(writer, "DELETE", &p, Some(&auth), b"").await.status,
        502
    );
    assert_eq!(app.index.all().unwrap().len(), 1);
    assert!(app.index.list(TEST_OWNER).unwrap().is_empty());
    std::fs::remove_dir_all(&index).unwrap();
}

/// No request needs Trustee's list: every call works while Trustee cannot list.
#[tokio::test]
async fn every_request_works_when_trustee_cannot_list() {
    let h = harness().await;
    h.shared.0.lock().unwrap().list_fails = true;
    assert_eq!(h.put(TEST_OWNER, "x").await, 204);
    let a = h.list(TEST_OWNER).await;
    assert_eq!(a.status, 200);
    assert_eq!(a.body, r#"{"resources":[{"type":"secret","tag":"x"}]}"#);
    // Another owner's ticket still gets 403, and the resource stays.
    let other = bearer(OTHER_OWNER);
    let p = path(TEST_OWNER, "secret", "x");
    assert_eq!(
        call(h.writer, "DELETE", &p, Some(&other), b"").await.status,
        403
    );
    assert_eq!(h.stored().len(), 1);
    assert_eq!(h.delete(TEST_OWNER, "x").await, 204);
    assert_eq!(h.delete(TEST_OWNER, "x").await, 404);
    assert!(h.stored().is_empty() && h.markers().is_empty());
    h.check_calls();
    assert!(reconcile(&h.app).await.is_err());
}

#[tokio::test]
async fn an_owner_has_a_resource_limit() {
    let h = harness().await;
    for i in 0..MAX_RESOURCES_PER_OWNER - 1 {
        let r = Resource::parse(TEST_OWNER, "secret", &format!("s{i}")).unwrap();
        h.app.index.mark(&r).unwrap();
    }
    assert_eq!(h.put(TEST_OWNER, "last").await, 204);
    assert_eq!(h.put(TEST_OWNER, "over").await, 409);
    // The refused name got no marker and no write.
    assert_eq!(h.markers().len(), MAX_RESOURCES_PER_OWNER);
    assert!(
        !h.stored()
            .contains_key(&format!("{TEST_OWNER}/secret/over"))
    );
    // An existing name is still replaced, another owner still writes, and a delete frees a place.
    assert_eq!(h.put(TEST_OWNER, "last").await, 204);
    assert_eq!(h.put(OTHER_OWNER, "other").await, 204);
    assert_eq!(h.delete(TEST_OWNER, "s0").await, 204);
    assert_eq!(h.put(TEST_OWNER, "over").await, 204);
    assert_eq!(h.put(TEST_OWNER, "more").await, 409);
    assert_eq!(h.markers().len(), MAX_RESOURCES_PER_OWNER + 1);
    // The limit needs no list from Trustee.
    h.shared.0.lock().unwrap().list_fails = true;
    assert_eq!(h.put(TEST_OWNER, "last").await, 204);
    assert_eq!(h.put(TEST_OWNER, "more").await, 409);
    h.check_calls();
}

/// Parallel puts of new names at the limit: exactly the free places are taken.
#[tokio::test]
async fn parallel_puts_do_not_pass_the_limit() {
    let h = Arc::new(harness().await);
    for i in 0..MAX_RESOURCES_PER_OWNER - 2 {
        let r = Resource::parse(TEST_OWNER, "secret", &format!("s{i}")).unwrap();
        h.app.index.mark(&r).unwrap();
    }
    let puts: Vec<_> = (0..6)
        .map(|i| {
            let h = h.clone();
            tokio::spawn(async move { h.put(TEST_OWNER, &format!("new{i}")).await })
        })
        .collect();
    let mut statuses = Vec::new();
    for put in puts {
        statuses.push(put.await.unwrap());
    }
    statuses.sort_unstable();
    assert_eq!(statuses, [204, 204, 409, 409, 409, 409]);
    assert_eq!(h.markers().len(), MAX_RESOURCES_PER_OWNER);
    assert_eq!(h.stored().len(), 2);
}

/// A failed put of a new name leaves it pending and out of the list. A failed delete leaves
/// the name listed, because Trustee may still store the value.
#[tokio::test]
async fn a_failed_put_is_not_listed_and_a_failed_delete_stays_listed() {
    let h = harness().await;
    assert_eq!(h.put(TEST_OWNER, "kept").await, 204);
    assert_eq!(h.put(TEST_OWNER, "old").await, 204);
    h.shared.0.lock().unwrap().writes_fail = true;
    // A put of a new name whose write fails: the marker is there, the value is not.
    assert_eq!(h.put(TEST_OWNER, "lost").await, 502);
    // A put over a stored name whose write fails: the old value stays, and so does the name.
    assert_eq!(h.put(TEST_OWNER, "old").await, 502);
    let listed = r#"{"resources":[{"type":"secret","tag":"kept"},{"type":"secret","tag":"old"}]}"#;
    assert_eq!(h.list(TEST_OWNER).await.body, listed);
    // A delete whose Trustee call fails: the value is still stored, and the name stays listed.
    assert_eq!(h.delete(TEST_OWNER, "kept").await, 502);
    assert_eq!(h.list(TEST_OWNER).await.body, listed);
    assert_eq!(h.stored().len(), 2);
    assert_eq!(h.markers().len(), 3);
    h.shared.0.lock().unwrap().writes_fail = false;
    // The pending name: a delete removes it, or a put stores and lists it.
    assert_eq!(h.delete(TEST_OWNER, "lost").await, 204);
    assert_eq!(h.delete(TEST_OWNER, "lost").await, 404);
    assert_eq!(h.put(TEST_OWNER, "lost").await, 204);
    let listed = r#"{"resources":[{"type":"secret","tag":"kept"},{"type":"secret","tag":"lost"},{"type":"secret","tag":"old"}]}"#;
    assert_eq!(h.list(TEST_OWNER).await.body, listed);
    assert_eq!(h.stored().len(), 3);
    assert_eq!(h.markers().len(), 3);
    // The delete that failed runs again and ends the name.
    assert_eq!(h.delete(TEST_OWNER, "kept").await, 204);
    assert_eq!(h.delete(TEST_OWNER, "kept").await, 404);
    let listed = r#"{"resources":[{"type":"secret","tag":"lost"},{"type":"secret","tag":"old"}]}"#;
    assert_eq!(h.list(TEST_OWNER).await.body, listed);
    // The fake saw a marker at every write and every delete, the failed ones too.
    assert_eq!(h.shared.0.lock().unwrap().marked.len(), 8);
    h.check_calls();
}

/// A delete that failed after Trustee removed the value leaves the name listed: the writer
/// has no proof that the value is gone. A second delete or the next start removes the name.
#[tokio::test]
async fn a_delete_that_lands_and_fails_stays_listed_until_it_is_confirmed() {
    let listed = r#"{"resources":[{"type":"secret","tag":"x"}]}"#;
    for by_restart in [false, true] {
        let h = harness().await;
        assert_eq!(h.put(TEST_OWNER, "x").await, 204);
        // Trustee removes the value, and its answer never arrives.
        h.shared.0.lock().unwrap().deletes_land_and_fail = true;
        assert_eq!(h.delete(TEST_OWNER, "x").await, 502);
        assert!(h.stored().is_empty());
        assert_eq!(h.list(TEST_OWNER).await.body, listed);
        h.shared.0.lock().unwrap().deletes_land_and_fail = false;
        if by_restart {
            let done = reconcile(&h.app).await.map_err(|e| e.to_string()).unwrap();
            assert_eq!((done.added, done.removed), (0, 1));
        } else {
            assert_eq!(h.delete(TEST_OWNER, "x").await, 204);
        }
        assert_eq!(h.list(TEST_OWNER).await.body, r#"{"resources":[]}"#);
        assert_eq!(h.delete(TEST_OWNER, "x").await, 404);
        assert!(h.markers().is_empty());
    }
}

/// A delete with Trustee down leaves the stored name listed and its marker as it is.
#[tokio::test]
async fn a_delete_with_trustee_down_keeps_the_name_listed() {
    let h = harness().await;
    assert_eq!(h.put(TEST_OWNER, "x").await, 204);
    let down = Trustee::new(
        "127.0.0.1:1".parse().unwrap(),
        AdminKey::from_signing_key(SigningKey::from_slice(&[0x33; 48]).unwrap()),
    );
    let app = App::new(
        Keys::from_json(testing::TEST_TICKET_KEYS)
            .and_then(|keys| keys.for_audience(testing::TEST_AUDIENCE))
            .unwrap(),
        down,
        clock,
        Index::open(&h.index).unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let writer = listener.local_addr().unwrap();
    let served = Arc::new(app.unwrap());
    tokio::spawn(async move { axum::serve(listener, router(served)).await.unwrap() });
    let auth = bearer(TEST_OWNER);
    let p = path(TEST_OWNER, "secret", "x");
    assert_eq!(
        call(writer, "DELETE", &p, Some(&auth), b"").await.status,
        502
    );
    let secrets = h.index.join(TEST_OWNER).join("secret");
    assert!(secrets.join("x").is_file() && !secrets.join(".x").exists());
    let listed = r#"{"resources":[{"type":"secret","tag":"x"}]}"#;
    assert_eq!(h.list(TEST_OWNER).await.body, listed);
    assert_eq!(h.stored().len(), 1);
    // With Trustee back the same delete ends the name.
    assert_eq!(h.delete(TEST_OWNER, "x").await, 204);
    assert_eq!(h.list(TEST_OWNER).await.body, r#"{"resources":[]}"#);
    h.check_calls();
}

/// A pending name keeps its place under the owner limit, so the limit holds when Trustee
/// stored the value of a failed put. A delete of the pending name frees the place.
#[tokio::test]
async fn a_pending_name_counts_toward_the_limit_until_it_is_deleted() {
    let h = harness().await;
    for i in 0..MAX_RESOURCES_PER_OWNER - 1 {
        let r = Resource::parse(TEST_OWNER, "secret", &format!("s{i}")).unwrap();
        h.app.index.mark(&r).unwrap();
        h.app.index.confirm(&r).unwrap();
    }
    h.shared.0.lock().unwrap().writes_fail = true;
    assert_eq!(h.put(TEST_OWNER, "lost").await, 502);
    h.shared.0.lock().unwrap().writes_fail = false;
    assert_eq!(
        h.app.index.list(TEST_OWNER).unwrap().len(),
        MAX_RESOURCES_PER_OWNER - 1
    );
    assert_eq!(h.put(TEST_OWNER, "over").await, 409);
    // The failed put can run again at the limit, and a delete gives its place back.
    assert_eq!(h.put(TEST_OWNER, "lost").await, 204);
    assert_eq!(h.put(TEST_OWNER, "over").await, 409);
    assert_eq!(h.delete(TEST_OWNER, "lost").await, 204);
    h.shared.0.lock().unwrap().writes_fail = true;
    assert_eq!(h.put(TEST_OWNER, "again").await, 502);
    h.shared.0.lock().unwrap().writes_fail = false;
    assert_eq!(h.delete(TEST_OWNER, "again").await, 204);
    assert_eq!(h.put(TEST_OWNER, "over").await, 204);
    assert_eq!(h.markers().len(), MAX_RESOURCES_PER_OWNER);
    h.check_calls();
}

/// Two puts of one new name, the first of which fails: the name is listed after the second
/// alone, in either order of arrival.
#[tokio::test]
async fn parallel_puts_of_one_name_list_it_only_once_it_is_stored() {
    let h = Arc::new(harness().await);
    h.shared.0.lock().unwrap().fail_next_writes = 1;
    let puts: Vec<_> = (0..2)
        .map(|_| {
            let h = h.clone();
            tokio::spawn(async move { h.put(TEST_OWNER, "x").await })
        })
        .collect();
    let mut statuses = Vec::new();
    for put in puts {
        statuses.push(put.await.unwrap());
    }
    statuses.sort_unstable();
    assert_eq!(statuses, [204, 502]);
    assert_eq!(h.stored().len(), 1);
    let listed = r#"{"resources":[{"type":"secret","tag":"x"}]}"#;
    assert_eq!(h.list(TEST_OWNER).await.body, listed);
    // A later put that fails leaves the stored name listed.
    h.shared.0.lock().unwrap().fail_next_writes = 1;
    assert_eq!(h.put(TEST_OWNER, "x").await, 502);
    assert_eq!(h.list(TEST_OWNER).await.body, listed);
    h.check_calls();
}

/// The states that a stop of the VM can leave, and what the next start makes of each.
#[tokio::test]
async fn a_start_reconciles_the_index_with_the_store() {
    let index = index_dir();
    let name = |owner: &str, tag: &str| format!("{owner}/secret/{tag}");
    let mark = |tag: &str, listed: bool| {
        let r = Resource::parse(TEST_OWNER, "secret", tag).unwrap();
        let index = Index::open(&index).unwrap();
        index.mark(&r).unwrap();
        if listed {
            index.confirm(&r).unwrap();
        }
    };
    // Stopped after the marker and before the write, or during a delete: a pending marker
    // with no resource.
    mark("no-resource", false);
    // Stopped after the write and before the list entry: a pending marker with a resource.
    mark("landed", false);
    mark("stored", true);
    // A listed marker whose resource Trustee lost.
    mark("gone", true);
    Index::open(&index).unwrap().set_complete().unwrap();
    let store: BTreeMap<String, Vec<u8>> = [
        (name(TEST_OWNER, "stored"), vec![1]),
        (name(TEST_OWNER, "landed"), vec![1]),
        // Written by a build without an index: a resource with no marker.
        (name(TEST_OWNER, "old"), vec![1]),
        (name(OTHER_OWNER, "old"), vec![1]),
        // Names that are no writer resources stay out of the index.
        ("default/key/1".to_owned(), vec![1]),
        (format!("{TEST_OWNER}/image-kek/k"), vec![1]),
    ]
    .into();
    let h = harness_on(index.clone(), store).await;
    // The index was reconciled in an earlier run, so the writer serves at once. It lists no
    // pending name.
    let a = h.list(TEST_OWNER).await;
    let before =
        r#"{"resources":[{"type":"secret","tag":"gone"},{"type":"secret","tag":"stored"}]}"#;
    assert_eq!((a.status, a.body.as_str()), (200, before));
    let done = reconcile(&h.app).await.map_err(|e| e.to_string()).unwrap();
    let want = Reconciled {
        stored: 4,
        added: 2,
        removed: 2,
    };
    assert_eq!(done, want);
    let after = r#"{"resources":[{"type":"secret","tag":"landed"},{"type":"secret","tag":"old"},{"type":"secret","tag":"stored"}]}"#;
    assert_eq!(h.list(TEST_OWNER).await.body, after);
    assert_eq!(
        h.list(OTHER_OWNER).await.body,
        r#"{"resources":[{"type":"secret","tag":"old"}]}"#
    );
    assert_eq!(h.markers().len(), 4);
    assert_eq!(h.stored().len(), 6);
    // A second run changes nothing.
    let again = reconcile(&h.app).await.map_err(|e| e.to_string()).unwrap();
    assert_eq!((again.added, again.removed), (0, 0));
    assert_eq!(h.list(TEST_OWNER).await.body, after);
    // A resource from before the index is deleted like any other.
    assert_eq!(h.delete(TEST_OWNER, "old").await, 204);
}

/// A new index over a store that holds names is rebuilt once, and serves only after that.
#[tokio::test]
async fn an_empty_index_is_rebuilt_from_the_store_before_it_serves() {
    let store: BTreeMap<String, Vec<u8>> = (0..3)
        .map(|i| (format!("{TEST_OWNER}/secret/s{i}"), vec![1]))
        .collect();
    let h = harness_on(index_dir(), store).await;
    assert_eq!(h.list(TEST_OWNER).await.status, 503);
    assert_eq!(h.put(TEST_OWNER, "x").await, 503);
    assert_eq!(h.delete(TEST_OWNER, "s0").await, 503);
    assert!(h.markers().is_empty());
    h.shared.0.lock().unwrap().list_fails = true;
    assert!(reconcile(&h.app).await.is_err());
    assert_eq!(h.list(TEST_OWNER).await.status, 503);
    h.shared.0.lock().unwrap().list_fails = false;
    reconcile_until_done(h.app.clone()).await;
    assert_eq!(h.markers().len(), 3);
    assert_eq!(h.delete(TEST_OWNER, "s0").await, 204);
    let a = h.list(TEST_OWNER).await;
    let want = r#"{"resources":[{"type":"secret","tag":"s1"},{"type":"secret","tag":"s2"}]}"#;
    assert_eq!((a.status, a.body.as_str()), (200, want));
    // The next start needs no list, also when the owner deleted every name.
    for tag in ["s1", "s2"] {
        assert_eq!(h.delete(TEST_OWNER, tag).await, 204);
    }
    assert!(h.markers().is_empty());
    let again = harness_on(h.index.clone(), BTreeMap::new()).await;
    again.shared.0.lock().unwrap().list_fails = true;
    assert_eq!(again.list(TEST_OWNER).await.status, 200);
    assert_eq!(again.put(TEST_OWNER, "x").await, 204);
}

#[tokio::test]
async fn a_put_that_waited_uses_a_fresh_admin_token() {
    let h = harness().await;
    let auth = bearer(TEST_OWNER);
    let queue = h.app.writes.owner(TEST_OWNER).await;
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

/// A put that waits holds up its own owner and no other.
#[tokio::test]
async fn owners_do_not_wait_for_each_other() {
    let h = Arc::new(harness().await);
    let mine = Writes::lock_of(TEST_OWNER);
    let other = (0..99)
        .map(|i| format!("00000000-0000-4000-8000-0000000009{i:02}"))
        .find(|o| Writes::lock_of(o) != mine)
        .unwrap();
    let held = h.app.writes.owner(TEST_OWNER).await;
    let waiting = {
        let h = h.clone();
        tokio::spawn(async move { h.put(TEST_OWNER, "x").await })
    };
    assert_eq!(h.put(&other, "x").await, 204);
    assert_eq!(h.delete(&other, "x").await, 204);
    assert_eq!(h.list(TEST_OWNER).await.status, 200);
    assert!(!waiting.is_finished());
    assert!(!h.stored().contains_key(&format!("{TEST_OWNER}/secret/x")));
    drop(held);
    assert_eq!(waiting.await.unwrap(), 204);
    // The set of locks is fixed: any number of owners shares it.
    assert!((0..10_000).all(|i| Writes::lock_of(&i.to_string()) < Writes::LOCKS));
}

/// The lock of an owner follows a key that each run draws, so no name maps to a known lock.
#[test]
fn the_owner_locks_follow_a_random_key() {
    use std::collections::hash_map::RandomState;
    let owners: Vec<String> = (0..256).map(|i| format!("acct-{i}")).collect();
    let locks = |key: &RandomState| -> Vec<usize> {
        owners.iter().map(|o| Writes::lock_under(key, o)).collect()
    };
    let (a, b) = (RandomState::new(), RandomState::new());
    assert_ne!(locks(&a), locks(&b));
    // One key gives one owner one lock, and the process key does the same.
    assert_eq!(locks(&a), locks(&a));
    assert!(locks(&a).iter().all(|l| *l < Writes::LOCKS));
    assert_eq!(Writes::lock_of("acct-1"), Writes::lock_of("acct-1"));
}

/// The names of other owners cost a request nothing: with more than 4 MiB of them in the
/// store, where Trustee's list fails, every request of this owner still works.
#[tokio::test]
async fn other_owners_names_do_not_reach_a_request() {
    let h = harness().await;
    {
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
        fake.list_fails = true;
    }
    assert_eq!(h.put(TEST_OWNER, "x").await, 204);
    let a = h.list(TEST_OWNER).await;
    assert_eq!(a.status, 200);
    assert_eq!(a.body, r#"{"resources":[{"type":"secret","tag":"x"}]}"#);
    assert_eq!(h.delete(TEST_OWNER, "x").await, 204);
    assert_eq!(h.delete(TEST_OWNER, "x").await, 404);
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

/// A put whose marker sync failed writes nothing. The next put syncs the marker again before
/// its Trustee write, so a stop of the VM cannot leave the value without its marker.
#[tokio::test]
async fn a_put_after_a_failed_sync_syncs_the_marker_first() {
    let h = harness().await;
    assert_eq!(h.put(TEST_OWNER, "first").await, 204);
    h.shared.0.lock().unwrap().calls.clear();
    let secrets = h.index.join(TEST_OWNER).join("secret");
    h.app.index.fail_syncs(&secrets, 1);
    assert_eq!(h.put(TEST_OWNER, "x").await, 500);
    assert!(h.calls().is_empty(), "a put wrote after a failed sync");
    assert!(secrets.join(".x").is_file() && !secrets.join("x").exists());
    let before = h.app.index.syncs();
    assert_eq!(h.put(TEST_OWNER, "x").await, 204);
    assert!(
        h.app.index.syncs() > before,
        "the put wrote with no sync of its marker"
    );
    assert_eq!(h.stored().len(), 2);
    h.check_calls();
}

/// Trustee's store is on the file system of the index. A put or a delete is acknowledged only
/// after a sync of that file system, so a stop of the VM loses no acknowledged change.
#[tokio::test]
async fn a_change_is_acknowledged_after_a_sync_of_the_store() {
    let h = harness().await;
    let secrets = h.index.join(TEST_OWNER).join("secret");
    let name = format!("{TEST_OWNER}/secret/x");
    // A new name: Trustee took the value and the sync failed. The name stays pending.
    h.app.index.fail_settles(1);
    assert_eq!(h.put(TEST_OWNER, "x").await, 500);
    assert!(h.stored().contains_key(&name));
    assert!(secrets.join(".x").is_file() && !secrets.join("x").exists());
    assert_eq!(h.put(TEST_OWNER, "x").await, 204);
    assert!(secrets.join("x").is_file() && !secrets.join(".x").exists());
    // A new value of a listed name gets no acknowledgement either, and the name stays listed.
    h.app.index.fail_settles(1);
    assert_eq!(h.put(TEST_OWNER, "x").await, 500);
    assert!(secrets.join("x").is_file());
    assert_eq!(h.put(TEST_OWNER, "x").await, 204);
    // A delete keeps the marker until the removal is on the disk.
    h.app.index.fail_settles(1);
    assert_eq!(h.delete(TEST_OWNER, "x").await, 500);
    assert!(!h.stored().contains_key(&name));
    assert!(secrets.join("x").is_file());
    assert_eq!(h.delete(TEST_OWNER, "x").await, 204);
    assert!(!secrets.exists());
    // Each acknowledged change made one sync of the whole file system after Trustee's answer.
    let before = h.app.index.settles();
    assert_eq!(h.put(TEST_OWNER, "y").await, 204);
    assert_eq!(h.app.index.settles(), before + 1);
    assert_eq!(h.delete(TEST_OWNER, "y").await, 204);
    assert_eq!(h.app.index.settles(), before + 2);
}

/// A store of `n` names of one owner, none in the index yet.
fn big_store(n: usize) -> BTreeMap<String, Vec<u8>> {
    (0..n)
        .map(|i| (format!("{TEST_OWNER}/secret/s{i:04}"), vec![1]))
        .collect()
}

/// A rebuild on a slow disk takes longer than the Trustee time limit, which bounds each wait
/// for Trustee and not the work on the index.
#[tokio::test]
async fn a_rebuild_slower_than_the_trustee_limit_completes() {
    let limit = std::time::Duration::from_millis(300);
    let h = harness_with(index_dir(), big_store(60), limit).await;
    h.shared.0.lock().unwrap().list_pieces = Some(256);
    h.app.index.slow_syncs(std::time::Duration::from_millis(10));
    let started = std::time::Instant::now();
    let done = reconcile(&h.app).await.map_err(|e| e.to_string()).unwrap();
    assert!(started.elapsed() > limit);
    assert_eq!((done.stored, done.added, done.removed), (60, 60, 0));
    assert_eq!(h.markers().len(), 60);
}

/// A full queue waits for the index as long as it needs: the Trustee time limit bounds the
/// waits for Trustee alone.
#[tokio::test]
async fn a_slow_index_does_not_fail_the_list() {
    let limit = std::time::Duration::from_millis(100);
    let h = harness_with(index_dir(), big_store(12), limit).await;
    h.shared.0.lock().unwrap().list_pieces = Some(256);
    // Each new marker takes three syncs, longer than the limit.
    h.app.index.slow_syncs(std::time::Duration::from_millis(50));
    let done = reconcile(&h.app).await.map_err(|e| e.to_string()).unwrap();
    assert_eq!((done.stored, done.added), (12, 12));
}

/// The index work of a rebuild runs off the request threads: a timer on the same runtime fires
/// on time while the rebuild runs.
#[tokio::test]
async fn a_rebuild_does_not_hold_up_the_runtime() {
    let h = harness_with(
        index_dir(),
        big_store(60),
        std::time::Duration::from_secs(10),
    )
    .await;
    h.shared.0.lock().unwrap().list_pieces = Some(1024);
    h.app.index.slow_syncs(std::time::Duration::from_millis(10));
    let app = h.app.clone();
    let rebuild = tokio::spawn(async move { reconcile(&app).await.map_err(|e| e.to_string()) });
    let mut late = std::time::Duration::ZERO;
    while !rebuild.is_finished() {
        let started = std::time::Instant::now();
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        late = late.max(started.elapsed());
    }
    rebuild.await.unwrap().unwrap();
    assert_eq!(h.markers().len(), 60);
    assert!(
        late < std::time::Duration::from_millis(200),
        "a timer fired {late:?} late"
    );
}

#[test]
fn seen_names_are_never_missed() {
    let mut seen = Seen::new();
    let name = |i: u32| format!("{TEST_OWNER}/secret/s{i}");
    (0..5000).for_each(|i| seen.add(&name(i)));
    assert!((0..5000).all(|i| seen.has(&name(i))));
    // A name that was not added is taken for a seen one only by rare chance.
    assert!((5000..10_000).filter(|i| seen.has(&name(*i))).count() < 5);
}

#[test]
fn stored_names_parse_only_as_writer_resources() {
    let ok = Resource::from_stored(&format!("{TEST_OWNER}/registry/auth")).unwrap();
    assert_eq!((ok.kind.as_str(), ok.tag.as_str()), ("registry", "auth"));
    for bad in [
        format!("{TEST_OWNER}/image-kek/k"),
        format!("{TEST_OWNER}/secret"),
        format!("{TEST_OWNER}/secret/a/b"),
        format!("{TEST_OWNER}/secret/../x"),
        "default/secret/a".to_string(),
        String::new(),
    ] {
        assert!(Resource::from_stored(&bad).is_none(), "{bad}");
    }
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

/// A delete runs to its end when its client goes away: the owner lock stays held until the
/// marker is gone, so no later put of the name runs between the two steps.
#[tokio::test]
async fn a_dropped_delete_keeps_the_owner_lock_until_it_ends() {
    let h = harness().await;
    assert_eq!(h.put(TEST_OWNER, "x").await, 204);
    h.shared.0.lock().unwrap().calls.clear();
    h.app.index.slow_syncs(std::time::Duration::from_secs(1));
    let (addr, auth, p) = (
        h.writer,
        bearer(TEST_OWNER),
        path(TEST_OWNER, "secret", "x"),
    );
    let client = tokio::spawn(async move { call(addr, "DELETE", &p, Some(&auth), b"").await });
    while h.calls().is_empty() {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    client.abort();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let wait = std::time::Duration::from_millis(200);
    let held = tokio::time::timeout(wait, h.app.writes.owner(TEST_OWNER))
        .await
        .is_err();
    assert!(
        held,
        "a dropped delete let the owner lock go before its marker was removed"
    );
    drop(h.app.writes.owner(TEST_OWNER).await);
    assert!(h.markers().is_empty());
    assert!(h.stored().is_empty());
}

/// A put whose client goes away while it waits for the owner lock ends there: it holds no
/// memory and writes nothing later.
#[tokio::test]
async fn a_put_dropped_while_it_waits_never_runs() {
    let h = harness().await;
    let held = h.app.writes.owner(TEST_OWNER).await;
    let (addr, auth, p) = (
        h.writer,
        bearer(TEST_OWNER),
        path(TEST_OWNER, "secret", "x"),
    );
    let client = tokio::spawn(async move { call(addr, "PUT", &p, Some(&auth), b"v").await });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    client.abort();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    drop(held);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(h.calls().is_empty(), "a dropped put ran after its wait");
    assert!(h.markers().is_empty());
}

#[test]
fn each_reconcile_hashes_the_names_anew() {
    let name = format!("{TEST_OWNER}/secret/a");
    let places: std::collections::BTreeSet<_> = (0..4).map(|_| Seen::new().places(&name)).collect();
    assert!(
        places.len() > 1,
        "every filter puts a name in the same places"
    );
}
