//! The writer API against a fake Trustee that checks admin tokens as Trustee's `bearer_jwt`
//! and `regex_acl` do, stores or replaces a value as Trustee does, and records every call.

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

const GENESIS: [u8; 64] = [0x44; 64];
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
    list_reverse: bool,
    /// Answers every write and delete with 500 and changes nothing.
    writes_fail: bool,
    /// Answers every write and delete with this status and changes nothing.
    answers: Option<StatusCode>,
    /// Answers every write to a holder record with this status and changes nothing.
    holder_answers: Option<StatusCode>,
    /// Stores the value of a write and then answers 500.
    writes_land_and_fail: bool,
    /// Removes the value at a delete and then answers 500.
    deletes_land_and_fail: bool,
    /// Waits this long before it handles a write or a delete.
    delay: std::time::Duration,
    /// Keeps every write and delete waiting while it is set.
    holds: bool,
    /// The writes and deletes that arrived.
    arrived: usize,
    /// Drops a write or a delete whose caller went away during the wait.
    drops_with_its_caller: bool,
    /// Answers the usage with this status and body.
    usage: Option<(StatusCode, String)>,
    /// Refuses each change, as Trustee does without write access to its storage.
    frozen: bool,
    /// Keeps every usage count waiting while it is set.
    usage_holds: bool,
}

/// The usage as the patched Trustee counts it: the totals of each first segment, sorted.
fn count(store: &BTreeMap<String, Vec<u8>>, query: &str) -> Bytes {
    let (limit, after) = query
        .strip_prefix("usage=")
        .and_then(|q| q.split_once("&after="))
        .unwrap();
    let mut totals: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
    for (name, value) in store {
        let total = totals.entry(name.split('/').next().unwrap()).or_default();
        *total = (total.0 + 1, total.1 + value.len() as u64);
    }
    let totals: Vec<_> = totals
        .into_iter()
        .filter(|(name, _)| *name > after)
        .take(limit.parse().unwrap())
        .map(
            |(name, (keys, bytes))| serde_json::json!({"name": name, "keys": keys, "bytes": bytes}),
        )
        .collect();
    serde_json::to_vec(&totals).unwrap().into()
}

type Shared = Arc<(Mutex<Fake>, VerifyingKey)>;

/// The condition of a change as the patched Trustee checks it.
fn condition_ok(store: &BTreeMap<String, Vec<u8>>, name: &str, query: Option<&str>) -> bool {
    let Some(query) = query else { return true };
    let (record, current) = query
        .strip_prefix("record=")
        .and_then(|q| q.split_once("&current="))
        .unwrap();
    let prefix = format!("{}/{record}/", name.split('/').next().unwrap());
    let last = store.keys().filter_map(|n| n.strip_prefix(&prefix)).max();
    last.unwrap_or_default() == current
}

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
    // Trustee matches the ACL against the path with its query.
    static ACL: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        let toml = include_str!("../../../trustee/kbs.toml");
        let (_, acl) = toml.split_once("allowed_endpoints = \"").unwrap();
        regex::Regex::new(acl.split_once('"').unwrap().0).unwrap()
    });
    let acl = ACL.is_match(request.uri().path_and_query().unwrap().as_str());
    claims["iss"] == admin::ISSUER
        && claims["aud"] == admin::AUDIENCE
        && claims["role"] == admin::ROLE
        && claims["exp"].as_i64().is_some_and(|e| e > clock())
        && acl
}

async fn fake_trustee(State(shared): State<Shared>, request: Request) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let (delay, drops) = {
        let fake = shared.0.lock().unwrap();
        (fake.delay, fake.drops_with_its_caller)
    };
    let handle = async move {
        if request.method() != Method::GET {
            shared.0.lock().unwrap().arrived += 1;
            tokio::time::sleep(delay).await;
            while shared.0.lock().unwrap().holds {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }
        if request.uri().query().is_some() {
            while shared.0.lock().unwrap().usage_holds {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }
        fake_answer(shared, request).await
    };
    // A write or a delete ends in its own task, also when the writer has gone away.
    let (status, body) = match drops {
        true => handle.await,
        false => tokio::spawn(handle).await.unwrap(),
    };
    (status, body).into_response()
}

async fn fake_answer(shared: Shared, request: Request) -> (StatusCode, Bytes) {
    let (fake, key) = &*shared;
    let admin = admin_ok(key, &request);
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let query = request.uri().query().map(str::to_owned);
    let body = axum::body::to_bytes(request.into_body(), 1 << 20)
        .await
        .unwrap();
    let mut fake = fake.lock().unwrap();
    fake.calls.push((method.clone(), path.clone(), admin));
    let rest = path.strip_prefix("/kbs/v0/resource");
    let name = rest.filter(|r| r.len() > 1).map(|r| r[1..].to_owned());
    let failed = (StatusCode::INTERNAL_SERVER_ERROR, Bytes::new());
    match (method, name) {
        (_, _) if !admin => (StatusCode::UNAUTHORIZED, Bytes::new()),
        (Method::POST | Method::DELETE, Some(_)) if fake.frozen => {
            (StatusCode::SERVICE_UNAVAILABLE, Bytes::new())
        }
        (Method::GET, None) if query.is_some() => match fake.usage.clone() {
            Some((status, body)) => (status, body.into()),
            None => (StatusCode::OK, count(&fake.store, &query.unwrap())),
        },
        (Method::GET, None) if rest == Some("") && fake.list_fails => failed,
        (Method::GET, None) if rest == Some("") => {
            let mut names: Vec<&String> = fake.store.keys().collect();
            if fake.list_reverse {
                names.reverse();
            }
            (StatusCode::OK, serde_json::to_vec(&names).unwrap().into())
        }
        (Method::POST | Method::DELETE, Some(_)) if fake.writes_fail => failed,
        (Method::POST | Method::DELETE, Some(_)) if fake.answers.is_some() => {
            (fake.answers.unwrap_or_default(), Bytes::new())
        }
        (Method::POST, Some(name))
            if name.contains("/_holder.") && fake.holder_answers.is_some() =>
        {
            (fake.holder_answers.unwrap_or_default(), Bytes::new())
        }
        (Method::POST | Method::DELETE, Some(name))
            if !condition_ok(&fake.store, &name, query.as_deref()) =>
        {
            (StatusCode::PRECONDITION_FAILED, Bytes::new())
        }
        (Method::POST, Some(name)) => {
            fake.store.insert(name, body.to_vec());
            match fake.writes_land_and_fail {
                true => failed,
                false => (StatusCode::OK, Bytes::new()),
            }
        }
        (Method::DELETE, Some(name)) => {
            fake.store.remove(&name);
            match fake.deletes_land_and_fail {
                true => failed,
                false => (StatusCode::OK, Bytes::new()),
            }
        }
        _ => (StatusCode::UNAUTHORIZED, Bytes::new()),
    }
}

struct Harness {
    writer: SocketAddr,
    internal: SocketAddr,
    shared: Shared,
}

/// A writer on an empty fake Trustee.
async fn harness() -> Harness {
    harness_with_changes(
        BTreeMap::new(),
        std::time::Duration::from_secs(10),
        MAX_CHANGES,
    )
    .await
}

/// A writer on a fake Trustee that holds `store`, with a Trustee time limit of `limit`.
async fn harness_with(store: BTreeMap<String, Vec<u8>>, limit: std::time::Duration) -> Harness {
    harness_with_changes(store, limit, MAX_CHANGES).await
}

async fn harness_with_changes(
    store: BTreeMap<String, Vec<u8>>,
    limit: std::time::Duration,
    max_changes: usize,
) -> Harness {
    let admin = SigningKey::from_slice(&[0x33; 48]).unwrap();
    let fake = Fake {
        store,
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
        GENESIS,
    )
    .with_max_changes(max_changes);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let writer = listener.local_addr().unwrap();
    let app = Arc::new(app);
    let grants = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let internal = grants.local_addr().unwrap();
    let private = grant_router(app.clone());
    tokio::spawn(async move { axum::serve(grants, private).await.unwrap() });
    tokio::spawn(async move { axum::serve(listener, router(app)).await.unwrap() });
    Harness {
        writer,
        internal,
        shared,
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
    if path == "/internal/guest" {
        head.push_str("Content-Type: application/json\r\n");
    }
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

    /// The Trustee calls that carried a value.
    fn writes(&self) -> usize {
        let calls = self.calls();
        calls.iter().filter(|c| c.0 == Method::POST).count()
    }

    fn fake(&self) -> std::sync::MutexGuard<'_, Fake> {
        self.shared.0.lock().unwrap()
    }

    async fn put_as(&self, owner: &str, kind: &str, tag: &str, value: &[u8]) -> u16 {
        let auth = bearer(owner);
        let p = path(owner, kind, tag);
        call(self.writer, "PUT", &p, Some(&auth), value)
            .await
            .status
    }

    async fn put(&self, tag: &str, value: &[u8]) -> u16 {
        self.put_as(TEST_OWNER, "secret", tag, value).await
    }

    async fn delete(&self, tag: &str) -> u16 {
        let auth = bearer(TEST_OWNER);
        let p = path(TEST_OWNER, "secret", tag);
        call(self.writer, "DELETE", &p, Some(&auth), b"")
            .await
            .status
    }

    async fn list(&self, owner: &str) -> Answer {
        self.list_after(owner, None).await
    }

    async fn list_after(&self, owner: &str, after: Option<&str>) -> Answer {
        let auth = bearer(owner);
        let mut p = format!("/triton/v1/resource/{owner}");
        if let Some(after) = after {
            p.push_str("?after=");
            p.push_str(after);
        }
        call(self.writer, "GET", &p, Some(&auth), b"").await
    }

    /// The writer never asks Trustee for a value, and every call carries a valid admin token.
    fn check_calls(&self) {
        for (method, path, admin) in self.calls() {
            assert!(admin, "{method} {path} without a valid admin token");
            let name = path.trim_start_matches("/kbs/v0/resource");
            assert!(
                method != Method::GET || name.is_empty(),
                "the writer read from Trustee: {path}"
            );
            assert!(matches!(name.split('/').count(), 1 | 4), "{path}");
        }
    }
}

fn name(tag: &str) -> String {
    format!("{TEST_OWNER}/secret/{tag}")
}

fn listed(names: &[(&str, &str)]) -> String {
    let names: Vec<String> = names
        .iter()
        .map(|(kind, tag)| format!(r#"{{"type":"{kind}","tag":"{tag}"}}"#))
        .collect();
    format!(r#"{{"resources":[{}]}}"#, names.join(","))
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

/// A put stores a value under a free name and replaces the value of a stored name. Both
/// get 204, for the same bytes too.
#[tokio::test]
async fn a_put_stores_or_replaces_the_value() {
    let h = harness().await;
    assert_eq!(h.put("x", b"first").await, 204);
    for value in [&b"second"[..], b"second", b"", b"third"] {
        assert_eq!(h.put("x", value).await, 204);
        assert_eq!(h.stored()[&name("x")], value);
    }
    assert_eq!(h.list(TEST_OWNER).await.body, listed(&[("secret", "x")]));
    // Another tag and another type are other names.
    assert_eq!(h.put("y", b"fourth").await, 204);
    assert_eq!(h.put_as(TEST_OWNER, "other", "x", b"fifth").await, 204);
    assert_eq!(h.stored()[&name("x")], b"third");
    assert_eq!(h.delete("missing").await, 204);
    assert_eq!(h.delete("x").await, 204);
    assert_eq!(h.delete("x").await, 204);
    assert_eq!(h.put("x", b"sixth").await, 204);
    assert_eq!(h.stored()[&name("x")], b"sixth");
    assert_eq!(
        h.list(TEST_OWNER).await.body,
        listed(&[("other", "x"), ("secret", "x"), ("secret", "y")])
    );
    assert_eq!(h.writes(), 8);
    h.check_calls();
}

/// Parallel puts of different values to one name all get 204. The name holds one of the
/// values whole: the last one to reach Trustee.
#[tokio::test]
async fn parallel_puts_of_one_name_all_store_and_one_value_stays() {
    let h = Arc::new(harness().await);
    let puts: Vec<_> = (1..=8u8)
        .map(|i| {
            let h = h.clone();
            tokio::spawn(async move { h.put("x", &[i; 32]).await })
        })
        .collect();
    for put in puts {
        assert_eq!(put.await.unwrap(), 204);
    }
    let stored = h.stored()[&name("x")].clone();
    assert!((1..=8u8).any(|i| stored == [i; 32]), "{stored:?}");
    assert_eq!(h.writes(), 8);
    assert_eq!(h.list(TEST_OWNER).await.body, listed(&[("secret", "x")]));
    h.check_calls();
}

/// Only a 200 of Trustee is a 204. Every other answer of Trustee is 502, and the writer
/// keeps nothing from it.
#[tokio::test]
async fn any_other_answer_of_trustee_is_502() {
    let h = harness().await;
    for status in [401u16, 403, 404, 409, 500, 204] {
        h.fake().answers = Some(StatusCode::from_u16(status).unwrap());
        assert_eq!(h.put("x", b"v").await, 502, "{status}");
        assert_eq!(h.delete("x").await, 502, "{status}");
    }
    h.fake().answers = None;
    assert!(h.stored().is_empty());
    assert_eq!(h.put("x", b"w").await, 204);
    assert_eq!(h.stored()[&name("x")], b"w");
    h.check_calls();
}

/// Trustee stored the value and its answer failed or was lost: the put gets 502 and the
/// value is stored. The repeated put gets 204.
#[tokio::test]
async fn a_put_that_lands_and_fails_is_stored() {
    let h = harness().await;
    h.fake().writes_land_and_fail = true;
    assert_eq!(h.put("x", b"first").await, 502);
    h.fake().writes_land_and_fail = false;
    assert_eq!(h.list(TEST_OWNER).await.body, listed(&[("secret", "x")]));
    assert_eq!(h.stored()[&name("x")], b"first");
    assert_eq!(h.put("x", b"first").await, 204);
    assert_eq!(h.put("x", b"second").await, 204);
    assert_eq!(h.stored()[&name("x")], b"second");
    h.check_calls();
}

/// A put that passes the writer's time limit gets 502 and can still land in Trustee later.
/// It then replaces a value that was stored meanwhile. A put after it stores its own value.
#[tokio::test]
async fn a_late_put_lands_after_its_502() {
    let h = harness_with(BTreeMap::new(), std::time::Duration::from_millis(500)).await;
    h.fake().delay = std::time::Duration::from_millis(1500);
    assert_eq!(h.put("x", b"slow").await, 502);
    h.fake().delay = std::time::Duration::ZERO;
    assert_eq!(h.put("x", b"quick").await, 204);
    assert_eq!(h.stored()[&name("x")], b"quick");
    for _ in 0..500 {
        if h.stored().get(&name("x")).map(Vec::as_slice) == Some(b"slow") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(h.stored()[&name("x")], b"slow");
    assert_eq!(h.put("x", b"quick").await, 204);
    assert_eq!(h.stored()[&name("x")], b"quick");
    h.check_calls();
}

/// A delete that failed after Trustee removed the value: the list tells the truth, and a put
/// stores the value again.
#[tokio::test]
async fn a_put_after_a_delete_that_landed_and_failed_stores_the_value() {
    let h = harness().await;
    assert_eq!(h.put("x", b"key").await, 204);
    h.fake().deletes_land_and_fail = true;
    assert_eq!(h.delete("x").await, 502);
    h.fake().deletes_land_and_fail = false;
    assert_eq!(h.list(TEST_OWNER).await.body, listed(&[]));
    assert_eq!(h.put("x", b"key").await, 204);
    assert_eq!(h.stored()[&name("x")], b"key");
    // A delete that failed before Trustee removed the value leaves it.
    h.fake().writes_fail = true;
    assert_eq!(h.delete("x").await, 502);
    h.fake().writes_fail = false;
    assert_eq!(h.list(TEST_OWNER).await.body, listed(&[("secret", "x")]));
    assert_eq!(h.stored()[&name("x")], b"key");
    h.check_calls();
}

/// At most `MAX_CHANGES` puts and deletes run at a time, also when their clients went away.
/// One more gets 503 and reaches Trustee with nothing. The list has no part in the bound.
#[tokio::test]
async fn a_change_over_the_bound_gets_503() {
    const LIMIT: usize = 4;
    let h = Arc::new(
        harness_with_changes(BTreeMap::new(), std::time::Duration::from_secs(60), LIMIT).await,
    );
    assert_eq!(h.put("old", b"v").await, 204);
    h.fake().holds = true;
    let auth = bearer(TEST_OWNER);
    let mut clients = Vec::new();
    for i in 0..LIMIT {
        let (method, tag) = match i % 2 {
            0 => ("PUT", format!("n{i}")),
            _ => ("DELETE", format!("d{i}")),
        };
        let (addr, auth, p) = (h.writer, auth.clone(), path(TEST_OWNER, "secret", &tag));
        clients.push(tokio::spawn(async move {
            call(addr, method, &p, Some(&auth), b"v").await
        }));
    }
    let until = |want: usize, h: Arc<Harness>, arrived: bool| async move {
        for _ in 0..500 {
            let now = match arrived {
                true => h.fake().arrived,
                false => h.calls().iter().filter(|c| c.0 != Method::GET).count(),
            };
            if now == want {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("the fake Trustee never got to {want}");
    };
    until(1 + LIMIT, h.clone(), true).await;
    // The clients go away. Their changes still run and still hold their places.
    clients.iter().for_each(|c| c.abort());
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let limit = std::time::Duration::from_secs(5);
    assert_eq!(
        tokio::time::timeout(limit, h.put("over", b"v")).await,
        Ok(503)
    );
    assert_eq!(tokio::time::timeout(limit, h.delete("old")).await, Ok(503));
    assert_eq!(h.list(TEST_OWNER).await.status, 200);
    assert_eq!(
        h.fake().arrived,
        1 + LIMIT,
        "a refused change reached Trustee"
    );
    h.fake().holds = false;
    until(1 + LIMIT, h.clone(), false).await;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert_eq!(h.put("over", b"v").await, 204);
    assert_eq!(h.delete("old").await, 204);
    assert_eq!(h.stored().len(), LIMIT / 2 + 1);
    assert_eq!(MAX_CHANGES, 256);
    h.check_calls();
}

#[tokio::test]
async fn a_large_list_fits_in_bounded_pages() {
    let h = harness().await;
    let long = "t".repeat(59);
    let want: Vec<_> = (0..8000)
        .map(|i| Name {
            kind: format!("{i:04}{long}"),
            tag: format!("{i:04}{long}"),
        })
        .collect();
    {
        let mut fake = h.fake();
        // 7133 names of the longest type and tag make a list of 1,048,566 bytes.
        for name in &want[..7133] {
            fake.store
                .insert(format!("{TEST_OWNER}/{}", name.cursor()), vec![1]);
        }
        for i in 0..2000 {
            fake.store
                .insert(format!("{OTHER_OWNER}/secret/{i:04}{long}"), vec![1]);
        }
    }
    let answer = h.list(TEST_OWNER).await;
    assert_eq!((answer.status, answer.body.len()), (200, 1_048_566));
    let page: List = serde_json::from_str(&answer.body).unwrap();
    assert_eq!(page.resources, want[..7133]);
    assert!(page.next.is_none());

    {
        let mut fake = h.fake();
        for name in &want[7133..] {
            fake.store
                .insert(format!("{TEST_OWNER}/{}", name.cursor()), vec![1]);
        }
        fake.list_reverse = true;
    }
    let answer = h.list(TEST_OWNER).await;
    assert_eq!(answer.status, 200);
    assert!(answer.body.len() <= MAX_LIST);
    let first: List = serde_json::from_str(&answer.body).unwrap();
    let next = first.next.unwrap();
    assert_eq!(next, first.resources.last().unwrap().cursor());
    h.fake().list_reverse = false;
    assert_eq!(answer.body, h.list(TEST_OWNER).await.body);
    let encoded_next = next.replace('/', "%2F");
    let answer = h.list_after(TEST_OWNER, Some(&encoded_next)).await;
    assert_eq!(answer.status, 200);
    assert!(answer.body.len() <= MAX_LIST);
    let second: List = serde_json::from_str(&answer.body).unwrap();
    assert!(second.next.is_none());
    let actual: Vec<_> = first
        .resources
        .into_iter()
        .chain(second.resources)
        .collect();
    assert_eq!(actual, want);
    assert_eq!(
        h.list_after(TEST_OWNER, Some("secret/../x")).await.status,
        400
    );
    h.check_calls();
}

/// Any type and any tag of the name grammar is stored, with a value of any length up to the
/// cap, the empty one too. No type has a rule of its own.
#[tokio::test]
async fn any_type_and_any_length_is_stored() {
    let h = harness().await;
    let long = "a".repeat(63);
    let mut want = Vec::new();
    for (kind, tag, len) in [
        ("image-key", "default.aaaaaaaaaaaaaaaa", 32),
        ("image-key", "short", 31),
        ("image-key", "long", 33),
        ("registry", "auth", 1),
        ("secret", "empty", 0),
        ("secret", "max", MAX_VALUE),
        ("x", "0", 7),
        ("0.a_b-c", "a_b-c.0", 7),
        (long.as_str(), long.as_str(), 7),
    ] {
        let value = vec![b'v'; len];
        assert_eq!(
            h.put_as(TEST_OWNER, kind, tag, &value).await,
            204,
            "{kind}/{tag}"
        );
        assert_eq!(h.stored()[&format!("{TEST_OWNER}/{kind}/{tag}")], value);
        want.push((kind, tag));
    }
    want.sort();
    assert_eq!(h.list(TEST_OWNER).await.body, listed(&want));
    h.check_calls();
}

/// A body over the cap gets 413 and reaches Trustee with nothing. A declared length over the
/// cap is refused unread, and a body without a length is read to the first frame past the cap.
#[tokio::test]
async fn a_body_over_the_cap_is_refused_at_the_cap() {
    let h = harness().await;
    let auth = bearer(TEST_OWNER);
    for kind in ["image-key", "secret"] {
        let over = vec![b'a'; MAX_VALUE + 1];
        assert_eq!(
            h.put_as(TEST_OWNER, kind, "over", &over).await,
            413,
            "{kind}"
        );
        let p = path(TEST_OWNER, kind, "open");
        let declared = format!("Content-Length: {}", MAX_VALUE + 1);
        assert_eq!(raw_put(h.writer, &p, &auth, &declared, b"").await, 413);
        let declared = "Content-Length: 1073741824";
        assert_eq!(raw_put(h.writer, &p, &auth, declared, b"abc").await, 413);
        let mut chunk = format!("{:x}\r\n", MAX_VALUE + 1).into_bytes();
        chunk.extend(std::iter::repeat_n(b'a', MAX_VALUE + 1));
        chunk.extend(b"\r\n");
        let chunked = "Transfer-Encoding: chunked";
        assert_eq!(raw_put(h.writer, &p, &auth, chunked, &chunk).await, 413);
    }
    assert!(h.calls().is_empty() && h.stored().is_empty());
    assert_eq!(MAX_VALUE, 256 * 1024);
}

#[tokio::test]
async fn names_outside_the_grammar_do_not_exist() {
    let long = "a".repeat(64);
    let upper_owner = TEST_OWNER.replace('0', "A");
    for (o, k, t) in [
        (TEST_OWNER, "Secret", "x"),
        (TEST_OWNER, "secret", "X"),
        (TEST_OWNER, "secret", ".x"),
        (TEST_OWNER, ".secret", "x"),
        (TEST_OWNER, "secret", "-x"),
        (TEST_OWNER, "_secret", "x"),
        (TEST_OWNER, "secret", long.as_str()),
        (TEST_OWNER, long.as_str(), "x"),
        (TEST_OWNER, "..", "x"),
        (TEST_OWNER, "secret", ".."),
        ("default", "secret", "x"),
        (upper_owner.as_str(), "secret", "x"),
        ("triton-op", TEST_OWNER, "secret"),
        ("triton-op", TEST_OWNER, "Registry-auth"),
        ("triton-op", upper_owner.as_str(), "registry-auth"),
    ] {
        assert!(Resource::route(o, k, t).is_none(), "{o}/{k}/{t}");
    }
    assert!(tag_ok(&"a".repeat(63)));
    let h = harness().await;
    let auth = bearer(TEST_OWNER);
    for p in [
        path(TEST_OWNER, "Secret", "x"),
        path(TEST_OWNER, "secret", "a%2fb"),
        "/kbs/v0/resource".to_string(),
    ] {
        let a = call(h.writer, "PUT", &p, Some(&auth), b"v").await;
        assert!(matches!(a.status, 404 | 405), "{p}: {}", a.status);
    }
    assert!(h.calls().is_empty() && h.stored().is_empty());
}

#[tokio::test]
async fn owners_are_isolated() {
    let h = harness().await;
    let mine = bearer(TEST_OWNER);
    assert_eq!(h.put_as(OTHER_OWNER, "secret", "x", b"b").await, 204);
    for (method, p) in [
        ("PUT", path(OTHER_OWNER, "secret", "x")),
        ("PUT", path(OTHER_OWNER, "secret", "new")),
        ("DELETE", path(OTHER_OWNER, "secret", "x")),
        ("GET", format!("/triton/v1/resource/{OTHER_OWNER}")),
    ] {
        let a = call(h.writer, method, &p, Some(&mine), b"a").await;
        assert_eq!(a.status, 403, "{method} {p}");
    }
    // The one put, and the list before it.
    assert_eq!(
        h.calls().len(),
        2,
        "a ticket of another owner reached Trustee"
    );
    assert_eq!(h.stored()[&format!("{OTHER_OWNER}/secret/x")], b"b");
    // The same name under this owner is free, and the list holds only the caller's names.
    assert_eq!(h.put("x", b"a").await, 204);
    assert_eq!(h.list(TEST_OWNER).await.body, listed(&[("secret", "x")]));
    assert_eq!(h.list(OTHER_OWNER).await.body, listed(&[("secret", "x")]));
    assert_eq!(h.delete("x").await, 204);
    assert_eq!(h.stored()[&format!("{OTHER_OWNER}/secret/x")], b"b");
    h.check_calls();
}

/// A ticket with the operator scope for `owner`, with `extra` scope values beside it.
fn operator(owner: &str, extra: &[&str]) -> String {
    let mut claims = Claims::new(owner, NOW - 10);
    let mut scope = vec![crate::ticket::OPERATOR_SCOPE];
    scope.extend(extra);
    claims.scope = serde_json::json!(scope);
    format!("Bearer {}", testing::ticket(&claims))
}

fn operator_path(owner: &str, name: &str) -> String {
    format!("/triton/v1/resource/triton-op/{owner}/{name}")
}

/// Each role (customer, operator, usage) only reaches its own routes and owner; refused
/// tickets never reach Trustee.
#[tokio::test]
async fn role_matrix_enforces_namespace_and_method_isolation() {
    let h = harness().await;
    let op_p = operator_path(TEST_OWNER, "registry-auth");
    let cust_p = path(TEST_OWNER, "secret", "x");
    let list_p = format!("/triton/v1/resource/{TEST_OWNER}");
    let customer = bearer(TEST_OWNER);
    let op = operator(TEST_OWNER, &[]);
    let usage = usage_ticket();
    let mut both = Claims::new(TEST_OWNER, NOW - 10);
    both.scope = serde_json::json!("kbs:write kbs:op:registry-auth");
    let both = format!("Bearer {}", testing::ticket(&both));

    // Refused role/route combinations never reach Trustee.
    for (method, route, auth, want) in [
        ("PUT", op_p.as_str(), Some(customer.as_str()), 403),
        ("DELETE", op_p.as_str(), Some(customer.as_str()), 403),
        ("PUT", op_p.as_str(), Some(both.as_str()), 401),
        ("PUT", op_p.as_str(), None, 401),
        (
            "GET",
            "/triton/v1/resource/triton-op",
            Some(op.as_str()),
            404,
        ),
        ("PUT", cust_p.as_str(), Some(op.as_str()), 403),
        ("DELETE", cust_p.as_str(), Some(op.as_str()), 403),
        ("GET", list_p.as_str(), Some(op.as_str()), 403),
        (
            "PUT",
            &operator_path(OTHER_OWNER, "registry-auth"),
            Some(op.as_str()),
            403,
        ),
        ("GET", "/triton/v1/usage", Some(customer.as_str()), 403),
        ("GET", "/triton/v1/usage", Some(op.as_str()), 403),
        ("GET", "/triton/v1/usage", None, 401),
        ("GET", list_p.as_str(), Some(usage.as_str()), 403),
        ("PUT", cust_p.as_str(), Some(usage.as_str()), 403),
        ("DELETE", op_p.as_str(), Some(usage.as_str()), 403),
        ("POST", "/triton/v1/usage", Some(usage.as_str()), 405),
    ] {
        let a = call(h.writer, method, route, auth, b"v").await;
        assert_eq!(a.status, want, "{method} {route}");
    }
    assert!(h.calls().is_empty(), "a refused ticket reached Trustee");

    // Operator stores, updates, caps size, stays hidden from owner's list, and deletes.
    assert_eq!(
        call(h.writer, "PUT", &op_p, Some(&op), b"first")
            .await
            .status,
        204
    );
    assert_eq!(
        call(
            h.writer,
            "PUT",
            &op_p,
            Some(&operator(TEST_OWNER, &["unknown"])),
            b"second"
        )
        .await
        .status,
        204
    );
    assert_eq!(h.put("x", b"v").await, 204);
    assert_eq!(h.list(TEST_OWNER).await.body, listed(&[("secret", "x")]));
    assert_eq!(
        call(
            h.writer,
            "PUT",
            &op_p,
            Some(&op),
            &vec![b'a'; MAX_VALUE + 1]
        )
        .await
        .status,
        413
    );
    // Customer's own `triton-op/registry-auth` is distinct from the operator namespace.
    assert_eq!(
        h.put_as(TEST_OWNER, "triton-op", "registry-auth", b"c")
            .await,
        204
    );
    assert_eq!(
        h.stored()[&format!("triton-op/{TEST_OWNER}/registry-auth")],
        b"second"
    );
    assert_eq!(
        h.stored()[&format!("{TEST_OWNER}/triton-op/registry-auth")],
        b"c"
    );
    assert_eq!(
        call(h.writer, "DELETE", &op_p, Some(&op), b"").await.status,
        204
    );
    assert!(
        !h.stored()
            .contains_key(&format!("triton-op/{TEST_OWNER}/registry-auth"))
    );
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

/// With Trustee down a delete and the list fail with 502. A put fails with 503, because it stops
/// at the list of names and stores nothing.
#[tokio::test]
async fn trustee_down_is_an_error() {
    // A bound socket that never listens refuses each connection and keeps its port.
    let down = tokio::net::TcpSocket::new_v4().unwrap();
    down.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = down.local_addr().unwrap();
    let admin = SigningKey::from_slice(&[0x33; 48]).unwrap();
    let app = App::new(
        Keys::from_json(testing::TEST_TICKET_KEYS)
            .and_then(|keys| keys.for_audience(testing::TEST_AUDIENCE))
            .unwrap(),
        Trustee::new(addr, AdminKey::from_signing_key(admin)),
        clock,
        GENESIS,
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let writer = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router(Arc::new(app))).await.unwrap() });
    let auth = bearer(TEST_OWNER);
    for (method, p, want) in [
        ("PUT", path(TEST_OWNER, "secret", "x"), 503),
        ("DELETE", path(TEST_OWNER, "secret", "x"), 502),
        ("GET", format!("/triton/v1/resource/{TEST_OWNER}"), 502),
    ] {
        let a = call(writer, method, &p, Some(&auth), b"v").await;
        assert_eq!((a.status, a.body.as_str()), (want, ""), "{method}");
    }
}

/// The list filters Trustee's list to this owner's valid resource names.
/// When Trustee cannot list, list gets 502, put gets 503 (stores nothing), delete still works.
#[tokio::test]
async fn the_list_is_the_owners_part_of_trustees_list() {
    let h = harness().await;
    {
        let mut fake = h.fake();
        for i in 0..5 {
            fake.store
                .insert(format!("{OTHER_OWNER}/secret/other{i}"), vec![1]);
        }
        for other in ["default/key/1", "kbs/policy", "x"] {
            fake.store.insert(other.into(), vec![1]);
        }
        for odd in ["Secret/x", "secret/X", "secret/a/b", "secret"] {
            fake.store.insert(format!("{TEST_OWNER}/{odd}"), vec![1]);
        }
    }
    assert_eq!(h.put("x", b"v").await, 204);
    assert_eq!(h.put_as(TEST_OWNER, "a", "b", b"v").await, 204);
    let a = h.list(TEST_OWNER).await;
    assert_eq!(a.status, 200);
    assert_eq!(a.body, listed(&[("a", "b"), ("secret", "x")]));
    h.fake().list_fails = true;
    let a = h.list(TEST_OWNER).await;
    assert_eq!((a.status, a.body.as_str()), (502, ""));
    // A put needs the list to count the names, and stores nothing without it. A delete does not.
    assert_eq!(h.put("y", b"v").await, 503);
    assert!(!h.stored().contains_key(&name("y")));
    assert_eq!(h.delete("x").await, 204);
    h.check_calls();
}

/// An account stores `MAX_NAMES` names of all types together. At the limit a new name gets 409,
/// and a replacement, a delete, the operator and another account go on.
#[tokio::test]
async fn an_account_stores_a_bounded_number_of_names() {
    let h = harness().await;
    for i in 0..MAX_NAMES - 1 {
        let kind = ["secret", "image-key"][i % 2];
        let name = format!("{TEST_OWNER}/{kind}/n{i}");
        h.fake().store.insert(name, vec![1]);
    }
    assert_eq!(h.put("last", b"v").await, 204);
    let auth = bearer(TEST_OWNER);
    for kind in ["secret", "image-key", "other"] {
        let p = path(TEST_OWNER, kind, "over");
        let a = call(h.writer, "PUT", &p, Some(&auth), b"v").await;
        let text = "the account has 1000 names, which is the limit\n";
        assert_eq!((a.status, a.body.as_str()), (409, text), "{kind}");
    }
    let credential = operator_path(TEST_OWNER, "registry-auth");
    let ticket = operator(TEST_OWNER, &[]);
    let a = call(h.writer, "PUT", &credential, Some(&ticket), b"v").await;
    assert_eq!(a.status, 204);
    assert_eq!(h.put_as(OTHER_OWNER, "secret", "x", b"v").await, 204);

    assert_eq!(h.delete("last").await, 204);
    assert_eq!(h.put("over", b"v").await, 204);
    assert_eq!(h.put("again", b"v").await, 409);
    h.check_calls();
}

/// A put and a delete run to their end when the client goes away.
#[tokio::test]
async fn a_dropped_request_still_ends() {
    let h = harness().await;
    assert_eq!(h.put("old", b"v").await, 204);
    h.fake().delay = std::time::Duration::from_millis(50);
    h.fake().drops_with_its_caller = true;
    let auth = bearer(TEST_OWNER);
    for (i, (method, tag)) in [("PUT", "new"), ("DELETE", "old")].into_iter().enumerate() {
        let (addr, auth, p) = (h.writer, auth.clone(), path(TEST_OWNER, "secret", tag));
        let client = tokio::spawn(async move { call(addr, method, &p, Some(&auth), b"v").await });
        for _ in 0..100 {
            if h.fake().arrived >= i + 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        client.abort();
    }
    for _ in 0..100 {
        if h.calls().iter().filter(|c| c.0 != Method::GET).count() >= 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(h.stored().keys().collect::<Vec<_>>(), [&name("new")]);
    h.check_calls();
}

/// Each Trustee call carries an admin token made at that call.
#[tokio::test]
async fn each_call_uses_a_fresh_admin_token() {
    let h = harness().await;
    assert_eq!(h.put("x", b"v").await, 204);
    CLOCK.set(NOW + 120);
    let later = testing::ticket(&Claims::new(TEST_OWNER, NOW + 110));
    let p = path(TEST_OWNER, "secret", "y");
    let auth = format!("Bearer {later}");
    assert_eq!(
        call(h.writer, "PUT", &p, Some(&auth), b"v").await.status,
        204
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
    let e = crate::trustee::StoreError::Unreachable("connect: refused\nstatus=200\r\n".into());
    let line = audit_line(
        "list",
        TEST_OWNER,
        None,
        0,
        ("j1", "2a"),
        Some(&e),
        StatusCode::BAD_GATEWAY,
    );
    assert!(!line.contains('\n') && !line.contains('\r'));
    assert!(line.contains("rid=2a") && line.ends_with(" status=502"));
    assert!(!line.contains("status=200"));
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
    assert!(!line.contains('\n') && line.len() < 256);
}

/// The HOST_DATA of a first version, and its space.
fn machine(n: u8) -> (String, String) {
    let host_data = hex::encode([n; 32]);
    let space = host_data[..48].to_owned();
    (host_data, space)
}

impl Harness {
    /// A write key as Trustee asks it for the Machine `host_data`, and the status of the answer.
    async fn grant(&self, host_data: &str, space: &str, tag: &str) -> Answer {
        let body = serde_json::to_vec(&[host_data, space, TEST_OWNER, tag]).unwrap();
        call(self.internal, "POST", "/internal/guest", None, &body).await
    }

    /// Stores an own secret as `triton secret put --attested` does.
    async fn put_own(&self, host_data: &str, space: &str, tag: &str, value: &[u8]) -> u16 {
        let key = self.grant(host_data, space, tag).await;
        let proof = testing::guest_proof(&key.body, value);
        let p = path(TEST_OWNER, OWN, tag);
        call(self.writer, "PUT", &p, Some(&proof), value)
            .await
            .status
    }
}

#[tokio::test]
async fn guest_key_binds_one_put_to_an_owner_name_and_body() {
    let h = harness().await;
    let (host_data, space) = machine(0x11);
    let body = serde_json::to_vec(&[&host_data, &space, TEST_OWNER, "db"]).unwrap();
    assert_eq!(
        call(h.writer, "POST", "/internal/guest", None, &body)
            .await
            .status,
        404
    );
    let issued = h.grant(&host_data, &space, "db").await;
    assert_eq!((issued.status, issued.body.len()), (200, 64));
    let value = b"\0\xff\n";
    let auth = testing::guest_proof(&issued.body, value);
    let p = path(TEST_OWNER, OWN, "db");
    let own = format!("_machine.{space}");
    for (target, want) in [
        (path(OTHER_OWNER, OWN, "db"), 401),
        (path(TEST_OWNER, OWN, "other"), 401),
        // A Machine writes its own secrets and no shared name.
        (path(TEST_OWNER, "secret", "db"), 401),
        (path(TEST_OWNER, "image-key", "db"), 401),
        (path(TEST_OWNER, &own, "db"), 404),
        (operator_path(TEST_OWNER, "registry-auth"), 401),
    ] {
        let a = call(h.writer, "PUT", &target, Some(&auth), value).await;
        assert_eq!(a.status, want, "{target}");
    }
    for (method, body) in [("DELETE", &b""[..]), ("PUT", b"bad")] {
        let a = call(h.writer, method, &p, Some(&auth), body).await;
        assert!(matches!(a.status, 401 | 404), "{method}");
    }
    // A ticket never stores an own secret.
    let ticket = bearer(TEST_OWNER);
    for (kind, want) in [(OWN, 403), (own.as_str(), 404)] {
        let p = path(TEST_OWNER, kind, "db");
        let a = call(h.writer, "PUT", &p, Some(&ticket), value).await;
        assert_eq!(a.status, want, "{kind}");
    }
    assert!(h.stored().is_empty());
    for status in [204, 401] {
        assert_eq!(
            call(h.writer, "PUT", &p, Some(&auth), value).await.status,
            status
        );
    }
    assert_eq!(h.stored()[&format!("{TEST_OWNER}/{own}/db")], value);
    // The list shows the real space, and a ticket deletes the name.
    let list = h.list(TEST_OWNER).await.body;
    assert_eq!(list, listed(&[(&own, "db")]));
    let p = path(TEST_OWNER, &own, "db");
    let a = call(h.writer, "DELETE", &p, Some(&ticket), b"").await;
    assert_eq!((a.status, h.stored().len()), (204, 0));
}

#[tokio::test]
async fn invalid_guest_proofs_are_rejected_before_slot_and_body_admission() {
    // Zero change slots: any request that reaches admit() gets 503.
    let h = harness_with_changes(BTreeMap::new(), std::time::Duration::from_secs(10), 0).await;
    let (host_data, space) = machine(0x11);
    let issued = h.grant(&host_data, &space, "db").await;
    assert_eq!(issued.status, 200);
    let active_proof = testing::guest_proof(&issued.body, b"v");
    let fake_proof = format!("Triton-Guest {}.{}", "0".repeat(16), "a".repeat(64));

    // Malformed proof, uppercase hex, unknown grant id, another name or kind, and operator namespace
    // all fail with 401 before admit() (so never 503) and before body checks (so never 413).
    for (route, auth) in [
        (path(TEST_OWNER, OWN, "db"), "Triton-Guest bad"),
        (
            path(TEST_OWNER, OWN, "db"),
            &format!("Triton-Guest {}.{}", "A".repeat(16), "b".repeat(64)),
        ),
        (path(TEST_OWNER, OWN, "db"), &fake_proof),
        (path(TEST_OWNER, OWN, "other"), &active_proof),
        (path(OTHER_OWNER, OWN, "db"), &active_proof),
        (path(TEST_OWNER, "secret", "db"), &active_proof),
        (path(TEST_OWNER, "image-key", "db"), &active_proof),
        (operator_path(TEST_OWNER, "registry-auth"), &active_proof),
    ] {
        assert_eq!(
            call(h.writer, "PUT", &route, Some(auth), b"v").await.status,
            401,
            "{route} {auth}"
        );
        // Declared Content-Length over MAX_VALUE is still 401 (rejected before body read).
        let declared = format!("Content-Length: {}", MAX_VALUE + 1);
        assert_eq!(
            raw_put(h.writer, &route, auth, &declared, b"").await,
            401,
            "oversized {route}"
        );
    }

    // A request referencing an active grant for the matching own secret passes pre-check and hits
    // the concurrency limit (503).
    assert_eq!(
        call(
            h.writer,
            "PUT",
            &path(TEST_OWNER, OWN, "db"),
            Some(&active_proof),
            b"v"
        )
        .await
        .status,
        503
    );
    assert!(h.calls().is_empty());
}

#[tokio::test]
async fn account_ticket_can_list_names_but_cannot_fetch_values_or_guest_keys() {
    let h = harness().await;
    let auth = bearer(TEST_OWNER);
    let p = path(TEST_OWNER, "secret", "db");
    assert_eq!(
        call(h.writer, "PUT", &p, Some(&auth), b"private-value")
            .await
            .status,
        204
    );
    let list = call(
        h.writer,
        "GET",
        &format!("/triton/v1/resource/{TEST_OWNER}"),
        Some(&auth),
        b"",
    )
    .await;
    assert_eq!(list.status, 200);
    assert!(list.body.contains("db"));
    assert!(!list.body.contains("private-value"));
    for (method, route) in [
        ("GET", p),
        ("GET", path("triton-guest", TEST_OWNER, "db")),
        ("POST", "/internal/guest".to_string()),
    ] {
        let result = call(h.writer, method, &route, Some(&auth), b"").await;
        assert!(matches!(result.status, 404 | 405));
        assert!(!result.body.contains("private-value"));
    }
}

fn usage_ticket() -> String {
    format!("Bearer {}", testing::ticket(&Claims::usage(NOW - 10)))
}

async fn usage_at(writer: SocketAddr, query: &str) -> Answer {
    let path = format!("/triton/v1/usage{query}");
    call(writer, "GET", &path, Some(&usage_ticket()), b"").await
}

impl Harness {
    /// The accounts of the first page as `(owner, keys, bytes)`.
    async fn usage(&self) -> Vec<(String, u64, u64)> {
        let a = usage_at(self.writer, "").await;
        assert_eq!(a.status, 200);
        let page: serde_json::Value = serde_json::from_str(&a.body).unwrap();
        assert!(page.get("next").is_none());
        let row = |a: &serde_json::Value| {
            (
                a["owner"].as_str().unwrap().to_owned(),
                a["keys"].as_u64().unwrap(),
                a["bytes"].as_u64().unwrap(),
            )
        };
        page["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(row)
            .collect()
    }
}

/// Each change moves the two numbers of its own account, and nothing else counts.
#[tokio::test]
async fn the_usage_follows_each_change_of_its_account() {
    let h = harness().await;
    let one = |keys, bytes| (TEST_OWNER.to_owned(), keys, bytes);
    let two = |keys, bytes| (OTHER_OWNER.to_owned(), keys, bytes);
    assert_eq!(usage_at(h.writer, "").await.body, r#"{"accounts":[]}"#);
    assert_eq!(h.put("a", b"12345").await, 204);
    assert_eq!(h.usage().await, [one(1, 5)]);
    assert_eq!(h.put("a", b"123").await, 204);
    assert_eq!(h.usage().await, [one(1, 3)], "a replaced value counts once");
    assert_eq!(h.put("empty", b"").await, 204);
    assert_eq!(h.put("full", &vec![7; MAX_VALUE]).await, 204);
    assert_eq!(h.usage().await, [one(3, 3 + 256 * 1024)]);
    assert_eq!(h.put_as(OTHER_OWNER, "registry", "auth", b"x").await, 204);
    assert_eq!(h.usage().await, [one(3, 3 + 256 * 1024), two(1, 1)]);
    // The credential that the operator stores for an account counts for no one.
    let auth = operator(TEST_OWNER, &[]);
    let p = operator_path(TEST_OWNER, "registry-auth");
    let put = call(h.writer, "PUT", &p, Some(&auth), b"credential").await;
    assert_eq!(put.status, 204);
    assert_eq!(h.stored().len(), 5);
    assert_eq!(h.usage().await, [one(3, 3 + 256 * 1024), two(1, 1)]);
    for (tag, left) in [("full", one(2, 3)), ("a", one(1, 0))] {
        assert_eq!(h.delete(tag).await, 204);
        assert_eq!(h.usage().await, [left, two(1, 1)]);
    }
    assert_eq!(h.delete("empty").await, 204);
    assert_eq!(h.usage().await, [two(1, 1)], "an account without a value");
    let a = usage_at(h.writer, "").await;
    let want = format!(r#"{{"accounts":[{{"owner":"{OTHER_OWNER}","keys":1,"bytes":1}}]}}"#);
    assert_eq!(a.body, want);
    h.check_calls();
}

/// The pages are sorted and full, and together they hold each account once.
#[tokio::test]
async fn the_usage_comes_in_pages() {
    let owner = |n: usize| format!("{n:08x}-0000-4000-8000-000000000001");
    let accounts = 2 * MAX_USAGE;
    let mut store: BTreeMap<String, Vec<u8>> = (0..accounts)
        .map(|n| (format!("{}/secret/a", owner(n)), vec![0; n % 7]))
        .collect();
    store.insert(format!("triton-op/{}/registry-auth", owner(0)), vec![1]);
    let h = harness_with(store, std::time::Duration::from_secs(10)).await;
    let (mut query, mut seen) = (String::new(), Vec::new());
    // The operator's names are no account, so no page follows for them.
    for (rows, more) in [(MAX_USAGE, true), (MAX_USAGE, false)] {
        let a = usage_at(h.writer, &query).await;
        assert_eq!(a.status, 200);
        assert!(a.body.len() < 1024 * 1024, "the proxy passes 1 MiB");
        let body: serde_json::Value = serde_json::from_str(&a.body).unwrap();
        let page = body["accounts"].as_array().unwrap();
        assert_eq!(page.len(), rows);
        seen.extend(page.iter().map(|r| r["owner"].as_str().unwrap().to_owned()));
        let next = body.get("next").map(|n| n.as_str().unwrap());
        assert_eq!(next, seen.last().map(String::as_str).filter(|_| more));
        query = format!("?after={}", next.unwrap_or_default());
    }
    assert_eq!(seen, (0..accounts).map(owner).collect::<Vec<_>>());
    for bad in [
        "?after=",
        "?after=x",
        "?x=1",
        "?",
        &format!("?after={}&x=1", owner(1)),
        &format!("?after={}", owner(0xabcdef).to_uppercase()),
    ] {
        assert_eq!(usage_at(h.writer, bad).await.status, 400, "{bad}");
    }
}

/// Whatever goes wrong in the count, the answer is a 5xx without a total.
#[tokio::test]
async fn a_failed_count_gives_no_total() {
    let h = harness_with(BTreeMap::new(), std::time::Duration::from_millis(300)).await;
    let row = |name: &str| format!(r#"{{"name":"{name}","keys":1,"bytes":1}}"#);
    let (one, two) = (row(TEST_OWNER), row(OTHER_OWNER));
    for (status, body) in [
        (500, String::new()),
        (500, format!("[{one}]")),
        (200, String::new()),
        (200, "[".into()),
        (200, format!("[{one}")),
        (200, format!("[{one}] x")),
        (200, format!("[{two},{one}]")),
        (200, format!("[{one},{one}]")),
        (200, format!(r#"["{TEST_OWNER}/secret/a"]"#)),
        (
            200,
            format!("[{one}]").replace(r#""bytes":1"#, r#""bytes":-1"#),
        ),
        (200, format!("[{one}]").replace(r#","bytes":1"#, "")),
        (200, format!("[{}]", vec![one.as_str(); 20_000].join(","))),
    ] {
        let status = StatusCode::from_u16(status).unwrap();
        h.fake().usage = Some((status, body.clone()));
        let a = usage_at(h.writer, "").await;
        let what: String = body.chars().take(200).collect();
        assert_eq!((a.status, a.body.as_str()), (502, ""), "{status} {what}");
    }
    // An answer that does not go on after the cursor.
    h.fake().usage = Some((StatusCode::OK, format!("[{one}]")));
    let after = format!("?after={TEST_OWNER}");
    assert_eq!(usage_at(h.writer, &after).await.status, 502);
    // A Trustee that never answers.
    h.fake().usage_holds = true;
    assert_eq!(usage_at(h.writer, "").await.status, 502);
}

/// While the data is frozen each change gets 503, and the reads go on.
#[tokio::test]
async fn frozen_data_gives_503_for_a_change_and_answers_reads() {
    let h = harness().await;
    assert_eq!(h.put("a", b"123").await, 204);
    let before = usage_at(h.writer, "").await.body;
    h.fake().frozen = true;
    assert_eq!(h.put("a", b"new").await, 503);
    assert_eq!(h.delete("a").await, 503);
    let usage = usage_at(h.writer, "").await;
    assert_eq!((usage.status, usage.body), (200, before));
    let p = format!("/triton/v1/resource/{TEST_OWNER}");
    let list = call(h.writer, "GET", &p, Some(&bearer(TEST_OWNER)), b"").await;
    assert_eq!(list.body, listed(&[("secret", "a")]));
}

mod signed;
