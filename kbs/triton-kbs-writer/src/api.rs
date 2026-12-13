//! The writer API under `/triton/v1/`. Every request carries a scheduler ticket whose owner
//! must equal the path owner. Each request logs one audit line and never a value. The names
//! come from the writer's index, so no request needs Trustee's list.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use triton_kbs_sandbox::console;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use serde::Serialize;

use crate::index::Index;
use crate::ticket::{Keys, Ticket, TicketError, owner_ok};
use crate::trustee::Trustee;

/// The largest resource value.
pub const MAX_VALUE: usize = 64 * 1024;
/// The most resources that one owner may store. A put of a new name beyond it gets 409.
pub const MAX_RESOURCES_PER_OWNER: usize = 1000;
/// The resource types that the writer accepts.
pub const TYPES: [&str; 3] = [IMAGE_KEY, "registry", "secret"];
/// The type of an image key. Its value is exactly [`IMAGE_KEY_LEN`] raw bytes.
pub const IMAGE_KEY: &str = "image-key";
pub const IMAGE_KEY_LEN: usize = 32;
/// The length of an image key's fingerprint: 16 lowercase hex characters, 8 bytes.
pub const FINGERPRINT_LEN: usize = 16;
const FINGERPRINT_LABEL: &[u8] = b"triton image key fingerprint v1";

/// The fingerprint of an image key: the first 8 bytes of SHA-384 over the label and the key.
/// Only an image key has one: it is 32 random bytes, so 64 bits of a hash tell nothing of it.
pub fn fingerprint(key: &[u8]) -> String {
    use sha2::Digest as _;
    let hash = sha2::Sha384::new()
        .chain_update(FINGERPRINT_LABEL)
        .chain_update(key)
        .finalize();
    hash[..FINGERPRINT_LEN / 2]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// True for the text of a fingerprint.
pub fn fingerprint_ok(text: &str) -> bool {
    text.len() == FINGERPRINT_LEN && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// One resource: `kbs:///<owner>/<type>/<tag>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Resource {
    pub owner: String,
    pub kind: String,
    pub tag: String,
}

impl Resource {
    /// Checks the owner, the type and the tag. `None` means the path does not exist.
    pub fn parse(owner: &str, kind: &str, tag: &str) -> Option<Self> {
        (owner_ok(owner) && TYPES.contains(&kind) && tag_ok(tag)).then(|| Self {
            owner: owner.into(),
            kind: kind.into(),
            tag: tag.into(),
        })
    }

    /// The longest value of the type: [`IMAGE_KEY_LEN`] for an image key, [`MAX_VALUE`] for the rest.
    pub fn max_value(&self) -> usize {
        match self.kind.as_str() {
            IMAGE_KEY => IMAGE_KEY_LEN,
            _ => MAX_VALUE,
        }
    }

    /// The answer to a longer value: 400 for an image key, whose length is fixed, 413 for the rest.
    fn too_long(&self) -> StatusCode {
        match self.kind.as_str() {
            IMAGE_KEY => StatusCode::BAD_REQUEST,
            _ => StatusCode::PAYLOAD_TOO_LARGE,
        }
    }

    /// True when a value of `len` bytes may be stored under this name.
    pub fn value_len_ok(&self, len: usize) -> bool {
        len > 0 && (self.kind != IMAGE_KEY || len == IMAGE_KEY_LEN)
    }

    /// A name from Trustee's list, `<owner>/<type>/<tag>`. `None` for any other name.
    pub fn from_stored(name: &str) -> Option<Self> {
        let mut parts = name.split('/');
        let (Some(owner), Some(kind), Some(tag), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        Self::parse(owner, kind, tag)
    }

    pub fn trustee_path(&self) -> String {
        format!("/kbs/v0/resource/{}/{}/{}", self.owner, self.kind, self.tag)
    }
}

/// A tag: `[a-z0-9][a-z0-9._-]{0,62}`.
pub fn tag_ok(tag: &str) -> bool {
    let b = tag.as_bytes();
    (1..=63).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Name {
    #[serde(rename = "type")]
    pub kind: String,
    pub tag: String,
}

/// One name in the list. An image key that the writer has a fingerprint of carries it.
#[derive(Debug, Serialize)]
pub struct Entry {
    #[serde(rename = "type")]
    pub kind: String,
    pub tag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct List {
    pub resources: Vec<Entry>,
}

pub struct App {
    pub keys: Keys,
    pub trustee: Trustee,
    pub clock: fn() -> i64,
    /// The names. Every list, missing check and owner count reads it.
    pub index: Arc<Index>,
    /// One owner's put or delete holds that owner's lock from its first index change to its
    /// last. So parallel puts cannot pass the owner limit, and owners do not wait for each other.
    pub writes: Writes,
    /// True once the index covers the store: [`reconcile`] succeeded once on this index, in
    /// this run or an earlier one. Until then every request gets 503.
    pub ready: AtomicBool,
}

impl App {
    /// A new index waits for [`reconcile`], which fills it once from a store that an earlier
    /// build wrote. An index that was reconciled before serves at once.
    pub fn new(
        keys: Keys,
        trustee: Trustee,
        clock: fn() -> i64,
        index: Index,
    ) -> std::io::Result<Self> {
        let ready = index.complete()?;
        Ok(Self {
            keys,
            trustee,
            clock,
            index: Arc::new(index),
            writes: Default::default(),
            ready: AtomicBool::new(ready),
        })
    }

    /// Runs one index call off the request threads.
    async fn index<T: Send + 'static>(
        &self,
        call: impl FnOnce(&Index) -> std::io::Result<T> + Send + 'static,
    ) -> std::io::Result<T> {
        let index = self.index.clone();
        tokio::task::spawn_blocking(move || call(&index))
            .await
            .map_err(std::io::Error::other)?
    }
}

/// The write locks: a fixed set of locks that the owners share by hash, so the set never grows.
/// Two owners with the same lock wait for each other, which costs time and nothing else.
pub struct Writes {
    owners: [Arc<tokio::sync::Mutex<()>>; Writes::LOCKS],
    /// Every put and delete shares it. [`reconcile`] holds it alone.
    all: Arc<tokio::sync::RwLock<()>>,
}

impl Default for Writes {
    fn default() -> Self {
        Self {
            owners: std::array::from_fn(|_| Default::default()),
            all: Default::default(),
        }
    }
}

impl Writes {
    pub const LOCKS: usize = 64;

    /// The number of the lock that `owner` takes. The hash key is random in each run, so no
    /// account can choose a name that shares the lock of another one.
    pub fn lock_of(owner: &str) -> usize {
        static KEY: std::sync::OnceLock<std::collections::hash_map::RandomState> =
            std::sync::OnceLock::new();
        Self::lock_under(KEY.get_or_init(Default::default), owner)
    }

    /// The number of the lock that `owner` takes under the hash key `key`.
    fn lock_under(key: &std::collections::hash_map::RandomState, owner: &str) -> usize {
        use std::hash::BuildHasher as _;
        (key.hash_one(owner) % Self::LOCKS as u64) as usize
    }

    /// The lock of one owner's puts and deletes.
    pub async fn owner(&self, owner: &str) -> OwnerWrites {
        let all = self.all.clone().read_owned().await;
        let owner = self.owners[Self::lock_of(owner)].clone();
        OwnerWrites(owner.lock_owned().await, all)
    }

    /// The lock that shuts out every put and delete.
    pub async fn all(&self) -> tokio::sync::RwLockWriteGuard<'_, ()> {
        self.all.write().await
    }
}

/// One owner's write lock, held until it drops.
pub struct OwnerWrites(
    #[allow(dead_code)] tokio::sync::OwnedMutexGuard<()>,
    #[allow(dead_code)] tokio::sync::OwnedRwLockReadGuard<()>,
);

/// What [`reconcile`] changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reconciled {
    /// Writer resources in Trustee's list.
    pub stored: usize,
    /// Markers made for stored resources that had none.
    pub added: usize,
    /// Markers removed because their resource is not stored.
    pub removed: usize,
}

/// Sets the index equal to Trustee's list of names: a marker for each stored resource and no
/// other marker. It reads the list as a stream and the index one owner at a time, so its memory
/// does not grow with the store. It holds every write lock, so no put or delete runs meanwhile.
/// When Trustee cannot list, it fails and removes no marker.
pub async fn reconcile(app: &App) -> Result<Reconciled, Box<dyn std::fmt::Display + Send>> {
    let _writes = app.writes.all().await;
    // Pass one: a blocking thread takes each stored name from a bounded queue, notes it in
    // `seen`, and lists it. Trustee named it, so its value is stored.
    let (names, mut queue) = tokio::sync::mpsc::channel::<String>(NAME_QUEUE);
    let index = app.index.clone();
    let worker = tokio::task::spawn_blocking(move || {
        let mut seen = Seen::new();
        let (mut stored, mut added) = (0, 0);
        while let Some(name) = queue.blocking_recv() {
            if let Some(resource) = Resource::from_stored(&name) {
                seen.add(&name);
                stored += 1;
                if !index.contains(&resource)? {
                    added += usize::from(index.mark(&resource)?);
                }
                index.confirm(&resource)?;
            }
        }
        Ok::<_, std::io::Error>((seen, stored, added))
    });
    let listed = app.trustee.names((app.clock)(), names).await;
    let worked = worker.await.map_err(std::io::Error::other).and_then(|r| r);
    // An index error stops the worker, and Trustee's list then fails as `Stopped`.
    let (seen, stored, added) = match (listed, worked) {
        (_, Err(e)) => return Err(Box::new(e)),
        (Err(e), Ok(_)) => return Err(Box::new(e)),
        (Ok(()), Ok(done)) => done,
    };
    // Pass two: a marker whose name was not seen has no resource.
    let changed = app
        .index(move |index| {
            let mut removed = 0;
            index.each_owner(|owner, names| {
                for name in names {
                    if !seen.has(&format!("{owner}/{}/{}", name.kind, name.tag)) {
                        let resource = Resource {
                            owner: owner.to_owned(),
                            kind: name.kind,
                            tag: name.tag,
                        };
                        removed += usize::from(index.unmark(&resource)?);
                    }
                }
                Ok(())
            })?;
            index.set_complete()?;
            Ok(Reconciled {
                stored,
                added,
                removed,
            })
        })
        .await;
    match changed {
        Ok(changed) => {
            app.ready.store(true, Ordering::Release);
            Ok(changed)
        }
        Err(e) => Err(Box::new(e)),
    }
}

/// The stored names that wait for the reconcile worker. It bounds the memory of a long list.
/// The tests use a short queue, so the reader waits for the worker.
const NAME_QUEUE: usize = if cfg!(test) { 4 } else { 256 };

/// The stored names that one reconcile saw, as a Bloom filter of a fixed 1 MiB. It never
/// misses a name that it saw. It can take an unseen name for a seen one, and then a marker
/// without a resource stays and counts toward its owner's limit. A delete by the owner removes
/// it. Each filter hashes with new random keys, so the next reconcile removes it too.
struct Seen {
    bits: Vec<u64>,
    keys: std::collections::hash_map::RandomState,
}

impl Seen {
    const BITS: u64 = 8 * 1024 * 1024;

    fn new() -> Self {
        Self {
            bits: vec![0; (Self::BITS / 64) as usize],
            keys: Default::default(),
        }
    }

    /// The four bit positions of `name`.
    fn places(&self, name: &str) -> [u64; 4] {
        use std::hash::BuildHasher as _;
        let hash = |salt: u8| self.keys.hash_one((salt, name));
        let (a, b) = (hash(0), hash(1) | 1);
        [0, 1, 2, 3].map(|i| a.wrapping_add(b.wrapping_mul(i)) % Self::BITS)
    }

    fn add(&mut self, name: &str) {
        for place in self.places(name) {
            self.bits[(place / 64) as usize] |= 1 << (place % 64);
        }
    }

    fn has(&self, name: &str) -> bool {
        self.places(name)
            .iter()
            .all(|place| self.bits[(place / 64) as usize] & (1 << (place % 64)) != 0)
    }
}

/// Runs [`reconcile`] until it succeeds once, with a delay that doubles up to a minute.
pub async fn reconcile_until_done(app: Arc<App>) {
    let mut delay = std::time::Duration::from_secs(1);
    let mut failures = 0u32;
    loop {
        match reconcile(&app).await {
            Ok(r) => {
                console!(
                    "triton-kbs-writer: index: reconciled with Trustee: {} names, {} added, {} removed",
                    r.stored,
                    r.added,
                    r.removed
                );
                return;
            }
            Err(e) => {
                // One line for the first failure and one for every tenth after it.
                if failures.is_multiple_of(10) {
                    console!(
                        "triton-kbs-writer: index: not reconciled yet: reason={}",
                        reason(&*e)
                    );
                }
                failures = failures.saturating_add(1);
            }
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(std::time::Duration::from_secs(60));
    }
}

/// The unix time from the VM clock.
pub fn system_clock() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/triton/v1/resource/{owner}", get(list))
        .route(
            "/triton/v1/resource/{owner}/{kind}/{tag}",
            put(store).delete(remove),
        )
        .fallback(|| async { unknown("-") })
        .method_not_allowed_fallback(|| async {
            let s = StatusCode::METHOD_NOT_ALLOWED;
            audit("-", "-", None, 0, "-", None, s);
            s.into_response()
        })
        .layer(axum::middleware::from_fn(with_request_id))
        .with_state(app)
}

/// A path that does not exist. Its names are not logged, so a client cannot write the log.
fn unknown(op: &str) -> Response {
    let s = StatusCode::NOT_FOUND;
    audit(op, "-", None, 0, "-", None, s);
    s.into_response()
}

/// The audit line of one request: the operation, the names, the size, the ticket ID, the
/// proxy's request ID, the error as `reason=` when there is one, and the status. Names that are not checked yet are `-`.
fn audit_line(
    op: &str,
    owner: &str,
    r: Option<&Resource>,
    size: usize,
    (jti, rid): (&str, &str),
    error: Option<&dyn std::fmt::Display>,
    s: StatusCode,
) -> String {
    let (kind, tag) = r.map_or(("-", "-"), |r| (r.kind.as_str(), r.tag.as_str()));
    let reason = error.map_or(String::new(), |e| format!(" reason={}", reason(e)));
    format!(
        "triton-kbs-writer: op={op} owner={owner} type={kind} tag={tag} size={size} jti={jti} rid={rid}{reason} status={}",
        s.as_u16()
    )
}

/// The header in which the proxy names a request. The audit line repeats it as `rid=`, so a
/// proxy line about a failed request points at the writer's line, or shows that there is none.
pub const REQUEST_ID_HEADER: &str = "x-triton-request-id";

tokio::task_local! {
    static REQUEST_ID: String;
}

/// A request ID from the proxy: 1 to 16 lowercase hex digits.
pub fn request_id_ok(id: &str) -> bool {
    (1..=16).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Keeps the proxy's request ID for the audit line of this request. Any other value is `-`.
async fn with_request_id(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let id = request
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|v| request_id_ok(v))
        .unwrap_or("-")
        .to_owned();
    REQUEST_ID.scope(id, next.run(request)).await
}

/// Logs exactly one line per request, in one write. Never a value or a ticket.
fn audit(
    op: &str,
    owner: &str,
    r: Option<&Resource>,
    size: usize,
    jti: &str,
    error: Option<&dyn std::fmt::Display>,
    s: StatusCode,
) {
    let rid = REQUEST_ID
        .try_with(Clone::clone)
        .unwrap_or_else(|_| "-".into());
    console!("{}", audit_line(op, owner, r, size, (jti, &rid), error, s));
}

/// An error as one bounded log token: every byte outside `[A-Za-z0-9._:-]` becomes `_`.
fn reason(e: &dyn std::fmt::Display) -> String {
    e.to_string()
        .chars()
        .take(120)
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '.' | '_' | ':' | '-' => c,
            _ => '_',
        })
        .collect()
}

/// A refused request: the status, the ticket ID when the ticket verified, and the error.
struct Denied {
    status: StatusCode,
    jti: String,
    error: Option<TicketError>,
}

impl Denied {
    fn respond(self, op: &str, owner: &str, r: Option<&Resource>) -> Response {
        let error = self.error.as_ref().map(|e| e as &dyn std::fmt::Display);
        audit(op, owner, r, 0, &self.jti, error, self.status);
        let mut response = self.status.into_response();
        if self.status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, "Bearer".parse().expect("static"));
        }
        response
    }
}

/// Verifies the bearer ticket and its owner. 401 for a bad ticket, 403 for another owner.
fn authorize(app: &App, headers: &HeaderMap, owner: &str) -> Result<Ticket, Denied> {
    let unauthorized = |error| Denied {
        status: StatusCode::UNAUTHORIZED,
        jti: "-".into(),
        error,
    };
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, token) = v.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
        })
        .ok_or_else(|| unauthorized(None))?;
    let ticket = app
        .keys
        .verify(token, (app.clock)())
        .map_err(|e| unauthorized(Some(e)))?;
    if ticket.owner != owner {
        return Err(Denied {
            status: StatusCode::FORBIDDEN,
            jti: ticket.jti,
            error: None,
        });
    }
    Ok(ticket)
}

/// The answer while the index does not cover the store yet.
fn not_ready(op: &str, owner: &str, r: Option<&Resource>, jti: &str) -> Response {
    let s = StatusCode::SERVICE_UNAVAILABLE;
    audit(op, owner, r, 0, jti, Some(&"index not ready"), s);
    s.into_response()
}

type Failure = Box<dyn std::fmt::Display + Send>;

/// An index that cannot be read or written: the fault is in this VM, not in Trustee.
fn index_failed(e: std::io::Error) -> (StatusCode, Option<Failure>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Some(Box::new(format!("index: {e}"))),
    )
}

async fn list(
    State(app): State<Arc<App>>,
    owner: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(owner)) = owner else {
        return unknown("list");
    };
    if !owner_ok(&owner) {
        return unknown("list");
    }
    let ticket = match authorize(&app, &headers, &owner) {
        Ok(t) => t,
        Err(denied) => return denied.respond("list", &owner, None),
    };
    if !app.ready.load(Ordering::Acquire) {
        return not_ready("list", &owner, None, &ticket.jti);
    }
    let of = owner.clone();
    let entries = move |index: &Index| {
        let entry = |name: Name| {
            let fingerprint = match name.kind.as_str() {
                IMAGE_KEY => {
                    let key = Resource {
                        owner: of.clone(),
                        kind: name.kind.clone(),
                        tag: name.tag.clone(),
                    };
                    let marker = index.marker(&key)?;
                    marker.map(|m| m.fingerprint).filter(|f| !f.is_empty())
                }
                _ => None,
            };
            Ok(Entry {
                kind: name.kind,
                tag: name.tag,
                fingerprint,
            })
        };
        let names = index.list(&of)?.into_iter();
        names.map(entry).collect::<std::io::Result<Vec<Entry>>>()
    };
    match app.index(entries).await {
        Ok(resources) => {
            audit(
                "list",
                &owner,
                None,
                resources.len(),
                &ticket.jti,
                None,
                StatusCode::OK,
            );
            axum::Json(List { resources }).into_response()
        }
        Err(e) => {
            let (s, error) = index_failed(e);
            let error = error.as_deref().map(|e| e as &dyn std::fmt::Display);
            audit("list", &owner, None, 0, &ticket.jti, error, s);
            s.into_response()
        }
    }
}

/// What the index says to a put.
#[derive(Debug, PartialEq, Eq)]
enum Marked {
    /// The marker is there, new or old: the value goes to Trustee.
    Write,
    /// The owner holds the most names, and this one is new.
    Limit,
    /// A listed image key with the fingerprint of this value: stored already.
    Stored,
    /// An image key with another fingerprint, or a listed one with none: its value stays.
    Exists,
}

/// The index part of a put. An image key that has a marker is never written with another
/// value. Then the owner limit, which counts pending names too, then the marker.
fn mark_put(index: &Index, resource: &Resource, value: &[u8]) -> std::io::Result<Marked> {
    let key = (resource.kind == IMAGE_KEY).then(|| fingerprint(value));
    let held = match &key {
        Some(_) => index.marker(resource)?,
        None => None,
    };
    if let (Some(key), Some(held)) = (&key, held) {
        // A pending key without a fingerprint was never acknowledged, so this value is its first.
        match (held.listed, held.fingerprint.as_str()) {
            (true, has) if has == key => return index.confirm(resource).map(|()| Marked::Stored),
            (false, "") => {}
            (false, has) if has == key => {}
            _ => return Ok(Marked::Exists),
        }
    }
    let new = !index.contains(resource)?;
    if new && index.held(&resource.owner)?.len() >= MAX_RESOURCES_PER_OWNER {
        return Ok(Marked::Limit);
    }
    index.mark_noted(resource, key.as_deref().unwrap_or_default())?;
    Ok(Marked::Write)
}

async fn store(
    State(app): State<Arc<App>>,
    names: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Ok(Path((owner, kind, tag))) = names else {
        return unknown("put");
    };
    let Some(resource) = Resource::parse(&owner, &kind, &tag) else {
        return unknown("put");
    };
    let ticket = match authorize(&app, &headers, &owner) {
        Ok(t) => t,
        Err(denied) => return denied.respond("put", &owner, Some(&resource)),
    };
    // A body that declares more than the cap of its type is refused unread. Any other body is
    // read to the first frame that passes the cap.
    let cap = resource.max_value();
    let declared = headers.get(header::CONTENT_LENGTH);
    let declared = declared.and_then(|n| n.to_str().ok()?.parse::<u64>().ok());
    let read = match declared {
        Some(n) if n > cap as u64 => None,
        _ => to_bytes(body, cap).await.ok(),
    };
    let value = match read {
        Some(v) if !resource.value_len_ok(v.len()) => {
            let s = StatusCode::BAD_REQUEST;
            let jti = &ticket.jti;
            audit("put", &owner, Some(&resource), v.len(), jti, None, s);
            return s.into_response();
        }
        Some(v) => v,
        None => {
            let s = resource.too_long();
            let jti = &ticket.jti;
            audit("put", &owner, Some(&resource), cap + 1, jti, None, s);
            return s.into_response();
        }
    };
    let size = value.len();
    if !app.ready.load(Ordering::Acquire) {
        return not_ready("put", &owner, Some(&resource), &ticket.jti);
    }
    let writes = app.writes.owner(&owner).await;
    to_the_end(async move {
        // Read after the wait for the lock, so the admin token of this put is fresh.
        let now = (app.clock)();
        // The marker first, and the list entry after the write. If the write fails or the VM
        // stops, a new name stays pending: it is not listed, and a put or a delete repairs it.
        let (marked, probe) = (resource.clone(), value.clone());
        let (status, error): (_, Option<Failure>) = match app
            .index(move |index| mark_put(index, &marked, &probe))
            .await
        {
            Ok(Marked::Limit) => (StatusCode::CONFLICT, Some(Box::new("owner limit reached"))),
            Ok(Marked::Exists) => (
                StatusCode::PRECONDITION_FAILED,
                Some(Box::new("image key exists")),
            ),
            Ok(Marked::Stored) => (StatusCode::NO_CONTENT, None),
            Ok(Marked::Write) => match app.trustee.put(&resource, value, now).await {
                Ok(()) => {
                    // Trustee's file reaches the disk before the name is listed or acknowledged.
                    let stored = resource.clone();
                    let listed = move |index: &Index| {
                        index.settle()?;
                        index.confirm(&stored)
                    };
                    match app.index(listed).await {
                        Ok(()) => (StatusCode::NO_CONTENT, None),
                        Err(e) => index_failed(e),
                    }
                }
                Err(e) => (StatusCode::BAD_GATEWAY, Some(Box::new(e))),
            },
            Err(e) => index_failed(e),
        };
        drop(writes);
        let error = error.as_deref().map(|e| e as &dyn std::fmt::Display);
        let jti = &ticket.jti;
        audit("put", &owner, Some(&resource), size, jti, error, status);
        status.into_response()
    })
    .await
}

async fn remove(
    State(app): State<Arc<App>>,
    names: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    let Ok(Path((owner, kind, tag))) = names else {
        return unknown("delete");
    };
    let Some(resource) = Resource::parse(&owner, &kind, &tag) else {
        return unknown("delete");
    };
    let ticket = match authorize(&app, &headers, &owner) {
        Ok(t) => t,
        Err(denied) => return denied.respond("delete", &owner, Some(&resource)),
    };
    if !app.ready.load(Ordering::Acquire) {
        return not_ready("delete", &owner, Some(&resource), &ticket.jti);
    }
    let writes = app.writes.owner(&owner).await;
    to_the_end(async move {
        let now = (app.clock)();
        let marked = resource.clone();
        let (status, error): (_, Option<Failure>) =
            match app.index(move |index| index.contains(&marked)).await {
                Ok(false) => (StatusCode::NOT_FOUND, None),
                // The resource first, then the marker. Until Trustee confirms the delete the
                // marker stays as it is, so a stored name stays listed. A second delete ends it.
                Ok(true) => match app.trustee.delete(&resource, now).await {
                    Ok(()) => {
                        // The removal reaches the disk before the marker goes.
                        let marked = resource.clone();
                        let unlisted = move |index: &Index| {
                            index.settle()?;
                            index.unmark(&marked)
                        };
                        match app.index(unlisted).await {
                            Ok(_) => (StatusCode::NO_CONTENT, None),
                            Err(e) => index_failed(e),
                        }
                    }
                    Err(e) => (StatusCode::BAD_GATEWAY, Some(Box::new(e))),
                },
                Err(e) => index_failed(e),
            };
        drop(writes);
        let error = error.as_deref().map(|e| e as &dyn std::fmt::Display);
        let jti = &ticket.jti;
        audit("delete", &owner, Some(&resource), 0, jti, error, status);
        status.into_response()
    })
    .await
}

/// Runs the locked part of a put or delete in its own task, so it ends even when its client
/// goes away. The caller takes the owner lock first, so each lock has one such task at most.
async fn to_the_end(change: impl Future<Output = Response> + Send + 'static) -> Response {
    let rid = REQUEST_ID
        .try_with(Clone::clone)
        .unwrap_or_else(|_| "-".into());
    tokio::spawn(REQUEST_ID.scope(rid, change))
        .await
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
mod tests;
