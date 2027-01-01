//! The writer accepts scheduler tickets and single-use guest proofs.
//! Only Trustee can request guest keys through the private listener.

use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use triton_kbs_sandbox::console;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use serde::Serialize;

use crate::ticket::{Keys, Role, Ticket, TicketError, USAGE_SUBJECT, owner_ok};
use crate::trustee::{StoreError, Trustee};

/// The largest request body, which is one resource value. It bounds the transport and no more.
pub const MAX_VALUE: usize = 256 * 1024;

/// The most puts and deletes that run at a time. One more gets 503.
pub const MAX_CHANGES: usize = 256;
/// The largest list answer in bytes, which is the largest answer that the proxy passes.
pub const MAX_LIST: usize = 1024 * 1024;

/// The most names of all types that one account stores. The operator's names do not count.
pub const MAX_NAMES: usize = 1000;

/// The most accounts in one usage answer.
pub const MAX_USAGE: usize = 4096;

/// The first path segment of the names that the operator stores for owners.
pub const OPERATOR_NAMESPACE: &str = "triton-op";
/// The one operator name of an owner: `kbs:///triton-op/<owner>/registry-auth`.
pub const OPERATOR_REGISTRY_AUTH: &str = "registry-auth";

/// One resource: `kbs:///<owner>/<type>/<tag>`, or the operator's name for an owner.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Resource {
    pub owner: String,
    pub kind: String,
    pub tag: String,
    /// The name is `triton-op/<owner>/<tag>`, and only the operator's ticket changes it.
    pub operator: bool,
}

impl Resource {
    /// Checks the owner, the type and the tag. `None` means the path does not exist.
    pub fn parse(owner: &str, kind: &str, tag: &str) -> Option<Self> {
        (owner_ok(owner) && tag_ok(kind) && tag_ok(tag)).then(|| Self {
            owner: owner.into(),
            kind: kind.into(),
            tag: tag.into(),
            operator: false,
        })
    }

    /// The resource of a request path. `None` means the path does not exist.
    pub fn route(first: &str, second: &str, third: &str) -> Option<Self> {
        if first != OPERATOR_NAMESPACE {
            return Self::parse(first, second, third);
        }
        (owner_ok(second) && third == OPERATOR_REGISTRY_AUTH).then(|| Self {
            owner: second.into(),
            kind: OPERATOR_NAMESPACE.into(),
            tag: third.into(),
            operator: true,
        })
    }

    /// The role that a ticket needs for this resource.
    pub fn role(&self) -> Role {
        match self.operator {
            true => Role::Operator,
            false => Role::Customer,
        }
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
        let (owner, kind, tag) = (&self.owner, &self.kind, &self.tag);
        match self.operator {
            true => format!("/kbs/v0/resource/{kind}/{owner}/{tag}"),
            false => format!("/kbs/v0/resource/{owner}/{kind}/{tag}"),
        }
    }
}

/// A type or a tag: `[a-z0-9][a-z0-9._-]{0,62}`. No name leaves its owner or differs by case.
pub fn tag_ok(tag: &str) -> bool {
    let b = tag.as_bytes();
    (1..=63).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(test, derive(serde::Deserialize))]
pub struct Name {
    #[serde(rename = "type")]
    pub kind: String,
    pub tag: String,
}

impl Name {
    fn from_cursor(cursor: &str) -> Option<Self> {
        let (kind, tag) = cursor
            .split_once('/')
            .or_else(|| cursor.split_once("%2F"))
            .or_else(|| cursor.split_once("%2f"))?;
        (tag_ok(kind) && tag_ok(tag)).then(|| Self {
            kind: kind.into(),
            tag: tag.into(),
        })
    }

    pub(crate) fn cursor(&self) -> String {
        format!("{}/{}", self.kind, self.tag)
    }
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
pub struct List {
    pub resources: Vec<Name>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// What one account stores: its names, and the bytes of their values.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Account {
    pub owner: String,
    pub keys: u64,
    pub bytes: u64,
}

/// One page of the usage. `next` is the cursor of the page after it.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Usage {
    pub accounts: Vec<Account>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

pub struct App {
    pub keys: Keys,
    pub(crate) grants: crate::guest::Grants,
    pub trustee: Trustee,
    pub clock: fn() -> i64,
    /// One permit for each put or delete that runs.
    changes: Arc<Semaphore>,
}

impl App {
    pub fn new(keys: Keys, trustee: Trustee, clock: fn() -> i64) -> Self {
        Self {
            keys,
            grants: Default::default(),
            trustee,
            clock,
            changes: Arc::new(Semaphore::new(MAX_CHANGES)),
        }
    }

    #[cfg(test)]
    pub fn with_max_changes(mut self, max: usize) -> Self {
        self.changes = Arc::new(Semaphore::new(max));
        self
    }
}

/// The unix time from the VM clock.
pub fn system_clock() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn grant_router(app: Arc<App>) -> Router {
    Router::new()
        .route("/internal/guest", axum::routing::post(crate::guest::issue))
        .with_state(app)
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/triton/v1/usage", get(usage))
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

/// Verifies the bearer ticket, its owner and its role. 401 for a bad ticket, 403 for another
/// owner or another role.
fn authorize(app: &App, headers: &HeaderMap, owner: &str, role: Role) -> Result<Ticket, Denied> {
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
    if ticket.owner != owner || ticket.role != role {
        return Err(Denied {
            status: StatusCode::FORBIDDEN,
            jti: ticket.jti,
            error: None,
        });
    }
    Ok(ticket)
}

type Failure = Box<dyn std::fmt::Display + Send>;

async fn list(
    State(app): State<Arc<App>>,
    owner: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(owner)) = owner else {
        return unknown("list");
    };
    if !owner_ok(&owner) {
        return unknown("list");
    }
    let ticket = match authorize(&app, &headers, &owner, Role::Customer) {
        Ok(t) => t,
        Err(denied) => return denied.respond("list", &owner, None),
    };
    let after = if let Some(query) = query {
        let Some(after) = query.strip_prefix("after=").and_then(Name::from_cursor) else {
            let s = StatusCode::BAD_REQUEST;
            audit("list", &owner, None, 0, &ticket.jti, None, s);
            return s.into_response();
        };
        Some(after)
    } else {
        None
    };
    match app.trustee.names(&owner, after, (app.clock)()).await {
        Ok(page) => {
            let (n, s) = (page.resources.len(), StatusCode::OK);
            audit("list", &owner, None, n, &ticket.jti, None, s);
            axum::Json(page).into_response()
        }
        Err(e) => {
            let s = StatusCode::BAD_GATEWAY;
            audit("list", &owner, None, 0, &ticket.jti, Some(&e), s);
            s.into_response()
        }
    }
}

/// The usage of every account, as Trustee counts it. Trustee runs one count at a time.
async fn usage(
    State(app): State<Arc<App>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let ticket = match authorize(&app, &headers, USAGE_SUBJECT, Role::Usage) {
        Ok(t) => t,
        Err(denied) => return denied.respond("usage", "-", None),
    };
    let after = match query.as_deref().map(|q| q.strip_prefix("after=")) {
        None => "",
        Some(Some(after)) if owner_ok(after) => after,
        Some(_) => {
            let s = StatusCode::BAD_REQUEST;
            audit("usage", "-", None, 0, &ticket.jti, None, s);
            return s.into_response();
        }
    };
    match app.trustee.usage(after, MAX_USAGE, (app.clock)()).await {
        Ok(page) => {
            let (n, s) = (page.accounts.len(), StatusCode::OK);
            audit("usage", "-", None, n, &ticket.jti, None, s);
            axum::Json(page).into_response()
        }
        Err(e) => {
            let s = StatusCode::BAD_GATEWAY;
            audit("usage", "-", None, 0, &ticket.jti, Some(&e), s);
            s.into_response()
        }
    }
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
    let Some(resource) = Resource::route(&owner, &kind, &tag) else {
        return unknown("put");
    };
    let owner = resource.owner.clone();
    let op = match resource.operator {
        true => "op-put",
        false => "put",
    };
    let proof = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Triton-Guest "));
    let jti = if let Some(proof) = proof {
        let precheck = !resource.operator
            && resource.kind == "secret"
            && crate::guest::Grants::parse_proof(proof)
                .is_some_and(|(id, _)| app.grants.has_active(id, &resource));
        if !precheck {
            let status = StatusCode::UNAUTHORIZED;
            audit(op, &owner, Some(&resource), 0, "guest", None, status);
            return status.into_response();
        }
        "guest".to_owned()
    } else {
        match authorize(&app, &headers, &owner, resource.role()) {
            Ok(t) => t.jti,
            Err(denied) => return denied.respond(op, &owner, Some(&resource)),
        }
    };
    let Some(permit) = admit(&app) else {
        return busy(op, &resource, &jti);
    };
    // A body that declares more than the cap is refused unread. Any other body is read to
    // the first frame that passes the cap.
    let declared = headers.get(header::CONTENT_LENGTH);
    let declared = declared.and_then(|n| n.to_str().ok()?.parse::<u64>().ok());
    let read = match declared {
        Some(n) if n > MAX_VALUE as u64 => None,
        _ => to_bytes(body, MAX_VALUE).await.ok(),
    };
    let Some(value) = read else {
        let s = StatusCode::PAYLOAD_TOO_LARGE;

        audit(op, &owner, Some(&resource), MAX_VALUE + 1, &jti, None, s);
        return s.into_response();
    };
    if let Some(proof) = proof
        && !app.grants.consume(proof, &resource, &value)
    {
        let status = StatusCode::UNAUTHORIZED;
        audit(op, &owner, Some(&resource), 0, &jti, None, status);
        return status.into_response();
    }
    let size = value.len();
    to_the_end(permit, async move {
        match room(&app, &resource).await {
            Ok(true) => {}
            Ok(false) => {
                let s = StatusCode::CONFLICT;
                let why: &dyn std::fmt::Display = &"name limit";
                audit(op, &owner, Some(&resource), size, &jti, Some(why), s);
                let text = format!("the account has {MAX_NAMES} names, which is the limit\n");
                return (s, text).into_response();
            }
            // Nothing is stored yet, so the client can try again.
            Err(e) => {
                let s = StatusCode::SERVICE_UNAVAILABLE;
                audit(op, &owner, Some(&resource), size, &jti, Some(&e), s);
                return s.into_response();
            }
        }
        // Trustee stores or replaces the value and answers after it is on the disk.
        let (status, error): (_, Option<Failure>) =
            match app.trustee.put(&resource, value, (app.clock)()).await {
                Ok(()) => (StatusCode::NO_CONTENT, None),
                Err(e) => (failed(&e), Some(Box::new(e))),
            };
        let error = error.as_deref().map(|e| e as &dyn std::fmt::Display);

        audit(op, &owner, Some(&resource), size, &jti, error, status);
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
    let Some(resource) = Resource::route(&owner, &kind, &tag) else {
        return unknown("delete");
    };
    let owner = resource.owner.clone();
    let op = match resource.operator {
        true => "op-delete",
        false => "delete",
    };
    let ticket = match authorize(&app, &headers, &owner, resource.role()) {
        Ok(t) => t,
        Err(denied) => return denied.respond(op, &owner, Some(&resource)),
    };
    let Some(permit) = admit(&app) else {
        return busy(op, &resource, &ticket.jti);
    };
    to_the_end(permit, async move {
        // Trustee answers a delete of a missing name as it answers one of a stored name.
        let (status, error): (_, Option<Failure>) =
            match app.trustee.delete(&resource, (app.clock)()).await {
                Ok(()) => (StatusCode::NO_CONTENT, None),
                Err(e) => (failed(&e), Some(Box::new(e))),
            };
        let error = error.as_deref().map(|e| e as &dyn std::fmt::Display);
        let jti = &ticket.jti;
        audit(op, &owner, Some(&resource), 0, jti, error, status);
        status.into_response()
    })
    .await
}

/// Whether `resource` replaces a name, or fewer than `MAX_NAMES` are stored. Puts that run at the
/// same time, or that finish after a timeout, can pass the limit.
async fn room(app: &App, resource: &Resource) -> Result<bool, StoreError> {
    if resource.operator {
        return Ok(true);
    }
    let stored = app
        .trustee
        .names(&resource.owner, None, (app.clock)())
        .await?;
    let known = |n: &Name| n.kind == resource.kind && n.tag == resource.tag;
    // The limit keeps every name of an account on the first page.
    Ok(stored.resources.len() < MAX_NAMES || stored.resources.iter().any(known))
}

/// A permit for one put or delete. `None` when `MAX_CHANGES` of them run.
fn admit(app: &App) -> Option<OwnedSemaphorePermit> {
    app.changes.clone().try_acquire_owned().ok()
}

/// The answer to a put or a delete over the bound: 503, and Trustee gets no call.
fn busy(op: &str, resource: &Resource, jti: &str) -> Response {
    let s = StatusCode::SERVICE_UNAVAILABLE;
    let why: &dyn std::fmt::Display = &"too many changes";
    audit(op, &resource.owner, Some(resource), 0, jti, Some(why), s);
    s.into_response()
}

/// The answer to a change that failed. After a 503 the store did nothing: its data is frozen.
/// After a 502 the change may still take effect.
fn failed(e: &StoreError) -> StatusCode {
    match e {
        StoreError::Status(StatusCode::SERVICE_UNAVAILABLE) => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_GATEWAY,
    }
}

/// Runs the Trustee call of a put or a delete in its own task, so it ends and logs its line
/// even when its client goes away. The task holds the permit until it ends.
async fn to_the_end(
    permit: OwnedSemaphorePermit,
    change: impl Future<Output = Response> + Send + 'static,
) -> Response {
    let rid = REQUEST_ID
        .try_with(Clone::clone)
        .unwrap_or_else(|_| "-".into());
    let change = async move {
        let _permit = permit;
        change.await
    };
    tokio::spawn(REQUEST_ID.scope(rid, change))
        .await
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
mod tests;
