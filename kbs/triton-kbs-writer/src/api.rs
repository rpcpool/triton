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
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha384};
use triton_approval::{GroupId, KeySet, Scope, Signed, Space, Statement};

use crate::guest::Grants;
use crate::records::{Condition, Stored, group_type, host_data_ok};
use crate::ticket::{Keys, Role, Ticket, TicketError, USAGE_SUBJECT, owner_ok};
use crate::trustee::{StoreError, Trustee};

/// The largest request body, which is one resource value. It bounds the transport and no more.
pub const MAX_VALUE: usize = 256 * 1024;

/// The most puts and deletes that run at a time. One more gets 503.
pub const MAX_CHANGES: usize = 256;
/// The largest list answer in bytes, which is the largest answer that the proxy passes.
pub const MAX_LIST: usize = 1024 * 1024;

/// The most names of all types that one account stores. The operator's names, the approvals and
/// the records do not count.
pub const MAX_NAMES: usize = 1000;

/// The type in the path of a write from inside a Machine. The grant gives the real space.
const OWN: &str = "_machine.self";
/// The header with the signature for a protected secret, and its longest value.
const SIGNATURE_HEADER: &str = "triton-signature";
const MAX_SIGNATURE: usize = 2048;

/// The most accounts in one usage answer.
pub const MAX_USAGE: usize = 4096;

/// The first path segment of the names that the operator stores for owners.
pub const OPERATOR_NAMESPACE: &str = "triton-op";
/// The one operator name of an owner: `kbs:///triton-op/<owner>/registry-auth`.
pub const OPERATOR_REGISTRY_AUTH: &str = "registry-auth";

/// What a type of a resource means.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// A type without an underscore.
    Plain,
    /// `_secret.<group>`: a protected secret.
    Secret(GroupId),
    /// `_image-key.<group>`: a protected image key.
    ImageKey(GroupId),
    /// `_machine.<space>`: the own secrets of a Machine.
    Machine(Space),
}

impl Class {
    fn parse(kind: &str) -> Option<Self> {
        if tag_ok(kind) {
            return Some(Self::Plain);
        }
        match kind.split_once('.')? {
            ("_secret", group) => Some(Self::Secret(group.parse().ok()?)),
            ("_image-key", group) => Some(Self::ImageKey(group.parse().ok()?)),
            ("_machine", space) => Some(Self::Machine(space.parse().ok()?)),
            _ => None,
        }
    }
}

/// One resource: `kbs:///<owner>/<type>/<tag>`, or the operator's name for an owner.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Resource {
    pub owner: String,
    pub kind: String,
    pub tag: String,
    /// The name is `triton-op/<owner>/<tag>`, and only the operator's ticket changes it.
    pub operator: bool,
    pub class: Class,
}

impl Resource {
    /// Checks the owner, the type and the tag. `None` means the path does not exist.
    pub fn parse(owner: &str, kind: &str, tag: &str) -> Option<Self> {
        let class = Class::parse(kind)?;
        (owner_ok(owner) && tag_ok(tag)).then(|| Self {
            owner: owner.into(),
            kind: kind.into(),
            tag: tag.into(),
            operator: false,
            class,
        })
    }

    /// An approval or a record. No path of the resource routes gives one.
    pub(crate) fn record(owner: &str, kind: String, tag: String) -> Self {
        Self {
            owner: owner.into(),
            kind,
            tag,
            operator: false,
            class: Class::Plain,
        }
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
            class: Class::Plain,
        })
    }

    /// The role that a ticket needs for this resource.
    pub fn role(&self) -> Role {
        match self.operator {
            true => Role::Operator,
            false => Role::Customer,
        }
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
        (Class::parse(kind).is_some() && tag_ok(tag)).then(|| Self {
            kind: kind.into(),
            tag: tag.into(),
        })
    }

    pub(crate) fn cursor(&self) -> String {
        format!("{}/{}", self.kind, self.tag)
    }
}

#[derive(Debug, Default, Serialize)]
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
    pub(crate) grants: Grants,
    pub trustee: Trustee,
    pub clock: fn() -> i64,
    /// The genesis hash of this KBS series. Each signed statement names it.
    genesis: [u8; 64],
    /// One permit for each put or delete that runs.
    changes: Arc<Semaphore>,
}

impl App {
    pub fn new(keys: Keys, trustee: Trustee, clock: fn() -> i64, genesis: [u8; 64]) -> Self {
        Self {
            keys,
            grants: Default::default(),
            trustee,
            clock,
            genesis,
            changes: Arc::new(Semaphore::new(MAX_CHANGES)),
        }
    }

    pub(crate) fn scope<'a>(&'a self, account: &'a str) -> Scope<'a> {
        Scope {
            genesis: &self.genesis,
            account,
        }
    }

    /// The names of an account before a change. Nothing is stored yet, so a client can try again.
    pub(crate) async fn stored(&self, owner: &str) -> Result<Stored, Refused> {
        let stored = self.trustee.names(owner, None, (self.clock)()).await;
        stored.map_err(|e| Refused::new(StatusCode::SERVICE_UNAVAILABLE, e))
    }

    /// Stores or replaces a value and answers after it is on the disk.
    pub(crate) async fn put(
        &self,
        resource: &Resource,
        value: impl Into<axum::body::Bytes>,
        condition: Option<&Condition>,
    ) -> Result<(), StoreError> {
        let now = (self.clock)();
        self.trustee
            .put(resource, value.into(), condition, now)
            .await
    }

    pub(crate) async fn delete(
        &self,
        resource: &Resource,
        condition: Option<&Condition>,
    ) -> Result<(), StoreError> {
        let now = (self.clock)();
        self.trustee.delete(resource, condition, now).await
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
        .route(
            "/triton/v1/machine/{owner}/{space}/{host_data}/{name}",
            axum::routing::delete(clean_up),
        )
        .merge(crate::signed::routes())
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
pub(crate) fn unknown(op: &str) -> Response {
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

/// Logs exactly one line per request, in one write. Never a value, a ticket or a signature.
pub(crate) fn audit(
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
pub(crate) struct Denied {
    status: StatusCode,
    jti: String,
    error: Option<TicketError>,
}

impl Denied {
    pub(crate) fn respond(self, op: &str, owner: &str, r: Option<&Resource>) -> Response {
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
pub(crate) fn authorize(
    app: &App,
    headers: &HeaderMap,
    owner: &str,
    role: Role,
) -> Result<Ticket, Denied> {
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

/// A change that did not happen, or whose result is unknown.
#[derive(Debug)]
pub(crate) struct Refused {
    status: StatusCode,
    /// The reason in the audit line.
    why: String,
    body: Reason,
}

/// What the answer to a refused change says.
#[derive(Debug)]
enum Reason {
    Nothing,
    /// The reason of the audit line.
    Why,
    Json(serde_json::Value),
}

impl Refused {
    /// The answer has no body.
    pub(crate) fn new(status: StatusCode, why: impl std::fmt::Display) -> Self {
        Self {
            status,
            why: why.to_string(),
            body: Reason::Nothing,
        }
    }

    /// The answer says why in one line of text.
    pub(crate) fn say(status: StatusCode, why: impl std::fmt::Display) -> Self {
        Self {
            body: Reason::Why,
            ..Self::new(status, why)
        }
    }

    pub(crate) fn json(self, body: serde_json::Value) -> Self {
        Self {
            body: Reason::Json(body),
            ..self
        }
    }

    pub(crate) fn status(&self) -> StatusCode {
        self.status
    }
}

/// A change that failed in Trustee. After a 409 or a 503 the store did nothing. After a 502 the
/// change may still take effect.
impl From<StoreError> for Refused {
    fn from(e: StoreError) -> Self {
        let status = match e {
            StoreError::Status(StatusCode::SERVICE_UNAVAILABLE) => StatusCode::SERVICE_UNAVAILABLE,
            StoreError::Status(StatusCode::PRECONDITION_FAILED) => StatusCode::CONFLICT,
            _ => StatusCode::BAD_GATEWAY,
        };
        Self::new(status, e)
    }
}

/// A signature that does not verify gets 422, and a form that no device signs gets 400.
impl From<triton_approval::Error> for Refused {
    fn from(e: triton_approval::Error) -> Self {
        use triton_approval::Error::{ChangeSigners, NotAMember, Signature};
        let status = match e {
            NotAMember | Signature(_) | ChangeSigners => StatusCode::UNPROCESSABLE_ENTITY,
            _ => StatusCode::BAD_REQUEST,
        };
        Self::say(status, e)
    }
}

/// Logs the audit line of a change and gives its answer.
pub(crate) fn finish(
    op: &str,
    resource: &Resource,
    size: usize,
    jti: &str,
    done: Result<Response, Refused>,
) -> Response {
    let owner = &resource.owner;
    match done {
        Ok(response) => {
            let status = response.status();
            audit(op, owner, Some(resource), size, jti, None, status);
            response
        }
        Err(Refused { status, why, body }) => {
            audit(op, owner, Some(resource), size, jti, Some(&why), status);
            match body {
                Reason::Nothing => status.into_response(),
                Reason::Why => (status, format!("{why}\n")).into_response(),
                Reason::Json(body) => (status, axum::Json(body)).into_response(),
            }
        }
    }
}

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
        Ok(Stored { list: page, .. }) => {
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
    if kind == OWN && owner_ok(&owner) && tag_ok(&tag) {
        return store_own(app, owner, tag, headers, body).await;
    }
    let resource = Resource::route(&owner, &kind, &tag);
    let Some(resource) = resource.filter(|r| !matches!(r.class, Class::Machine(_))) else {
        return unknown("put");
    };
    let op = match resource.operator {
        true => "op-put",
        false => "put",
    };
    let jti = match authorize(&app, &headers, &resource.owner, resource.role()) {
        Ok(ticket) => ticket.jti,
        Err(denied) => return denied.respond(op, &resource.owner, Some(&resource)),
    };
    let signature = match store_signature(&resource, &headers) {
        Ok(signature) => signature,
        Err(refused) => return finish(op, &resource, 0, &jti, Err(refused)),
    };
    let Some(permit) = admit(&app) else {
        return busy(op, &resource, &jti);
    };
    let Some(value) = read_body(&headers, body).await else {
        return too_large(op, &resource, &jti);
    };
    let size = value.len();
    to_the_end(permit, async move {
        let done = store_resource(&app, &resource, signature, value).await;
        finish(op, &resource, size, &jti, done)
    })
    .await
}

/// The value of the `triton-signature` header.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreSignature {
    keys: Vec<String>,
    by: Signed,
}

/// The signature for a protected secret. Any other resource takes none.
fn store_signature(
    resource: &Resource,
    headers: &HeaderMap,
) -> Result<Option<StoreSignature>, Refused> {
    let bad = |why: &str| Refused::say(StatusCode::BAD_REQUEST, why);
    let protected = matches!(resource.class, Class::Secret(_));
    let mut values = headers.get_all(SIGNATURE_HEADER).iter();
    match (values.next(), values.next()) {
        (None, _) if protected => Err(Refused::say(
            StatusCode::FORBIDDEN,
            "a protected secret needs a signature of its key group",
        )),
        (None, _) => Ok(None),
        (Some(value), None) if protected && value.len() <= MAX_SIGNATURE => {
            let signature = serde_json::from_slice(value.as_bytes());
            signature
                .map(Some)
                .map_err(|_| bad("the signature header is not valid"))
        }
        (Some(_), _) if protected => Err(bad("the signature header is not valid")),
        (Some(_), _) => Err(bad("this type takes no signature")),
    }
}

/// Stores a value that a ticket allows, after the checks of its type.
async fn store_resource(
    app: &App,
    resource: &Resource,
    signature: Option<StoreSignature>,
    value: axum::body::Bytes,
) -> Result<Response, Refused> {
    if resource.operator {
        app.put(resource, value, None).await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let stored = app.stored(&resource.owner).await?;
    let condition = match (&resource.class, signature) {
        (Class::Plain, None) => None,
        (Class::ImageKey(group), None) => {
            current_members(&stored, group)?;
            None
        }
        (Class::Secret(group), Some(StoreSignature { keys, by })) => {
            let keys = KeySet::parse(&keys)?;
            let condition = check_members(&stored, group, &keys)?;
            let hash: [u8; 48] = Sha384::digest(&value).into();
            let scope = app.scope(&resource.owner);
            let statement = Statement::store(scope, group, &resource.tag, &hash)?;
            triton_approval::verify(&statement, &keys, &by)?;
            Some(condition)
        }
        _ => return Err(Refused::new(StatusCode::FORBIDDEN, "not for a ticket")),
    };
    room(&stored, resource)?;
    app.put(resource, value, condition.as_ref()).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Stores an own secret of a Machine with the key that Trustee gave to its holder.
async fn store_own(
    app: Arc<App>,
    owner: String,
    tag: String,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let (op, jti) = ("put", "guest");
    let asked = Resource::record(&owner, OWN.into(), tag);
    let proof = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Triton-Guest "));
    let Some(proof) = proof else {
        return match authorize(&app, &headers, &owner, Role::Customer) {
            Ok(ticket) => {
                let why = "only the machine stores its own secrets";
                let refused = Refused::say(StatusCode::FORBIDDEN, why);
                finish(op, &asked, 0, &ticket.jti, Err(refused))
            }
            Err(denied) => denied.respond(op, &owner, Some(&asked)),
        };
    };
    let known = Grants::parse_proof(proof)
        .is_some_and(|(id, _)| app.grants.has_active(id, &owner, &asked.tag));
    if !known {
        let refused = Refused::new(StatusCode::UNAUTHORIZED, "no such grant");
        return finish(op, &asked, 0, jti, Err(refused));
    }
    let Some(permit) = admit(&app) else {
        return busy(op, &asked, jti);
    };
    let Some(value) = read_body(&headers, body).await else {
        return too_large(op, &asked, jti);
    };
    let Some(target) = app.grants.consume(proof, &owner, &asked.tag, &value) else {
        let refused = Refused::new(StatusCode::UNAUTHORIZED, "no such grant");
        return finish(op, &asked, 0, jti, Err(refused));
    };
    let size = value.len();
    to_the_end(permit, async move {
        let resource = target.resource();
        let done = async {
            let stored = app.stored(&owner).await?;
            let condition = check_holder(&stored, &target.space, &target.host_data)?;
            room(&stored, &resource)?;
            app.put(&resource, value, Some(&condition)).await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        };
        let done = done.await;
        finish(op, &resource, size, jti, done)
    })
    .await
}

/// The condition that the current member record of `group` stays, and the hash of its keys.
fn current_members(stored: &Stored, group: &GroupId) -> Result<(Condition, String), Refused> {
    let current = stored.groups.get(group).and_then(|records| records.last());
    let Some(record) = current else {
        let why = "the key group has no member record";
        return Err(Refused::say(StatusCode::CONFLICT, why));
    };
    let condition = Condition::on(group_type(group), current);
    Ok((condition, record.hash.clone()))
}

/// Requires that `keys` are the current members of `group`.
pub(crate) fn check_members(
    stored: &Stored,
    group: &GroupId,
    keys: &KeySet,
) -> Result<Condition, Refused> {
    let (condition, hash) = current_members(stored, group)?;
    if keys.hash() != hash {
        let why = "the keys are not the current members of the group";
        return Err(Refused::say(StatusCode::FORBIDDEN, why));
    }
    Ok(condition)
}

/// Requires that the Machine `host_data` holds `space`.
fn check_holder(stored: &Stored, space: &Space, host_data: &str) -> Result<Condition, Refused> {
    stored.held(space, host_data).ok_or_else(|| {
        let why = "another machine holds the secrets";
        Refused::say(StatusCode::CONFLICT, why)
    })
}

/// Reads a body of at most `MAX_VALUE` bytes. A body that declares more is refused unread. Any
/// other body is read to the first frame that passes the cap.
pub(crate) async fn read_body(headers: &HeaderMap, body: Body) -> Option<axum::body::Bytes> {
    let declared = headers.get(header::CONTENT_LENGTH);
    let declared = declared.and_then(|n| n.to_str().ok()?.parse::<u64>().ok());
    match declared {
        Some(n) if n > MAX_VALUE as u64 => None,
        _ => to_bytes(body, MAX_VALUE).await.ok(),
    }
}

pub(crate) fn too_large(op: &str, resource: &Resource, jti: &str) -> Response {
    let s = StatusCode::PAYLOAD_TOO_LARGE;
    let size = MAX_VALUE + 1;
    audit(op, &resource.owner, Some(resource), size, jti, None, s);
    s.into_response()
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
    let op = match resource.operator {
        true => "op-delete",
        false => "delete",
    };
    let role = resource.role();
    delete_by_ticket(app, headers, op, resource, role, None).await
}

/// Deletes one own secret of a Machine that is deleted, while that Machine holds the space.
async fn clean_up(
    State(app): State<Arc<App>>,
    names: Result<Path<(String, String, String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    let Ok(Path((owner, space, host_data, name))) = names else {
        return unknown("delete");
    };
    let resource = Resource::parse(&owner, &format!("_machine.{space}"), &name);
    let Some(resource) = resource.filter(|_| host_data_ok(&host_data)) else {
        return unknown("delete");
    };
    let role = Role::Customer;
    delete_by_ticket(app, headers, "delete", resource, role, Some(host_data)).await
}

/// Deletes `resource`. With `holder`, only while this Machine holds the space of the resource.
pub(crate) async fn delete_by_ticket(
    app: Arc<App>,
    headers: HeaderMap,
    op: &'static str,
    resource: Resource,
    role: Role,
    holder: Option<String>,
) -> Response {
    let ticket = match authorize(&app, &headers, &resource.owner, role) {
        Ok(t) => t,
        Err(denied) => return denied.respond(op, &resource.owner, Some(&resource)),
    };
    let Some(permit) = admit(&app) else {
        return busy(op, &resource, &ticket.jti);
    };
    to_the_end(permit, async move {
        let done = async {
            let condition = match (&resource.class, holder) {
                (Class::Machine(space), Some(holder)) => {
                    let stored = app.stored(&resource.owner).await?;
                    Some(check_holder(&stored, space, &holder)?)
                }
                _ => None,
            };
            // Trustee answers a delete of a missing name as it answers one of a stored name.
            app.delete(&resource, condition.as_ref()).await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        };
        let done = done.await;
        finish(op, &resource, 0, &ticket.jti, done)
    })
    .await
}

/// Requires that `resource` replaces a name, or that fewer than `MAX_NAMES` are stored. Puts that
/// run at the same time, or that finish after a timeout, can pass the limit.
fn room(stored: &Stored, resource: &Resource) -> Result<(), Refused> {
    let known = |n: &Name| n.kind == resource.kind && n.tag == resource.tag;
    // The limit keeps every name of an account on the first page.
    let names = &stored.list.resources;
    if names.len() < MAX_NAMES || names.iter().any(known) {
        return Ok(());
    }
    let why = format!("the account has {MAX_NAMES} names, which is the limit");
    Err(Refused::say(StatusCode::CONFLICT, why))
}

/// A permit for one put or delete. `None` when `MAX_CHANGES` of them run.
pub(crate) fn admit(app: &App) -> Option<OwnedSemaphorePermit> {
    app.changes.clone().try_acquire_owned().ok()
}

/// The answer to a put or a delete over the bound: 503, and Trustee gets no call.
pub(crate) fn busy(op: &str, resource: &Resource, jti: &str) -> Response {
    let s = StatusCode::SERVICE_UNAVAILABLE;
    let why: &dyn std::fmt::Display = &"too many changes";
    audit(op, &resource.owner, Some(resource), 0, jti, Some(why), s);
    s.into_response()
}

/// Runs the Trustee call of a put or a delete in its own task, so it ends and logs its line
/// even when its client goes away. The task holds the permit until it ends.
pub(crate) async fn to_the_end(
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
