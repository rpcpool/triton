//! The writer API under `/triton/v1/`. Every request carries a scheduler ticket whose owner
//! must equal the path owner. Each request logs one audit line and never a value.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use serde::Serialize;

use crate::ticket::{Keys, Ticket, TicketError, owner_ok};
use crate::trustee::Trustee;

/// The largest resource value.
pub const MAX_VALUE: usize = 64 * 1024;
/// The most resources that one owner may store. A put of a new name beyond it gets 409.
pub const MAX_RESOURCES_PER_OWNER: usize = 1000;
/// The resource types that the writer accepts.
pub const TYPES: [&str; 2] = ["registry", "secret"];

/// One resource: `kbs:///<owner>/<type>/<tag>`.
#[derive(Debug, Clone, PartialEq, Eq)]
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

#[derive(Debug, Serialize)]
pub struct List {
    pub resources: Vec<Name>,
}

/// The names of `owner`'s resources in Trustee's list, sorted.
pub fn names_of(owner: &str, stored: &[String]) -> Vec<Name> {
    let mut names: Vec<Name> = stored
        .iter()
        .filter_map(|name| {
            let mut parts = name.split('/');
            let (Some(o), Some(k), Some(t), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return None;
            };
            let r = Resource::parse(o, k, t).filter(|r| r.owner == owner)?;
            Some(Name {
                kind: r.kind,
                tag: r.tag,
            })
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

pub struct App {
    pub keys: Keys,
    pub trustee: Trustee,
    pub clock: fn() -> i64,
    /// Held from the count to the write of a put, so parallel puts cannot pass the owner limit.
    pub puts: tokio::sync::Mutex<()>,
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
    use std::io::Write as _;
    let rid = REQUEST_ID
        .try_with(Clone::clone)
        .unwrap_or_else(|_| "-".into());
    let line = audit_line(op, owner, r, size, (jti, &rid), error, s) + "\n";
    let _ = std::io::stderr().write_all(line.as_bytes());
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
    match app.trustee.list(&owner, (app.clock)()).await {
        Ok(stored) => {
            let resources = names_of(&owner, &stored);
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
            let s = StatusCode::BAD_GATEWAY;
            audit("list", &owner, None, 0, &ticket.jti, Some(&e), s);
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
    let Some(resource) = Resource::parse(&owner, &kind, &tag) else {
        return unknown("put");
    };
    let ticket = match authorize(&app, &headers, &owner) {
        Ok(t) => t,
        Err(denied) => return denied.respond("put", &owner, Some(&resource)),
    };
    let value = match to_bytes(body, MAX_VALUE).await {
        Ok(v) if v.is_empty() => {
            let s = StatusCode::BAD_REQUEST;
            audit("put", &owner, Some(&resource), 0, &ticket.jti, None, s);
            return s.into_response();
        }
        Ok(v) => v,
        Err(_) => {
            let s = StatusCode::PAYLOAD_TOO_LARGE;
            audit(
                "put",
                &owner,
                Some(&resource),
                MAX_VALUE + 1,
                &ticket.jti,
                None,
                s,
            );
            return s.into_response();
        }
    };
    let size = value.len();
    let name = Name {
        kind: resource.kind.clone(),
        tag: resource.tag.clone(),
    };
    let _puts = app.puts.lock().await;
    // Read after the wait for the lock, so the admin tokens of this put are fresh.
    let now = (app.clock)();
    // A put needs the name list for the owner limit. It fails when Trustee cannot list.
    let (status, error): (_, Option<Box<dyn std::fmt::Display + Send>>) =
        match app.trustee.list(&owner, now).await {
            Ok(stored) => {
                let names = names_of(&owner, &stored);
                if names.len() >= MAX_RESOURCES_PER_OWNER && !names.contains(&name) {
                    (StatusCode::CONFLICT, Some(Box::new("owner limit reached")))
                } else {
                    match app.trustee.put(&resource, value, now).await {
                        Ok(()) => (StatusCode::NO_CONTENT, None),
                        Err(e) => (StatusCode::BAD_GATEWAY, Some(Box::new(e))),
                    }
                }
            }
            Err(e) => (StatusCode::BAD_GATEWAY, Some(Box::new(e))),
        };
    drop(_puts);
    let error = error.as_deref().map(|e| e as &dyn std::fmt::Display);
    let jti = &ticket.jti;
    audit("put", &owner, Some(&resource), size, jti, error, status);
    status.into_response()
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
    let now = (app.clock)();
    let name = Name {
        kind: resource.kind.clone(),
        tag: resource.tag.clone(),
    };
    // The list only tells a missing resource apart. The delete still runs when Trustee cannot list.
    let missing = matches!(
        app.trustee.list(&owner, now).await,
        Ok(stored) if !names_of(&owner, &stored).contains(&name)
    );
    let (status, error) = if missing {
        (StatusCode::NOT_FOUND, None)
    } else {
        match app.trustee.delete(&resource, now).await {
            Ok(()) => (StatusCode::NO_CONTENT, None),
            Err(e) => (StatusCode::BAD_GATEWAY, Some(e)),
        }
    };
    let error = error.as_ref().map(|e| e as &dyn std::fmt::Display);
    let jti = &ticket.jti;
    audit("delete", &owner, Some(&resource), 0, jti, error, status);
    status.into_response()
}

#[cfg(test)]
mod tests;
