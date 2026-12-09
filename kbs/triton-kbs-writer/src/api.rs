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

use crate::ticket::{Keys, Ticket, owner_ok};
use crate::trustee::Trustee;

/// The largest resource value.
pub const MAX_VALUE: usize = 64 * 1024;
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
            audit("-", "-", None, 0, "-", s);
            s.into_response()
        })
        .with_state(app)
}

/// A path that does not exist. Its names are not logged, so a client cannot write the log.
fn unknown(op: &str) -> Response {
    let s = StatusCode::NOT_FOUND;
    audit(op, "-", None, 0, "-", s);
    s.into_response()
}

/// One line per request: the operation, the names, the size, the ticket ID and the status.
/// Never a value or a ticket. Names that are not checked yet are `-`.
fn audit(op: &str, owner: &str, r: Option<&Resource>, size: usize, jti: &str, s: StatusCode) {
    let (kind, tag) = r.map_or(("-", "-"), |r| (r.kind.as_str(), r.tag.as_str()));
    eprintln!(
        "triton-kbs-writer: op={op} owner={owner} type={kind} tag={tag} size={size} jti={jti} status={}",
        s.as_u16()
    );
}

/// Verifies the bearer ticket and its owner. 401 for a bad ticket, 403 for another owner.
fn authorize(app: &App, headers: &HeaderMap, owner: &str) -> Result<Ticket, (StatusCode, String)> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, token) = v.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
        })
        .ok_or((StatusCode::UNAUTHORIZED, "-".to_string()))?;
    let ticket = app
        .keys
        .verify(token, (app.clock)())
        .map_err(|e| (StatusCode::UNAUTHORIZED, format!("- reason={}", reason(&e))))?;
    if ticket.owner != owner {
        return Err((StatusCode::FORBIDDEN, ticket.jti));
    }
    Ok(ticket)
}

fn reason(e: &crate::ticket::TicketError) -> String {
    e.to_string().replace(' ', "_")
}

fn deny(status: StatusCode) -> Response {
    let mut response = status.into_response();
    if status == StatusCode::UNAUTHORIZED {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, "Bearer".parse().expect("static"));
    }
    response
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
        Err((status, jti)) => {
            audit("list", &owner, None, 0, &jti, status);
            return deny(status);
        }
    };
    match app.trustee.list((app.clock)()).await {
        Ok(stored) => {
            let resources = names_of(&owner, &stored);
            audit(
                "list",
                &owner,
                None,
                resources.len(),
                &ticket.jti,
                StatusCode::OK,
            );
            axum::Json(List { resources }).into_response()
        }
        Err(e) => {
            eprintln!("triton-kbs-writer: list: {e}");
            audit(
                "list",
                &owner,
                None,
                0,
                &ticket.jti,
                StatusCode::BAD_GATEWAY,
            );
            StatusCode::BAD_GATEWAY.into_response()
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
        Err((status, jti)) => {
            audit("put", &owner, Some(&resource), 0, &jti, status);
            return deny(status);
        }
    };
    let value = match to_bytes(body, MAX_VALUE).await {
        Ok(v) if v.is_empty() => {
            audit(
                "put",
                &owner,
                Some(&resource),
                0,
                &ticket.jti,
                StatusCode::BAD_REQUEST,
            );
            return StatusCode::BAD_REQUEST.into_response();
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
                s,
            );
            return s.into_response();
        }
    };
    let size = value.len();
    let status = match app.trustee.put(&resource, value, (app.clock)()).await {
        Ok(()) => StatusCode::NO_CONTENT,
        Err(e) => {
            eprintln!("triton-kbs-writer: put: {e}");
            StatusCode::BAD_GATEWAY
        }
    };
    audit("put", &owner, Some(&resource), size, &ticket.jti, status);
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
        Err((status, jti)) => {
            audit("delete", &owner, Some(&resource), 0, &jti, status);
            return deny(status);
        }
    };
    let now = (app.clock)();
    let status = match app.trustee.list(now).await {
        Ok(stored)
            if !names_of(&owner, &stored).contains(&Name {
                kind: resource.kind.clone(),
                tag: resource.tag.clone(),
            }) =>
        {
            StatusCode::NOT_FOUND
        }
        Ok(_) => match app.trustee.delete(&resource, now).await {
            Ok(()) => StatusCode::NO_CONTENT,
            Err(e) => {
                eprintln!("triton-kbs-writer: delete: {e}");
                StatusCode::BAD_GATEWAY
            }
        },
        Err(e) => {
            eprintln!("triton-kbs-writer: delete: {e}");
            StatusCode::BAD_GATEWAY
        }
    };
    audit("delete", &owner, Some(&resource), 0, &ticket.jti, status);
    status.into_response()
}

#[cfg(test)]
mod tests;
