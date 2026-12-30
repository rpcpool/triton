//! The routes of the handoff listener under `/.well-known/triton-kbs/handoff/`. A VM that holds an
//! identity serves the steps of a sender, and a VM in receive mode those of a receiver. The front
//! passes the bytes between the driver and the key holder. The key holder checks and decides.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, RawQuery, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{MethodRouter, get, post};
use axum::{Router, body::Bytes};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use triton_kbs_ipc::{self as ipc, Document, Granted, MAX_PIECE, Offer, Request, SNAPSHOT_LEN};

use crate::keyd::{Keyd, NoGrant};

/// The routes of both sides.
pub const STATUS_PATH: &str = "/.well-known/triton-kbs/handoff/status";
/// A sender gives pieces of its data here with GET, and a receiver takes them with POST.
pub const DATA_PATH: &str = "/.well-known/triton-kbs/handoff/data";
/// The routes of a sender.
pub const FREEZE_PATH: &str = "/.well-known/triton-kbs/handoff/freeze";
pub const ABORT_PATH: &str = "/.well-known/triton-kbs/handoff/abort";
pub const GRANT_PATH: &str = "/.well-known/triton-kbs/handoff/grant";
/// The routes of a receiver.
pub const OFFER_PATH: &str = "/.well-known/triton-kbs/handoff/offer";
pub const ACCEPT_PATH: &str = "/.well-known/triton-kbs/handoff/accept";

/// The largest JSON request: every field at its bound, as base64.
pub const MAX_BODY: usize = 128 * 1024;
/// The most pieces in one data call.
pub const MAX_PIECES: usize = 128;
/// How long the front serves after an acceptance, so that the answer leaves.
pub const AFTER_ACCEPT: Duration = Duration::from_secs(1);
/// The lifetime of a connection: a receiver answers an accept after it wrote all of the data.
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(3600);

/// The answer of [`STATUS_PATH`]. See [`ipc::Status`].
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StatusResponse {
    /// `serving`, `frozen`, `granted` or `receiving`.
    pub phase: String,
    /// 32 lowercase hex characters.
    pub snapshot: String,
    pub pieces: u64,
    pub bytes: u64,
}

/// Defines a JSON body whose fields are unpadded base64url, and its form in bytes.
macro_rules! body {
    ($(#[$doc:meta])* $name:ident { $($field:ident),+ }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            $(#[serde(default)] pub $field: String,)+
        }

        impl $name {
            pub fn encode($($field: &[u8]),+) -> Self {
                Self { $($field: URL_SAFE_NO_PAD.encode($field),)+ }
            }

            /// Every field in bytes, in the order of the struct.
            pub fn decode(&self) -> Option<Vec<Vec<u8>>> {
                [$(&self.$field),+]
                    .into_iter()
                    .map(|text| URL_SAFE_NO_PAD.decode(text).ok())
                    .collect()
            }
        }
    };
}

body!(
    /// The answer of [`OFFER_PATH`]. See [`ipc::Offer`].
    OfferResponse {
        data,
        key,
        report,
        vcek
    }
);
body!(
    /// The request of [`GRANT_PATH`]: an offer, and the signed trust document for an upgrade.
    GrantRequest {
        data,
        key,
        report,
        vcek,
        document,
        signature
    }
);
body!(
    /// The answer of [`GRANT_PATH`]. See [`ipc::Granted`].
    GrantResponse {
        sealed,
        report,
        vcek
    }
);
body!(
    /// The request of [`ACCEPT_PATH`]: a grant, and the signed trust document for an upgrade.
    AcceptRequest {
        sealed,
        report,
        vcek,
        document,
        signature
    }
);

struct Handoff {
    keyd: Arc<dyn Keyd>,
    /// One step waits on the key holder at a time. The rest get 429.
    jobs: Arc<Semaphore>,
}

type Shared = State<Arc<Handoff>>;

fn handoff(keyd: Arc<dyn Keyd>) -> Arc<Handoff> {
    Arc::new(Handoff {
        keyd,
        jobs: Arc::new(Semaphore::new(1)),
    })
}

/// The routes of a VM that holds an identity.
pub fn sender(keyd: Arc<dyn Keyd>) -> Router {
    let route = |method: MethodRouter<Arc<Handoff>>| method.fallback(not_found);
    Router::new()
        // Another method gets the 404 of every other reserved path.
        .route(STATUS_PATH, route(get(status)))
        .route(FREEZE_PATH, route(post(freeze)))
        .route(ABORT_PATH, route(post(abort)))
        .route(DATA_PATH, route(get(read)))
        .route(GRANT_PATH, route(post(grant)))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(handoff(keyd))
}

/// The routes of a VM in receive mode. `after_accept` runs [`AFTER_ACCEPT`] after an acceptance.
pub fn receiver(keyd: Arc<dyn Keyd>, after_accept: fn()) -> Router {
    let route = |method: MethodRouter<Arc<Handoff>>| method.fallback(not_found);
    let data = route(post(write)).layer(DefaultBodyLimit::max(MAX_PIECES * MAX_PIECE));
    Router::new()
        .route(STATUS_PATH, route(get(status)))
        .route(OFFER_PATH, route(get(offer)))
        .route(
            ACCEPT_PATH,
            route(post(move |state: Shared, body: Bytes| {
                accept(state, body, after_accept)
            })),
        )
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .route(DATA_PATH, data)
        .with_state(handoff(keyd))
}

impl NoGrant {
    fn status(self) -> StatusCode {
        match self {
            Self::Denied => StatusCode::FORBIDDEN,
            Self::Busy => StatusCode::TOO_MANY_REQUESTS,
            Self::Unsupported => StatusCode::NOT_FOUND,
            Self::Failed => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

async fn not_found() -> StatusCode {
    StatusCode::NOT_FOUND
}

fn bad_request(want: &'static str) -> Response {
    (StatusCode::BAD_REQUEST, want).into_response()
}

/// Runs `job` on the key holder and answers with what `reply` makes of its result. The job runs to
/// its end even if the client goes away, and it holds the permit until then.
async fn run<T: Send + 'static>(
    state: Arc<Handoff>,
    job: impl FnOnce(&dyn Keyd) -> Result<T, NoGrant> + Send + 'static,
    reply: impl FnOnce(T) -> Option<Response>,
) -> Response {
    let Ok(permit) = state.jobs.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let job = move || {
        let _permit = permit;
        job(state.keyd.as_ref())
    };
    match tokio::task::spawn_blocking(job).await {
        Ok(Ok(value)) => {
            reply(value).unwrap_or_else(|| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Ok(Err(why)) => why.status().into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn done(response: ipc::Response) -> Option<Response> {
    matches!(response, ipc::Response::Done).then(|| StatusCode::NO_CONTENT.into_response())
}

async fn status(State(state): Shared) -> Response {
    run(
        state,
        |keyd| keyd.step(Request::Status),
        |response| {
            let ipc::Response::Status(status) = response else {
                return None;
            };
            let body = StatusResponse {
                phase: status.phase.name().into(),
                snapshot: hex::encode(status.snapshot),
                pieces: status.pieces,
                bytes: status.bytes,
            };
            Some(Json(body).into_response())
        },
    )
    .await
}

async fn freeze(State(state): Shared) -> Response {
    run(state, |keyd| keyd.step(Request::Freeze), done).await
}

async fn abort(State(state): Shared) -> Response {
    run(state, |keyd| keyd.step(Request::Abort), done).await
}

fn lower_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    let lower = text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    (lower && hex::decode_to_slice(text, &mut out).is_ok()).then_some(out)
}

const WANT_PIECES: &str = "want snapshot=<32 hex>&from=<piece>";

/// Accepts exactly `snapshot=<32 lowercase hex>&from=<number>`.
fn parse_pieces(query: Option<&str>) -> Option<([u8; SNAPSHOT_LEN], u64)> {
    let (snapshot, from) = query?.strip_prefix("snapshot=")?.split_once("&from=")?;
    let digits = from.bytes().all(|b| b.is_ascii_digit());
    Some((lower_hex(snapshot)?, digits.then(|| from.parse().ok())??))
}

/// Up to [`MAX_PIECES`] pieces, one after the other. A piece shorter than [`MAX_PIECE`] is the last.
async fn read(State(state): Shared, RawQuery(query): RawQuery) -> Response {
    let Some((snapshot, from)) = parse_pieces(query.as_deref()) else {
        return bad_request(WANT_PIECES);
    };
    let job = move |keyd: &dyn Keyd| {
        let mut out: Vec<u8> = Vec::new();
        for index in (from..).take(MAX_PIECES) {
            match keyd.step(Request::ReadPiece { snapshot, index }) {
                Ok(ipc::Response::Piece(piece)) => {
                    out.extend_from_slice(&piece);
                    if piece.len() < MAX_PIECE {
                        break;
                    }
                }
                Ok(_) => return Err(NoGrant::Failed),
                // The end of a stream whose last piece is full.
                Err(NoGrant::Denied) if !out.is_empty() => break,
                Err(why) => return Err(why),
            }
        }
        Ok(out)
    };
    let kind = [(header::CONTENT_TYPE, "application/octet-stream")];
    run(state, job, |data| Some((kind, data).into_response())).await
}

async fn write(State(state): Shared, RawQuery(query): RawQuery, body: Bytes) -> Response {
    let Some((snapshot, from)) = parse_pieces(query.as_deref()) else {
        return bad_request(WANT_PIECES);
    };
    let job = move |keyd: &dyn Keyd| {
        for (index, piece) in (from..).zip(body.chunks(MAX_PIECE)) {
            keyd.step(Request::WritePiece {
                snapshot,
                index,
                piece: piece.to_vec(),
            })?;
        }
        Ok(ipc::Response::Done)
    };
    run(state, job, done).await
}

async fn grant(State(state): Shared, body: Bytes) -> Response {
    let request = serde_json::from_slice::<GrantRequest>(&body)
        .ok()
        .and_then(|request| request.decode())
        .and_then(|fields| <[Vec<u8>; 6]>::try_from(fields).ok())
        .and_then(|[data, key, report, vcek, json, signature]| {
            let offer = Offer {
                data: data.try_into().ok()?,
                key: key.try_into().ok()?,
                report,
                vcek,
            };
            let document = Document { json, signature };
            Some(Request::Grant(Box::new((offer, document))))
        })
        .filter(Request::fits);
    let Some(request) = request else {
        return bad_request("not a grant request");
    };
    let job = |keyd: &dyn Keyd| keyd.step(request);
    run(state, job, |response| {
        let ipc::Response::Granted(granted) = response else {
            return None;
        };
        let body = GrantResponse::encode(&granted.sealed, &granted.report, &granted.vcek);
        Some(Json(body).into_response())
    })
    .await
}

async fn offer(State(state): Shared) -> Response {
    let job = |keyd: &dyn Keyd| keyd.step(Request::Offer);
    run(state, job, |response| {
        let ipc::Response::Offer(offer) = response else {
            return None;
        };
        let body = OfferResponse::encode(&offer.data, &offer.key, &offer.report, &offer.vcek);
        Some(Json(body).into_response())
    })
    .await
}

async fn accept(State(state): Shared, body: Bytes, after_accept: fn()) -> Response {
    let request = serde_json::from_slice::<AcceptRequest>(&body)
        .ok()
        .and_then(|request| request.decode())
        .and_then(|fields| <[Vec<u8>; 5]>::try_from(fields).ok())
        .map(|[sealed, report, vcek, json, signature]| {
            let granted = Granted {
                sealed,
                report,
                vcek,
            };
            let document = Document { json, signature };
            Request::Accept(Box::new((granted, document)))
        })
        .filter(Request::fits);
    let Some(request) = request else {
        return bad_request("not an accept request");
    };
    let runtime = tokio::runtime::Handle::current();
    let job = move |keyd: &dyn Keyd| {
        let done = keyd.step(request)?;
        // The disk holds the identity, also when the client is gone.
        runtime.spawn(async move {
            tokio::time::sleep(AFTER_ACCEPT).await;
            after_accept();
        });
        Ok(done)
    };
    run(state, job, done).await
}

#[cfg(test)]
mod tests;
