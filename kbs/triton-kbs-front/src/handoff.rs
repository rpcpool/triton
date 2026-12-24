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
use triton_kbs_ipc::{self as ipc, Accept, Grant, MAX_PIECE, Request, SNAPSHOT_LEN};

use crate::keyd::{Keyd, NoGrant};

/// The routes of both sides.
pub const STATUS_PATH: &str = "/.well-known/triton-kbs/handoff/status";
/// A sender gives pieces of its data here with GET, and a receiver takes them with POST.
pub const DATA_PATH: &str = "/.well-known/triton-kbs/handoff/data";
/// The routes of a sender.
pub const NONCE_PATH: &str = "/.well-known/triton-kbs/handoff/nonce";
pub const FREEZE_PATH: &str = "/.well-known/triton-kbs/handoff/freeze";
pub const ABORT_PATH: &str = "/.well-known/triton-kbs/handoff/abort";
pub const GRANT_PATH: &str = "/.well-known/triton-kbs/handoff/grant";
pub const SETTLE_PATH: &str = "/.well-known/triton-kbs/handoff/settle";
pub const VOID_PATH: &str = "/.well-known/triton-kbs/handoff/void";
/// The routes of a receiver.
pub const OFFER_PATH: &str = "/.well-known/triton-kbs/handoff/offer";
pub const ACCEPT_PATH: &str = "/.well-known/triton-kbs/handoff/accept";

/// The largest JSON request: every field at its bound, as base64.
pub const MAX_BODY: usize = 32 * 1024;
/// The most pieces in one data call.
pub const MAX_PIECES: usize = 128;
/// How long the front serves after the step that ends its leaf. The next front gets a new one.
pub const AFTER_LAST: Duration = Duration::from_secs(1);
/// The lifetime of a connection: a receiver answers an accept after it wrote all of the data.
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(3600);

/// The answer of [`STATUS_PATH`]. See [`ipc::Status`].
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StatusResponse {
    /// `serving`, `frozen`, `granted`, `accepted` or `receiving`.
    pub phase: String,
    /// 32 lowercase hex characters.
    pub snapshot: String,
    pub pieces: u64,
    pub bytes: u64,
    /// Unpadded base64url.
    pub record: String,
    /// The label that the host passed to a receiver. Empty without one.
    pub series: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NonceResponse {
    /// 64 lowercase hex characters.
    pub nonce: String,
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
    /// The request of [`GRANT_PATH`]. The entry and the approval are empty for a handoff to the
    /// sender's own build.
    GrantRequest {
        offer,
        report,
        vcek,
        entry,
        approval
    }
);
body!(
    /// The grant: the canonical record, the sender's raw report over it with its DER VCEK, and
    /// the HPKE encapsulated key followed by the ciphertext.
    GrantResponse {
        record,
        report,
        vcek,
        sealed
    }
);
body!(
    /// The canonical offer, and the receiver's raw report over it with its DER VCEK.
    OfferResponse {
        offer,
        report,
        vcek
    }
);
body!(
    /// The request of [`ACCEPT_PATH`]: a grant, and the entry with its approval of an upgrade.
    AcceptRequest {
        record,
        report,
        vcek,
        sealed,
        entry,
        approval
    }
);
body!(
    /// The request of [`SETTLE_PATH`]: the receiver's raw acceptance report and its DER VCEK.
    SettleRequest { report, vcek }
);
body!(
    /// The request of [`VOID_PATH`]: the canonical statement and its raw approval signature.
    VoidRequest {
        statement,
        signature
    }
);

struct Handoff {
    keyd: Arc<dyn Keyd>,
    /// One step waits on the key holder at a time. The rest get 429.
    jobs: Arc<Semaphore>,
    /// Called after the step that ends the leaf. The binary stops the process.
    after_last: fn(),
}

type Shared = State<Arc<Handoff>>;

fn handoff(keyd: Arc<dyn Keyd>, after_last: fn()) -> Arc<Handoff> {
    Arc::new(Handoff {
        keyd,
        jobs: Arc::new(Semaphore::new(1)),
        after_last,
    })
}

/// The routes of a VM that holds an identity. `after_last` runs [`AFTER_LAST`] after each step
/// that ends the leaf.
pub fn sender(keyd: Arc<dyn Keyd>, after_last: fn()) -> Router {
    let route = |method: MethodRouter<Arc<Handoff>>| method.fallback(not_found);
    Router::new()
        // Another method gets the 404 of every other reserved path.
        .route(STATUS_PATH, route(get(status)))
        .route(NONCE_PATH, route(get(nonce)))
        .route(FREEZE_PATH, route(post(freeze)))
        .route(ABORT_PATH, route(post(abort)))
        .route(DATA_PATH, route(get(read)))
        .route(GRANT_PATH, route(post(grant)))
        .route(SETTLE_PATH, route(post(settle)))
        .route(VOID_PATH, route(post(void)))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(handoff(keyd, after_last))
}

/// The routes of a VM in receive mode. `after_last` runs [`AFTER_LAST`] after an acceptance.
pub fn receiver(keyd: Arc<dyn Keyd>, after_last: fn()) -> Router {
    let route = |method: MethodRouter<Arc<Handoff>>| method.fallback(not_found);
    let data = route(post(write)).layer(DefaultBodyLimit::max(MAX_PIECES * MAX_PIECE));
    Router::new()
        .route(STATUS_PATH, route(get(status)))
        .route(OFFER_PATH, route(get(offer)))
        .route(ACCEPT_PATH, route(post(accept)))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .route(DATA_PATH, data)
        .with_state(handoff(keyd, after_last))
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

fn phase(keyd: &dyn Keyd) -> Option<ipc::Phase> {
    match keyd.step(Request::Status) {
        Ok(ipc::Response::Status(status)) => Some(status.phase),
        _ => None,
    }
}

/// Runs `job` on the key holder and answers with what `reply` makes of its result. `last` marks
/// a step that ends the leaf if it changes the phase. The job runs to its end even if the client goes away: it
/// holds the permit until the key holder answers, and it retires the front.
async fn run<T: Send + 'static>(
    state: Arc<Handoff>,
    last: bool,
    job: impl FnOnce(&dyn Keyd) -> Result<T, NoGrant> + Send + 'static,
    reply: impl FnOnce(T) -> Option<Response>,
) -> Response {
    let Ok(permit) = state.jobs.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let runtime = tokio::runtime::Handle::current();
    let job = move || {
        let keyd = state.keyd.as_ref();
        let before = last.then(|| phase(keyd));
        let result = job(keyd);
        // A repeated step changes nothing, so its leaf serves on.
        let ended = result.is_ok()
            && before.is_some_and(|before| before.is_none() || before != phase(keyd));
        drop(permit);
        if ended {
            runtime.spawn(async move {
                tokio::time::sleep(AFTER_LAST).await;
                (state.after_last)();
            });
        }
        result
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
        false,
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
                record: URL_SAFE_NO_PAD.encode(status.record),
                series: status.series,
            };
            Some(Json(body).into_response())
        },
    )
    .await
}

async fn nonce(State(state): Shared) -> Response {
    run(
        state,
        false,
        |keyd| keyd.step(Request::HandoffNonce),
        |response| {
            let ipc::Response::HandoffNonce { nonce } = response else {
                return None;
            };
            let nonce = hex::encode(nonce);
            Some(Json(NonceResponse { nonce }).into_response())
        },
    )
    .await
}

async fn freeze(State(state): Shared) -> Response {
    run(state, false, |keyd| keyd.step(Request::Freeze), done).await
}

async fn abort(State(state): Shared) -> Response {
    run(state, false, |keyd| keyd.step(Request::Abort), done).await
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
    run(state, false, job, |data| Some((kind, data).into_response())).await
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
    run(state, false, job, done).await
}

async fn grant(State(state): Shared, body: Bytes) -> Response {
    let request = serde_json::from_slice::<GrantRequest>(&body)
        .ok()
        .and_then(|request| request.decode())
        .and_then(|fields| <[Vec<u8>; 5]>::try_from(fields).ok())
        .map(|[offer, report, vcek, entry, approval]| Grant {
            offer,
            report,
            vcek,
            entry,
            approval,
        })
        .filter(Grant::fits);
    let Some(request) = request else {
        return bad_request("not a grant request");
    };
    let job = |keyd: &dyn Keyd| keyd.step(Request::Grant(Box::new(request)));
    run(state, true, job, |response| {
        let ipc::Response::Grant {
            record,
            report,
            vcek,
            sealed,
        } = response
        else {
            return None;
        };
        let body = GrantResponse::encode(&record, &report, &vcek, &sealed);
        Some(Json(body).into_response())
    })
    .await
}

/// Two fields of a JSON body, each within its bound.
fn pair(fields: Option<Vec<Vec<u8>>>, bounds: [usize; 2]) -> Option<[Vec<u8>; 2]> {
    let pair = <[Vec<u8>; 2]>::try_from(fields?).ok()?;
    let fits = pair
        .iter()
        .zip(bounds)
        .all(|(field, max)| field.len() <= max);
    fits.then_some(pair)
}

async fn settle(State(state): Shared, body: Bytes) -> Response {
    let request = serde_json::from_slice::<SettleRequest>(&body).ok();
    let fields = request.and_then(|r| r.decode());
    let Some([report, vcek]) = pair(fields, [ipc::MAX_REPORT, ipc::MAX_VCEK_DER]) else {
        return bad_request("not a settle request");
    };
    let job = |keyd: &dyn Keyd| keyd.step(Request::Settle { report, vcek });
    run(state, true, job, done).await
}

async fn void(State(state): Shared, body: Bytes) -> Response {
    let request = serde_json::from_slice::<VoidRequest>(&body).ok();
    let fields = request.and_then(|r| r.decode());
    let Some([statement, signature]) = pair(fields, [ipc::MAX_VOID, ipc::MAX_APPROVAL]) else {
        return bad_request("not a void request");
    };
    let job = |keyd: &dyn Keyd| {
        keyd.step(Request::Void {
            statement,
            signature,
        })
    };
    run(state, true, job, done).await
}

/// Accepts exactly `genesis_id=<32 lowercase hex>&nonce=<64 lowercase hex>`.
fn parse_offer(query: Option<&str>) -> Option<Request> {
    let (id, nonce) = query?.strip_prefix("genesis_id=")?.split_once("&nonce=")?;
    Some(Request::Offer {
        genesis_id: lower_hex(id)?,
        nonce: lower_hex(nonce)?,
    })
}

async fn offer(State(state): Shared, RawQuery(query): RawQuery) -> Response {
    let Some(request) = parse_offer(query.as_deref()) else {
        return bad_request("want genesis_id=<32 hex>&nonce=<64 hex>");
    };
    let job = |keyd: &dyn Keyd| keyd.step(request);
    run(state, false, job, |response| {
        let ipc::Response::Offer {
            offer,
            report,
            vcek,
        } = response
        else {
            return None;
        };
        Some(Json(OfferResponse::encode(&offer, &report, &vcek)).into_response())
    })
    .await
}

async fn accept(State(state): Shared, body: Bytes) -> Response {
    let request = serde_json::from_slice::<AcceptRequest>(&body)
        .ok()
        .and_then(|request| request.decode())
        .and_then(|fields| <[Vec<u8>; 6]>::try_from(fields).ok())
        .map(|[record, report, vcek, sealed, entry, approval]| Accept {
            record,
            report,
            vcek,
            sealed,
            entry,
            approval,
        })
        .filter(Accept::fits);
    let Some(request) = request else {
        return bad_request("not an accept request");
    };
    let job = |keyd: &dyn Keyd| keyd.step(Request::Accept(Box::new(request)));
    run(state, true, job, done).await
}

#[cfg(test)]
mod tests;
