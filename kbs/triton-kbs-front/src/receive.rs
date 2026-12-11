//! The routes of a VM in receive mode: `GET /.well-known/triton-kbs/handoff/offer` and
//! `POST /.well-known/triton-kbs/handoff/accept`. The front passes the bytes between the
//! driver and the key holder. The key holder checks every field and decides.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::{Router, body::Bytes};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use triton_kbs_ipc::{Accept, GENESIS_ID_LEN, NONCE_LEN};

use crate::keyd::{Accepted, Keyd, NoGrant, Offered};

pub const OFFER_PATH: &str = "/.well-known/triton-kbs/handoff/offer";
pub const ACCEPT_PATH: &str = "/.well-known/triton-kbs/handoff/accept";
/// The largest accept request: every field at its bound, as base64 in JSON.
pub const MAX_BODY: usize = 64 * 1024;
/// How long the front serves after an acceptance. The VM then powers off.
pub const AFTER_ACCEPT: Duration = Duration::from_secs(1);

/// The offer. Every field is unpadded base64url.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OfferResponse {
    /// The canonical offer doc.
    pub offer: String,
    /// The receiver's raw report over the offer, and the DER VCEK that signs it.
    pub report: String,
    pub vcek: String,
}

/// The accept request. Every field is unpadded base64url. `entry` is absent or empty for a
/// handoff from the receiver's own build.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AcceptRequest {
    pub record: String,
    pub report: String,
    pub vcek: String,
    pub sealed: String,
    /// The genesis record, as the sender serves it.
    pub genesis: String,
    #[serde(default)]
    pub entry: String,
}

/// The acceptance. Every field is unpadded base64url.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AcceptResponse {
    /// The transfer seal. It opens on the receiver's chip under its build alone.
    pub seal: String,
    /// The receiver's raw acceptance report, and the DER VCEK that signs it.
    pub report: String,
    pub vcek: String,
}

impl AcceptRequest {
    pub fn encode(accept: &Accept) -> Self {
        let b64 = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        Self {
            record: b64(&accept.record),
            report: b64(&accept.report),
            vcek: b64(&accept.vcek),
            sealed: b64(&accept.sealed),
            genesis: b64(&accept.genesis),
            entry: b64(&accept.entry),
        }
    }

    /// The typed request, if every field decodes and is within its bound.
    pub fn decode(&self) -> Option<Accept> {
        let bytes = |text: &str| URL_SAFE_NO_PAD.decode(text).ok();
        let accept = Accept {
            record: bytes(&self.record)?,
            report: bytes(&self.report)?,
            vcek: bytes(&self.vcek)?,
            sealed: bytes(&self.sealed)?,
            genesis: bytes(&self.genesis)?,
            entry: bytes(&self.entry)?,
        };
        accept.fits().then_some(accept)
    }
}

struct ReceiveState {
    keyd: Arc<dyn Keyd>,
    /// One call waits on the key holder at a time. The rest get 429.
    jobs: Arc<Semaphore>,
    /// Called once the acceptance is on its way to the client. The binary stops the process.
    after_accept: fn(),
}

/// The router of a front in receive mode. `after_accept` runs [`AFTER_ACCEPT`] after an
/// acceptance.
pub fn router(keyd: Arc<dyn Keyd>, after_accept: fn()) -> Router {
    let state = ReceiveState {
        keyd,
        jobs: Arc::new(Semaphore::new(1)),
        after_accept,
    };
    Router::new()
        .route(OFFER_PATH, get(offer).fallback(not_found))
        .route(ACCEPT_PATH, post(accept).fallback(not_found))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(Arc::new(state))
}

fn status(why: NoGrant) -> StatusCode {
    match why {
        NoGrant::Denied => StatusCode::FORBIDDEN,
        NoGrant::Busy => StatusCode::TOO_MANY_REQUESTS,
        NoGrant::Unsupported => StatusCode::NOT_FOUND,
        NoGrant::Failed | NoGrant::Spent => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

async fn not_found() -> StatusCode {
    StatusCode::NOT_FOUND
}

fn lower_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    let lower = text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    (lower && hex::decode_to_slice(text, &mut out).is_ok()).then_some(out)
}

/// Accepts exactly `genesis_id=<32 lowercase hex>&nonce=<64 lowercase hex>`.
fn parse_offer(query: Option<&str>) -> Option<([u8; GENESIS_ID_LEN], [u8; NONCE_LEN])> {
    let (id, nonce) = query?.strip_prefix("genesis_id=")?.split_once("&nonce=")?;
    Some((lower_hex(id)?, lower_hex(nonce)?))
}

async fn offer(State(state): State<Arc<ReceiveState>>, RawQuery(query): RawQuery) -> Response {
    let Some((genesis_id, nonce)) = parse_offer(query.as_deref()) else {
        return (
            StatusCode::BAD_REQUEST,
            "want genesis_id=<32 hex>&nonce=<64 hex>",
        )
            .into_response();
    };
    let Ok(permit) = state.jobs.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let keyd = state.keyd.clone();
    let job = move || {
        let offered: Result<Offered, NoGrant> = keyd.offer(&genesis_id, &nonce);
        drop(permit);
        offered
    };
    let b64 = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
    match tokio::task::spawn_blocking(job).await {
        Ok(Ok(offered)) => Json(OfferResponse {
            offer: b64(&offered.offer),
            report: b64(&offered.report),
            vcek: b64(&offered.vcek),
        })
        .into_response(),
        Ok(Err(why)) => status(why).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn accept(State(state): State<Arc<ReceiveState>>, body: Bytes) -> Response {
    let request = serde_json::from_slice::<AcceptRequest>(&body)
        .ok()
        .and_then(|request| request.decode());
    let Some(request) = request else {
        return (StatusCode::BAD_REQUEST, "not an accept request").into_response();
    };
    let Ok(permit) = state.jobs.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let keyd = state.keyd.clone();
    // The permit lives until the key holder answers, even if the client goes away.
    let job = move || {
        let accepted: Result<Accepted, NoGrant> = keyd.accept(request);
        drop(permit);
        accepted
    };
    let b64 = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
    match tokio::task::spawn_blocking(job).await {
        Ok(Ok(accepted)) => {
            let after_accept = state.after_accept;
            tokio::spawn(async move {
                tokio::time::sleep(AFTER_ACCEPT).await;
                after_accept();
            });
            Json(AcceptResponse {
                seal: b64(&accepted.seal),
                report: b64(&accepted.report),
                vcek: b64(&accepted.vcek),
            })
            .into_response()
        }
        Ok(Err(why)) => status(why).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;

    use super::*;
    use crate::keyd::{Evidence, Unavailable};

    static STOPPED: AtomicUsize = AtomicUsize::new(0);
    static STRAY: AtomicUsize = AtomicUsize::new(0);

    fn stopped() {
        STOPPED.fetch_add(1, Ordering::SeqCst);
    }

    fn stray() {
        STRAY.fetch_add(1, Ordering::SeqCst);
    }

    struct Fake {
        refuse: Option<NoGrant>,
        offers: Mutex<Vec<([u8; GENESIS_ID_LEN], [u8; NONCE_LEN])>>,
        accepts: Mutex<Vec<Accept>>,
    }

    impl Keyd for Fake {
        fn evidence(&self, _: &[u8; NONCE_LEN]) -> Result<Evidence, Unavailable> {
            Err(Unavailable)
        }

        fn offer(
            &self,
            genesis_id: &[u8; GENESIS_ID_LEN],
            nonce: &[u8; NONCE_LEN],
        ) -> Result<Offered, NoGrant> {
            self.offers.lock().unwrap().push((*genesis_id, *nonce));
            self.refuse.map_or(
                Ok(Offered {
                    offer: b"{\"v\":1}".to_vec(),
                    report: vec![1; 1184],
                    vcek: vec![2; 10],
                }),
                Err,
            )
        }

        fn accept(&self, request: Accept) -> Result<Accepted, NoGrant> {
            self.accepts.lock().unwrap().push(request);
            self.refuse.map_or(
                Ok(Accepted {
                    seal: vec![3; 300],
                    report: vec![4; 1184],
                    vcek: vec![5; 10],
                }),
                Err,
            )
        }
    }

    fn fake(refuse: Option<NoGrant>) -> Arc<Fake> {
        Arc::new(Fake {
            refuse,
            offers: Mutex::new(Vec::new()),
            accepts: Mutex::new(Vec::new()),
        })
    }

    async fn call(
        keyd: Arc<Fake>,
        after: fn(),
        method: &str,
        uri: &str,
        body: Vec<u8>,
    ) -> (StatusCode, Vec<u8>) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::from(body))
            .unwrap();
        let response = router(keyd, after).oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, body.to_vec())
    }

    fn accept_request() -> Accept {
        Accept {
            record: b"{\"record\":1}".to_vec(),
            report: vec![7; 1184],
            vcek: vec![8; 100],
            sealed: vec![9; 300],
            genesis: b"{\"doc\":1}".to_vec(),
            entry: Vec::new(),
        }
    }

    #[tokio::test]
    async fn the_offer_route_takes_an_identity_and_a_nonce() {
        let keyd = fake(None);
        let uri = format!(
            "{OFFER_PATH}?genesis_id={}&nonce={}",
            "1d".repeat(16),
            "4e".repeat(32)
        );
        let (status, body) = call(keyd.clone(), stray, "GET", &uri, vec![]).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: OfferResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(parsed.offer).unwrap(), b"{\"v\":1}");
        assert_eq!(*keyd.offers.lock().unwrap(), [([0x1d; 16], [0x4e; 32])]);

        for bad in [
            OFFER_PATH.to_owned(),
            format!("{OFFER_PATH}?nonce={}", "4e".repeat(32)),
            format!(
                "{OFFER_PATH}?genesis_id={}&nonce={}",
                "1d".repeat(16),
                "4e".repeat(31)
            ),
            format!(
                "{OFFER_PATH}?genesis_id={}&nonce={}",
                "1D".repeat(16),
                "4e".repeat(32)
            ),
            format!("{uri}&x=1"),
        ] {
            let (status, _) = call(keyd.clone(), stray, "GET", &bad, vec![]).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        }
        assert_eq!(keyd.offers.lock().unwrap().len(), 1);
        let (status, _) = call(keyd, stray, "POST", &uri, vec![]).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(STRAY.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn the_accept_route_passes_the_grant_and_stops_after_an_acceptance() {
        let keyd = fake(None);
        let body = serde_json::to_vec(&AcceptRequest::encode(&accept_request())).unwrap();
        let (status, answer) = call(keyd.clone(), stopped, "POST", ACCEPT_PATH, body.clone()).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: AcceptResponse = serde_json::from_slice(&answer).unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(parsed.seal).unwrap(), vec![3; 300]);
        assert_eq!(*keyd.accepts.lock().unwrap(), [accept_request()]);
        tokio::time::sleep(AFTER_ACCEPT + Duration::from_millis(300)).await;
        assert_eq!(STOPPED.load(Ordering::SeqCst), 1);

        // Each refusal has its status, and none stops the front.
        for (why, want) in [
            (NoGrant::Denied, StatusCode::FORBIDDEN),
            (NoGrant::Busy, StatusCode::TOO_MANY_REQUESTS),
            (NoGrant::Unsupported, StatusCode::NOT_FOUND),
            (NoGrant::Failed, StatusCode::INTERNAL_SERVER_ERROR),
        ] {
            let (status, answer) =
                call(fake(Some(why)), stray, "POST", ACCEPT_PATH, body.clone()).await;
            assert_eq!(status, want);
            assert!(answer.is_empty());
        }
        // A body that is no request never reaches the key holder.
        let unknown = br#"{"record":"","report":"","vcek":"","sealed":"","genesis":"","x":""}"#;
        let mut long = accept_request();
        long.sealed = vec![0; triton_kbs_ipc::MAX_SEALED + 1];
        let long = serde_json::to_vec(&AcceptRequest::encode(&long)).unwrap();
        for bad in [b"{}".to_vec(), unknown.to_vec(), long] {
            let keyd = fake(None);
            let (status, _) = call(keyd.clone(), stray, "POST", ACCEPT_PATH, bad).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(keyd.accepts.lock().unwrap().is_empty());
        }
        let (status, _) = call(
            fake(None),
            stray,
            "POST",
            ACCEPT_PATH,
            vec![b'a'; MAX_BODY + 1],
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        let (status, _) = call(fake(None), stray, "GET", ACCEPT_PATH, vec![]).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        tokio::time::sleep(AFTER_ACCEPT + Duration::from_millis(300)).await;
        assert_eq!(STRAY.load(Ordering::SeqCst), 0);
    }
}
