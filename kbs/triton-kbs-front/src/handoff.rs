//! `GET /.well-known/triton-kbs/handoff/nonce` and `POST /.well-known/triton-kbs/handoff/grant`.
//! The front passes the bytes between the driver and the key holder. The key holder checks
//! every field and decides; the front holds no state of a handoff.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::{Router, body::Bytes};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use triton_kbs_ipc::{Grant, NONCE_LEN};

use crate::keyd::{Granted, Keyd, NoGrant};

pub const NONCE_PATH: &str = "/.well-known/triton-kbs/handoff/nonce";
pub const GRANT_PATH: &str = "/.well-known/triton-kbs/handoff/grant";
/// The largest grant request: every field at its bound, as base64 in JSON.
pub const MAX_BODY: usize = 128 * 1024;
/// How long the front serves after a grant. Its leaf names the grant count before the grant,
/// so the front stops and the next front gets a leaf with the new count.
pub const AFTER_GRANT: Duration = Duration::from_secs(1);

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NonceResponse {
    /// 64 lowercase hex characters.
    pub nonce: String,
}

/// The grant request. Every field is unpadded base64url. The five upgrade fields are absent
/// or empty for a handoff to the sender's own build.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GrantRequest {
    pub offer: String,
    pub report: String,
    pub vcek: String,
    #[serde(default)]
    pub entry: String,
    #[serde(default)]
    pub approval: String,
    #[serde(default)]
    pub sums: String,
    #[serde(default)]
    pub bundle: String,
    #[serde(default)]
    pub measurements: String,
}

/// The grant. Every field is unpadded base64url.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GrantResponse {
    /// The canonical handoff record.
    pub record: String,
    /// The sender's raw report over the record, and the DER VCEK that signs it.
    pub report: String,
    pub vcek: String,
    /// The HPKE encapsulated key, then the ciphertext.
    pub sealed: String,
}

impl GrantRequest {
    pub fn encode(grant: &Grant) -> Self {
        let b64 = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        Self {
            offer: b64(&grant.offer),
            report: b64(&grant.report),
            vcek: b64(&grant.vcek),
            entry: b64(&grant.entry),
            approval: b64(&grant.approval),
            sums: b64(&grant.sums),
            bundle: b64(&grant.bundle),
            measurements: b64(&grant.measurements),
        }
    }

    /// The typed request, if every field decodes and is within its bound.
    pub fn decode(&self) -> Option<Grant> {
        let bytes = |text: &str| URL_SAFE_NO_PAD.decode(text).ok();
        let grant = Grant {
            offer: bytes(&self.offer)?,
            report: bytes(&self.report)?,
            vcek: bytes(&self.vcek)?,
            entry: bytes(&self.entry)?,
            approval: bytes(&self.approval)?,
            sums: bytes(&self.sums)?,
            bundle: bytes(&self.bundle)?,
            measurements: bytes(&self.measurements)?,
        };
        grant.fits().then_some(grant)
    }
}

impl GrantResponse {
    pub fn encode(granted: &Granted) -> Self {
        let b64 = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        Self {
            record: b64(&granted.record),
            report: b64(&granted.report),
            vcek: b64(&granted.vcek),
            sealed: b64(&granted.sealed),
        }
    }

    pub fn decode(&self) -> Option<Granted> {
        let bytes = |text: &str| URL_SAFE_NO_PAD.decode(text).ok();
        Some(Granted {
            record: bytes(&self.record)?,
            report: bytes(&self.report)?,
            vcek: bytes(&self.vcek)?,
            sealed: bytes(&self.sealed)?,
        })
    }
}

struct HandoffState {
    keyd: Arc<dyn Keyd>,
    /// One handoff call waits on the key holder at a time. The rest get 429.
    jobs: Arc<Semaphore>,
    /// Called once the grant is on its way to the client. The binary stops the process.
    after_grant: fn(),
}

/// The handoff router. `after_grant` runs [`AFTER_GRANT`] after each grant.
pub fn router(keyd: Arc<dyn Keyd>, after_grant: fn()) -> Router {
    let state = HandoffState {
        keyd,
        jobs: Arc::new(Semaphore::new(1)),
        after_grant,
    };
    Router::new()
        // Another method gets the 404 of every other reserved path.
        .route(NONCE_PATH, get(nonce).fallback(not_found))
        .route(GRANT_PATH, post(grant).fallback(not_found))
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

async fn nonce(State(state): State<Arc<HandoffState>>) -> Response {
    let Ok(permit) = state.jobs.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let keyd = state.keyd.clone();
    let job = move || {
        let nonce: Result<[u8; NONCE_LEN], NoGrant> = keyd.handoff_nonce();
        drop(permit);
        nonce
    };
    match tokio::task::spawn_blocking(job).await {
        Ok(Ok(nonce)) => Json(NonceResponse {
            nonce: hex::encode(nonce),
        })
        .into_response(),
        Ok(Err(why)) => status(why).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn grant(State(state): State<Arc<HandoffState>>, body: Bytes) -> Response {
    let request = serde_json::from_slice::<GrantRequest>(&body)
        .ok()
        .and_then(|request| request.decode());
    let Some(request) = request else {
        return (StatusCode::BAD_REQUEST, "not a grant request").into_response();
    };
    let Ok(permit) = state.jobs.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let keyd = state.keyd.clone();
    let after_grant = state.after_grant;
    let runtime = tokio::runtime::Handle::current();
    // The job runs to its end even if the client goes away: it holds the permit until the key
    // holder answers, and it retires the front whenever the leaf is spent.
    let job = move || {
        let granted = keyd.grant(request);
        drop(permit);
        if matches!(granted, Ok(_) | Err(NoGrant::Spent)) {
            runtime.spawn(async move {
                tokio::time::sleep(AFTER_GRANT).await;
                after_grant();
            });
        }
        granted
    };
    match tokio::task::spawn_blocking(job).await {
        Ok(Ok(granted)) => Json(GrantResponse::encode(&granted)).into_response(),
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

    /// Stops after a grant, and stops in the tests that expect none.
    static STOPPED: AtomicUsize = AtomicUsize::new(0);
    static STRAY: AtomicUsize = AtomicUsize::new(0);

    fn stopped() {
        STOPPED.fetch_add(1, Ordering::SeqCst);
    }

    fn stray() {
        STRAY.fetch_add(1, Ordering::SeqCst);
    }

    struct Fake {
        answer: Mutex<Result<Granted, NoGrant>>,
        seen: Mutex<Vec<Grant>>,
    }

    impl Keyd for Fake {
        fn evidence(&self, _: &[u8; NONCE_LEN]) -> Result<Evidence, Unavailable> {
            Err(Unavailable)
        }

        fn handoff_nonce(&self) -> Result<[u8; NONCE_LEN], NoGrant> {
            self.answer.lock().unwrap().clone().map(|_| [0xab; 32])
        }

        fn grant(&self, request: Grant) -> Result<Granted, NoGrant> {
            self.seen.lock().unwrap().push(request);
            self.answer.lock().unwrap().clone()
        }
    }

    fn granted() -> Granted {
        Granted {
            record: b"{\"v\":1}".to_vec(),
            report: vec![1; 1184],
            vcek: vec![2; 10],
            sealed: vec![3; 200],
        }
    }

    fn fake(answer: Result<Granted, NoGrant>) -> Arc<Fake> {
        Arc::new(Fake {
            answer: Mutex::new(answer),
            seen: Mutex::new(Vec::new()),
        })
    }

    async fn call(
        keyd: Arc<Fake>,
        method: &str,
        path: &str,
        body: Vec<u8>,
    ) -> (StatusCode, Vec<u8>) {
        // Only a grant answer has all four fields, so only it may stop the front.
        let after: fn() = if keyd.answer.lock().unwrap().is_ok() && path == GRANT_PATH {
            stopped
        } else {
            stray
        };
        call_with(keyd, after, method, path, body).await
    }

    async fn call_with(
        keyd: Arc<Fake>,
        after: fn(),
        method: &str,
        path: &str,
        body: Vec<u8>,
    ) -> (StatusCode, Vec<u8>) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .body(Body::from(body))
            .unwrap();
        let response = router(keyd, after).oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, body.to_vec())
    }

    /// A key holder that answers a grant only when the test lets it.
    struct Slow {
        entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl Keyd for Slow {
        fn evidence(&self, _: &[u8; NONCE_LEN]) -> Result<Evidence, Unavailable> {
            Err(Unavailable)
        }

        fn grant(&self, _: Grant) -> Result<Granted, NoGrant> {
            self.entered
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .send(())
                .unwrap();
            self.release.lock().unwrap().recv().unwrap();
            Ok(granted())
        }
    }

    static DROPPED: AtomicUsize = AtomicUsize::new(0);
    static SPENT: AtomicUsize = AtomicUsize::new(0);

    #[tokio::test(flavor = "multi_thread")]
    async fn a_grant_retires_the_front_when_the_client_goes_away() {
        let (entered, has_entered) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        let keyd = Arc::new(Slow {
            entered: Mutex::new(Some(entered)),
            release: Mutex::new(released),
        });
        let json = serde_json::to_vec(&GrantRequest::encode(&request())).unwrap();
        let http = Request::builder()
            .method("POST")
            .uri(GRANT_PATH)
            .body(Body::from(json))
            .unwrap();
        let routes = router(keyd, || {
            DROPPED.fetch_add(1, Ordering::SeqCst);
        });
        let call = tokio::spawn(routes.oneshot(http));
        tokio::task::spawn_blocking(move || has_entered.recv().unwrap())
            .await
            .unwrap();
        // The connection ends while the key holder still works on the grant.
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        tokio::time::sleep(AFTER_GRANT * 3).await;
        assert_eq!(DROPPED.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_spent_leaf_without_a_grant_retires_the_front() {
        let json = serde_json::to_vec(&GrantRequest::encode(&request())).unwrap();
        let after: fn() = || {
            SPENT.fetch_add(1, Ordering::SeqCst);
        };
        let keyd = fake(Err(NoGrant::Spent));
        let (status, body) = call_with(keyd, after, "POST", GRANT_PATH, json).await;
        assert_eq!((status.as_u16(), body.len()), (500, 0));
        tokio::time::sleep(AFTER_GRANT * 3).await;
        assert_eq!(SPENT.load(Ordering::SeqCst), 1);
    }

    fn request() -> Grant {
        Grant {
            offer: b"{\"offer\":1}".to_vec(),
            report: vec![7; 1184],
            vcek: vec![8; 100],
            ..Grant::default()
        }
    }

    #[tokio::test]
    async fn the_nonce_route_passes_the_key_holders_answer() {
        let (status, body) = call(fake(Ok(granted())), "GET", NONCE_PATH, vec![]).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: NonceResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed.nonce, "ab".repeat(32));
        for (why, want) in [
            (NoGrant::Busy, 429),
            (NoGrant::Unsupported, 404),
            (NoGrant::Failed, 500),
            (NoGrant::Denied, 403),
        ] {
            let (status, body) = call(fake(Err(why)), "GET", NONCE_PATH, vec![]).await;
            assert_eq!((status.as_u16(), body.len()), (want, 0), "{why:?}");
        }
        let (status, _) = call(fake(Ok(granted())), "POST", NONCE_PATH, vec![]).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn the_grant_route_passes_the_request_and_stops_the_front_after_a_grant() {
        let keyd = fake(Ok(granted()));
        let upgrade = Grant {
            entry: b"{}".to_vec(),
            approval: vec![9; 96],
            sums: b"sums".to_vec(),
            bundle: b"bundle".to_vec(),
            measurements: b"m".to_vec(),
            ..request()
        };
        for sent in [request(), upgrade] {
            let body = serde_json::to_vec(&GrantRequest::encode(&sent)).unwrap();
            let (status, body) = call(keyd.clone(), "POST", GRANT_PATH, body).await;
            assert_eq!(status, StatusCode::OK);
            let parsed: GrantResponse = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed.decode().unwrap(), granted());
            assert_eq!(keyd.seen.lock().unwrap().last().unwrap(), &sent);
        }
        // The upgrade fields may be absent.
        let short = format!(
            r#"{{"offer":"{}","report":"{}","vcek":"{}"}}"#,
            URL_SAFE_NO_PAD.encode(b"{\"offer\":1}"),
            URL_SAFE_NO_PAD.encode([7; 1184]),
            URL_SAFE_NO_PAD.encode([8; 100])
        );
        let (status, _) = call(keyd.clone(), "POST", GRANT_PATH, short.into_bytes()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(keyd.seen.lock().unwrap().last().unwrap(), &request());
        assert_eq!(STOPPED.load(Ordering::SeqCst), 0);
        tokio::time::sleep(AFTER_GRANT * 2).await;
        assert_eq!(STOPPED.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn a_refusal_or_a_bad_request_is_no_grant_and_the_front_serves_on() {
        let body = serde_json::to_vec(&GrantRequest::encode(&request())).unwrap();
        for (why, want) in [
            (NoGrant::Denied, 403),
            (NoGrant::Busy, 429),
            (NoGrant::Unsupported, 404),
            (NoGrant::Failed, 500),
        ] {
            let (status, answer) = call(fake(Err(why)), "POST", GRANT_PATH, body.clone()).await;
            assert_eq!((status.as_u16(), answer.len()), (want, 0), "{why:?}");
        }
        let keyd = fake(Ok(granted()));
        let oversize = Grant {
            offer: vec![b'a'; triton_kbs_ipc::MAX_OFFER + 1],
            ..request()
        };
        let padded = serde_json::to_string(&GrantRequest::encode(&request()))
            .unwrap()
            .replace("\"offer\":\"", "\"offer\":\"=");
        for bad in [
            Vec::new(),
            b"{}".to_vec(),
            b"[]".to_vec(),
            br#"{"offer":"","report":"","vcek":"","x":""}"#.to_vec(),
            serde_json::to_vec(&GrantRequest::encode(&oversize)).unwrap(),
            padded.into_bytes(),
        ] {
            let (status, _) = call_with(keyd.clone(), stray, "POST", GRANT_PATH, bad).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        let (status, _) = call_with(
            keyd.clone(),
            stray,
            "POST",
            GRANT_PATH,
            vec![b' '; MAX_BODY + 1],
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        let (status, _) = call_with(keyd.clone(), stray, "GET", GRANT_PATH, vec![]).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(keyd.seen.lock().unwrap().is_empty());
        tokio::time::sleep(AFTER_GRANT * 2).await;
        assert_eq!(STRAY.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn the_largest_request_fits_the_body_limit() {
        let largest = Grant {
            offer: vec![0; triton_kbs_ipc::MAX_OFFER],
            report: vec![0; triton_kbs_ipc::MAX_REPORT],
            vcek: vec![0; triton_kbs_ipc::MAX_VCEK_DER],
            entry: vec![0; triton_kbs_ipc::MAX_ENTRY],
            approval: vec![0; triton_kbs_ipc::MAX_APPROVAL],
            sums: vec![0; triton_kbs_ipc::MAX_SUMS],
            bundle: vec![0; triton_kbs_ipc::MAX_BUNDLE],
            measurements: vec![0; triton_kbs_ipc::MAX_MEASUREMENTS],
        };
        assert!(largest.fits());
        let body = serde_json::to_vec(&GrantRequest::encode(&largest)).unwrap();
        assert!(body.len() <= MAX_BODY, "{}", body.len());
    }
}
