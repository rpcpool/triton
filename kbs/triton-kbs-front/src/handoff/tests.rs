//! The routes over a scripted key holder.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::body::Body;
use tower::ServiceExt as _;
use triton_kbs_ipc::{Phase, Status};

use super::*;
use crate::keyd::{Evidence, Unavailable};

/// Answers each step with `answer` and keeps the requests.
struct Fake<F> {
    answer: F,
    seen: Mutex<Vec<Request>>,
}

impl<F: Fn(&Request) -> Result<ipc::Response, NoGrant> + Send + Sync + 'static> Keyd for Fake<F> {
    fn evidence(&self, _: &[u8; ipc::NONCE_LEN]) -> Result<Evidence, Unavailable> {
        Err(Unavailable)
    }

    fn step(&self, request: Request) -> Result<ipc::Response, NoGrant> {
        let answer = (self.answer)(&request);
        self.seen.lock().unwrap().push(request);
        answer
    }
}

fn fake<F: Fn(&Request) -> Result<ipc::Response, NoGrant> + Send + Sync + 'static>(
    answer: F,
) -> Arc<Fake<F>> {
    Arc::new(Fake {
        answer,
        seen: Mutex::new(Vec::new()),
    })
}

async fn call(routes: Router, method: &str, uri: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
    let request = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::from(body))
        .unwrap();
    let response = routes.oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body = axum::body::to_bytes(response.into_body(), 1 << 24).await;
    (status, body.unwrap().to_vec())
}

fn stray() {
    panic!("only an acceptance ends the front");
}

fn json(value: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn an_offer() -> Offer {
    Offer {
        data: [1; ipc::DIGEST_LEN],
        key: [4; ipc::PUBLIC_KEY_LEN],
        report: vec![2; 1184],
        vcek: vec![3],
    }
}

fn a_grant() -> Granted {
    Granted {
        sealed: vec![4; 300],
        report: vec![2; 1184],
        vcek: vec![3],
    }
}

fn a_document() -> Document {
    Document {
        json: b"{}".to_vec(),
        signature: vec![5; ipc::MAX_SIGNATURE],
    }
}

fn grant_body(offer: &Offer, document: &Document) -> Vec<u8> {
    json(&GrantRequest::encode(
        &offer.data,
        &offer.key,
        &offer.report,
        &offer.vcek,
        &document.json,
        &document.signature,
    ))
}

fn accept_body(granted: &Granted, document: &Document) -> Vec<u8> {
    json(&AcceptRequest::encode(
        &granted.sealed,
        &granted.report,
        &granted.vcek,
        &document.json,
        &document.signature,
    ))
}

#[tokio::test]
async fn the_status_and_offer_routes_answer_in_json() {
    let keyd = fake(|request| {
        Ok(match request {
            Request::Status => ipc::Response::Status(Status {
                phase: Phase::Frozen,
                snapshot: [0x5a; 16],
                pieces: 3,
                bytes: 70_000,
            }),
            _ => ipc::Response::Offer(an_offer()),
        })
    });
    let (code, body) = call(sender(keyd.clone()), "GET", STATUS_PATH, vec![]).await;
    assert_eq!(code, 200);
    let want = StatusResponse {
        phase: "frozen".into(),
        snapshot: "5a".repeat(16),
        pieces: 3,
        bytes: 70_000,
    };
    assert_eq!(
        serde_json::from_slice::<StatusResponse>(&body).unwrap(),
        want
    );
    let (code, body) = call(receiver(keyd, stray), "GET", OFFER_PATH, vec![]).await;
    assert_eq!(code, 200);
    let offer: OfferResponse = serde_json::from_slice(&body).unwrap();
    let want = an_offer();
    assert_eq!(
        offer.decode().unwrap(),
        [
            want.data.to_vec(),
            want.key.to_vec(),
            want.report,
            want.vcek
        ]
    );
}

/// Each role has its own routes, and another method gets the 404 of an unknown path.
#[tokio::test]
async fn each_role_serves_its_own_steps_alone() {
    let paths = [
        STATUS_PATH,
        DATA_PATH,
        FREEZE_PATH,
        ABORT_PATH,
        GRANT_PATH,
        OFFER_PATH,
        ACCEPT_PATH,
    ];
    let served = async |routes: &dyn Fn() -> Router| {
        let mut served = Vec::new();
        for path in paths {
            for method in ["GET", "POST", "PUT", "DELETE"] {
                if call(routes(), method, path, vec![]).await.0 != 404 {
                    served.push((method, path));
                }
            }
        }
        served
    };
    let keyd = || fake(|_| Err(NoGrant::Denied));
    assert_eq!(
        served(&|| sender(keyd())).await,
        [
            ("GET", STATUS_PATH),
            ("GET", DATA_PATH),
            ("POST", FREEZE_PATH),
            ("POST", ABORT_PATH),
            ("POST", GRANT_PATH),
        ]
    );
    assert_eq!(
        served(&|| receiver(keyd(), stray)).await,
        [
            ("GET", STATUS_PATH),
            ("POST", DATA_PATH),
            ("GET", OFFER_PATH),
            ("POST", ACCEPT_PATH),
        ]
    );
}

/// A key holder whose stream has `full` whole pieces and then `tail` bytes.
fn stream(full: u64, tail: usize) -> impl Fn(&Request) -> Result<ipc::Response, NoGrant> {
    move |request| match request {
        Request::ReadPiece { index, .. } if *index < full => {
            Ok(ipc::Response::Piece(vec![*index as u8; MAX_PIECE]))
        }
        Request::ReadPiece { index, .. } if *index == full && tail > 0 => {
            Ok(ipc::Response::Piece(vec![0xff; tail]))
        }
        Request::WritePiece { .. } => Ok(ipc::Response::Done),
        _ => Err(NoGrant::Denied),
    }
}

#[tokio::test]
async fn the_data_routes_move_whole_pieces_in_bounded_calls() {
    let uri = |from: u64| format!("{DATA_PATH}?snapshot={}&from={from}", "5a".repeat(16));
    let most = MAX_PIECES as u64;
    // (whole pieces, last bytes, from, bytes in the answer)
    for (full, tail, from, want) in [
        (0, 40, 0, 40),
        (2, 40, 0, 2 * MAX_PIECE + 40),
        (2, 40, 2, 40),
        (2, 0, 0, 2 * MAX_PIECE),
        (most + 5, 40, 0, MAX_PIECES * MAX_PIECE),
        (most + 5, 40, most, 5 * MAX_PIECE + 40),
    ] {
        let read = fake(stream(full, tail));
        let (code, body) = call(sender(read), "GET", &uri(from), vec![]).await;
        assert_eq!((code, body.len()), (200, want), "{full} {tail} {from}");
        let write = fake(stream(full, tail));
        let routes = receiver(write.clone(), stray);
        assert_eq!(call(routes, "POST", &uri(from), body.clone()).await.0, 204);
        let mut again = Vec::new();
        for (index, request) in (from..).zip(write.seen.lock().unwrap().iter()) {
            let Request::WritePiece {
                snapshot,
                index: at,
                piece,
            } = request
            else {
                panic!("{request:?}");
            };
            assert_eq!((*snapshot, *at), ([0x5a; 16], index));
            again.extend_from_slice(piece);
        }
        assert_eq!(again, body);
    }
    // Past the end, a call over the limit, and a call the key holder stops in the middle.
    let past = sender(fake(stream(2, 40)));
    assert_eq!(call(past, "GET", &uri(3), vec![]).await.0, 403);
    let over = vec![0; MAX_PIECES * MAX_PIECE + 1];
    let routes = receiver(fake(stream(0, 0)), stray);
    assert_eq!(call(routes, "POST", &uri(0), over).await.0, 413);
    let stops = fake(|request| match request {
        Request::WritePiece { index: 0, .. } => Ok(ipc::Response::Done),
        _ => Err(NoGrant::Failed),
    });
    let routes = receiver(stops.clone(), stray);
    let body = vec![0; 3 * MAX_PIECE];
    assert_eq!(call(routes, "POST", &uri(0), body).await.0, 500);
    assert_eq!(stops.seen.lock().unwrap().len(), 2);
    for bad in [
        "",
        "?from=0",
        "?snapshot=5a&from=0",
        "?snapshot=5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a&from=",
        "?snapshot=5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a&from=+1",
        "?snapshot=5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a&from=99999999999999999999",
    ] {
        let routes = sender(fake(stream(2, 40)));
        let uri = format!("{DATA_PATH}{bad}");
        assert_eq!(call(routes, "GET", &uri, vec![]).await.0, 400, "{bad}");
    }
}

/// The grant and the acceptance pass their fields. Only an acceptance stops the front, after its
/// answer. A refusal has its status and an empty body, and stops nothing.
#[tokio::test]
async fn the_last_steps_pass_their_fields() {
    static STOPPED: AtomicUsize = AtomicUsize::new(0);
    let stopped: fn() = || {
        STOPPED.fetch_add(1, Ordering::SeqCst);
    };
    let answers = |request: &Request| {
        Ok(match request {
            Request::Grant(_) => ipc::Response::Granted(a_grant()),
            _ => ipc::Response::Done,
        })
    };
    let steps = [
        (
            GRANT_PATH,
            grant_body(&an_offer(), &a_document()),
            Request::Grant(Box::new((an_offer(), a_document()))),
        ),
        (
            ACCEPT_PATH,
            accept_body(&a_grant(), &a_document()),
            Request::Accept(Box::new((a_grant(), a_document()))),
        ),
    ];
    for (path, body, want) in steps {
        let routes = |keyd: Arc<dyn Keyd>, after| match path {
            ACCEPT_PATH => receiver(keyd, after),
            _ => sender(keyd),
        };
        let keyd = fake(answers);
        let (code, reply) = call(routes(keyd.clone(), stopped), "POST", path, body.clone()).await;
        if path == GRANT_PATH {
            let granted: GrantResponse = serde_json::from_slice(&reply).unwrap();
            let want = a_grant();
            assert_eq!(
                granted.decode().unwrap(),
                [want.sealed, want.report, want.vcek]
            );
            assert_eq!(code, 200);
        } else {
            assert_eq!((code, reply.len()), (204, 0));
        }
        assert_eq!(*keyd.seen.lock().unwrap(), [want]);
        tokio::time::sleep(AFTER_ACCEPT + Duration::from_millis(300)).await;
        let count = usize::from(path == ACCEPT_PATH);
        assert_eq!(STOPPED.load(Ordering::SeqCst), count, "{path}");

        for (why, want) in [
            (NoGrant::Denied, 403),
            (NoGrant::Busy, 429),
            (NoGrant::Unsupported, 404),
            (NoGrant::Failed, 500),
        ] {
            let refuses = fake(move |_| Err(why));
            let (code, reply) = call(routes(refuses, stray), "POST", path, body.clone()).await;
            assert_eq!((code, reply.len()), (want, 0), "{path} {why:?}");
        }
        // An unknown field, a field that is no base64url, an empty body, and one over the limit.
        let text = String::from_utf8(body).unwrap();
        let more = text.replacen('{', r#"{"x":"","#, 1);
        let padded = text.replacen(r#"":""#, r#"":"="#, 1);
        let long = " ".repeat(MAX_BODY + 1);
        for (bad, want) in [
            (more, 400),
            (padded, 400),
            (String::new(), 400),
            (long, 413),
        ] {
            let keyd = fake(answers);
            let routes = routes(keyd.clone(), stray);
            assert_eq!(call(routes, "POST", path, bad.into()).await.0, want);
            assert!(keyd.seen.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn a_field_over_its_bound_never_reaches_the_key_holder() {
    let offer = Offer {
        vcek: vec![0; ipc::MAX_VCEK_DER + 1],
        ..an_offer()
    };
    let granted = Granted {
        sealed: vec![0; ipc::MAX_SEALED + 1],
        ..a_grant()
    };
    let keyd = fake(|_| Ok(ipc::Response::Done));
    let grant = grant_body(&offer, &a_document());
    let accept = accept_body(&granted, &a_document());
    let sender = sender(keyd.clone());
    assert_eq!(call(sender, "POST", GRANT_PATH, grant).await.0, 400);
    let receiver = receiver(keyd.clone(), stray);
    assert_eq!(call(receiver, "POST", ACCEPT_PATH, accept).await.0, 400);
    assert!(keyd.seen.lock().unwrap().is_empty());
}

/// The key holder finishes an acceptance whose client went away, and the front still stops. A
/// second step gets 429 in the meantime.
#[tokio::test(flavor = "multi_thread")]
async fn an_acceptance_ends_the_front_when_the_client_goes_away() {
    static DROPPED: AtomicUsize = AtomicUsize::new(0);
    let (entered, has_entered) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (entered, released) = (Mutex::new(entered), Mutex::new(released));
    let keyd = fake(move |_| {
        entered.lock().unwrap().send(()).unwrap();
        released.lock().unwrap().recv().unwrap();
        Ok(ipc::Response::Done)
    });
    let routes = receiver(keyd, || {
        DROPPED.fetch_add(1, Ordering::SeqCst);
    });
    let body = accept_body(&a_grant(), &a_document());
    let first = tokio::spawn(call(routes.clone(), "POST", ACCEPT_PATH, body));
    let wait = tokio::task::spawn_blocking(move || has_entered.recv().unwrap());
    wait.await.unwrap();
    assert_eq!(call(routes, "GET", STATUS_PATH, vec![]).await.0, 429);
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    release.send(()).unwrap();
    tokio::time::sleep(AFTER_ACCEPT * 3).await;
    assert_eq!(DROPPED.load(Ordering::SeqCst), 1);
}
