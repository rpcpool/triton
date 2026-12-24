//! The routes over a scripted key holder.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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
    panic!("this step does not end the leaf");
}

fn json(value: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

#[tokio::test]
async fn the_status_nonce_and_offer_routes_answer_in_json() {
    let keyd = fake(|request| {
        Ok(match request {
            Request::Status => ipc::Response::Status(Status {
                phase: Phase::Frozen,
                snapshot: [0x5a; 16],
                pieces: 3,
                bytes: 70_000,
                record: b"{}".to_vec(),
                series: "a".into(),
            }),
            Request::HandoffNonce => ipc::Response::HandoffNonce { nonce: [0xab; 32] },
            _ => ipc::Response::Offer {
                offer: vec![1],
                report: vec![2; 1184],
                vcek: vec![3],
            },
        })
    });
    let (code, body) = call(sender(keyd.clone(), stray), "GET", STATUS_PATH, vec![]).await;
    assert_eq!(code, 200);
    let want = StatusResponse {
        phase: "frozen".into(),
        snapshot: "5a".repeat(16),
        pieces: 3,
        bytes: 70_000,
        record: b64(b"{}"),
        series: "a".into(),
    };
    assert_eq!(
        serde_json::from_slice::<StatusResponse>(&body).unwrap(),
        want
    );
    let (code, body) = call(sender(keyd.clone(), stray), "GET", NONCE_PATH, vec![]).await;
    assert_eq!(code, 200);
    let nonce: NonceResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(nonce.nonce, "ab".repeat(32));

    keyd.seen.lock().unwrap().clear();
    let (id, nonce) = ("1d".repeat(16), "4e".repeat(32));
    let uri = format!("{OFFER_PATH}?genesis_id={id}&nonce={nonce}");
    let (code, body) = call(receiver(keyd.clone(), stray), "GET", &uri, vec![]).await;
    assert_eq!(code, 200);
    let offer: OfferResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(offer.decode().unwrap(), [vec![1], vec![2; 1184], vec![3]]);
    let want = Request::Offer {
        genesis_id: [0x1d; 16],
        nonce: [0x4e; 32],
    };
    assert_eq!(*keyd.seen.lock().unwrap(), [want]);
    for bad in [
        OFFER_PATH.to_owned(),
        format!("{OFFER_PATH}?nonce={nonce}"),
        format!("{OFFER_PATH}?genesis_id={id}&nonce={}", "4e".repeat(31)),
        format!("{OFFER_PATH}?genesis_id={}&nonce={nonce}", "1D".repeat(16)),
        format!("{uri}&x=1"),
    ] {
        let (code, _) = call(receiver(keyd.clone(), stray), "GET", &bad, vec![]).await;
        assert_eq!(code, 400, "{bad}");
    }
    assert_eq!(keyd.seen.lock().unwrap().len(), 1);
}

/// Each role has its own routes, and another method gets the 404 of an unknown path.
#[tokio::test]
async fn each_role_serves_its_own_steps_alone() {
    let paths = [
        STATUS_PATH,
        DATA_PATH,
        NONCE_PATH,
        FREEZE_PATH,
        ABORT_PATH,
        GRANT_PATH,
        SETTLE_PATH,
        VOID_PATH,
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
        served(&|| sender(keyd(), stray)).await,
        [
            ("GET", STATUS_PATH),
            ("GET", DATA_PATH),
            ("GET", NONCE_PATH),
            ("POST", FREEZE_PATH),
            ("POST", ABORT_PATH),
            ("POST", GRANT_PATH),
            ("POST", SETTLE_PATH),
            ("POST", VOID_PATH),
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
        let (code, body) = call(sender(read, stray), "GET", &uri(from), vec![]).await;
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
    let past = sender(fake(stream(2, 40)), stray);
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
        let routes = sender(fake(stream(2, 40)), stray);
        let uri = format!("{DATA_PATH}{bad}");
        assert_eq!(call(routes, "GET", &uri, vec![]).await.0, 400, "{bad}");
    }
}

/// The steps that end the leaf stop the front after the answer. A refusal has its status and an
/// empty body, and stops nothing.
#[tokio::test]
async fn the_last_steps_pass_their_fields_and_stop_the_front() {
    static STOPPED: AtomicUsize = AtomicUsize::new(0);
    let stopped: fn() = || {
        STOPPED.fetch_add(1, Ordering::SeqCst);
    };
    let grant = Grant {
        offer: vec![1],
        report: vec![2; 1184],
        vcek: vec![3],
        entry: vec![4],
        approval: vec![5; 96],
    };
    let accept = Accept {
        record: vec![1],
        report: vec![2; 1184],
        vcek: vec![3],
        sealed: vec![4; 300],
        entry: vec![5],
        approval: vec![6; 96],
    };
    let steps = [
        (
            GRANT_PATH,
            json(&GrantRequest::encode(
                &grant.offer,
                &grant.report,
                &grant.vcek,
                &grant.entry,
                &grant.approval,
            )),
            Request::Grant(Box::new(grant)),
        ),
        (
            ACCEPT_PATH,
            json(&AcceptRequest::encode(
                &accept.record,
                &accept.report,
                &accept.vcek,
                &accept.sealed,
                &accept.entry,
                &accept.approval,
            )),
            Request::Accept(Box::new(accept)),
        ),
        (
            SETTLE_PATH,
            json(&SettleRequest::encode(&[1; 1184], &[2])),
            Request::Settle {
                report: vec![1; 1184],
                vcek: vec![2],
            },
        ),
        (
            VOID_PATH,
            json(&VoidRequest::encode(b"{}", &[2; 96])),
            Request::Void {
                statement: b"{}".to_vec(),
                signature: vec![2; 96],
            },
        ),
    ];
    // A key holder that is frozen until a step, and then in `phase`.
    let ends_at = |phase: Phase| {
        let stepped = AtomicBool::new(false);
        move |request: &Request| {
            Ok(match request {
                Request::Status => ipc::Response::Status(Status {
                    phase: match stepped.load(Ordering::SeqCst) {
                        true => phase,
                        false => Phase::Frozen,
                    },
                    ..Status::default()
                }),
                Request::Grant(_) => {
                    stepped.store(true, Ordering::SeqCst);
                    ipc::Response::Grant {
                        record: vec![7],
                        report: vec![8],
                        vcek: vec![9],
                        sealed: vec![10],
                    }
                }
                _ => {
                    stepped.store(true, Ordering::SeqCst);
                    ipc::Response::Done
                }
            })
        }
    };
    for (count, (path, body, want)) in steps.into_iter().enumerate() {
        let routes = |keyd: Arc<dyn Keyd>, after| match path {
            ACCEPT_PATH => receiver(keyd, after),
            _ => sender(keyd, after),
        };
        let keyd = fake(ends_at(Phase::Granted));
        let (code, reply) = call(routes(keyd.clone(), stopped), "POST", path, body.clone()).await;
        if path == GRANT_PATH {
            let grant: GrantResponse = serde_json::from_slice(&reply).unwrap();
            assert_eq!(grant.decode().unwrap(), [[7], [8], [9], [10]]);
            assert_eq!(code, 200);
        } else {
            assert_eq!((code, reply.len()), (204, 0), "{path}");
        }
        assert_eq!(
            *keyd.seen.lock().unwrap(),
            [Request::Status, want, Request::Status]
        );
        tokio::time::sleep(AFTER_LAST + Duration::from_millis(300)).await;
        assert_eq!(STOPPED.load(Ordering::SeqCst), count + 1, "{path}");
        // A repeated step changes nothing, so the front serves on.
        let keyd = fake(ends_at(Phase::Frozen));
        let (code, _) = call(routes(keyd, stopped), "POST", path, body.clone()).await;
        assert!(code == 200 || code == 204);
        tokio::time::sleep(AFTER_LAST + Duration::from_millis(300)).await;
        assert_eq!(STOPPED.load(Ordering::SeqCst), count + 1, "{path}");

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
        for bad in [more, padded, String::new()] {
            let keyd = fake(ends_at(Phase::Granted));
            let routes = routes(keyd.clone(), stray);
            assert_eq!(
                call(routes, "POST", path, bad.clone().into()).await.0,
                400,
                "{bad}"
            );
            assert!(keyd.seen.lock().unwrap().is_empty());
        }
        let long = vec![b' '; MAX_BODY + 1];
        assert_eq!(
            call(
                routes(fake(ends_at(Phase::Granted)), stray),
                "POST",
                path,
                long
            )
            .await
            .0,
            413
        );
    }
}

#[tokio::test]
async fn a_field_over_its_bound_never_reaches_the_key_holder() {
    let over = |max: usize| vec![0; max + 1];
    for (path, body) in [
        (
            GRANT_PATH,
            json(&GrantRequest::encode(
                &over(ipc::MAX_OFFER),
                b"",
                b"",
                b"",
                b"",
            )),
        ),
        (
            SETTLE_PATH,
            json(&SettleRequest::encode(&over(ipc::MAX_REPORT), b"")),
        ),
        (
            VOID_PATH,
            json(&VoidRequest::encode(b"{}", &over(ipc::MAX_APPROVAL))),
        ),
    ] {
        let keyd = fake(|_| Ok(ipc::Response::Done));
        let routes = sender(keyd.clone(), stray);
        assert_eq!(call(routes, "POST", path, body).await.0, 400, "{path}");
        assert!(keyd.seen.lock().unwrap().is_empty());
    }
    let sealed = over(ipc::MAX_SEALED);
    let body = json(&AcceptRequest::encode(b"{}", b"", b"", &sealed, b"", b""));
    let keyd = fake(|_| Ok(ipc::Response::Done));
    assert_eq!(
        call(receiver(keyd, stray), "POST", ACCEPT_PATH, body)
            .await
            .0,
        400
    );
}

/// The key holder finishes a step whose client went away, and the front still stops. A second
/// step gets 429 in the meantime.
#[tokio::test(flavor = "multi_thread")]
async fn a_step_ends_the_front_when_the_client_goes_away() {
    static DROPPED: AtomicUsize = AtomicUsize::new(0);
    let (entered, has_entered) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (entered, released) = (Mutex::new(entered), Mutex::new(released));
    let keyd = fake(move |request| {
        // A phase that the front cannot learn counts as a new one.
        if *request == Request::Status {
            return Err(NoGrant::Failed);
        }
        entered.lock().unwrap().send(()).unwrap();
        released.lock().unwrap().recv().unwrap();
        Ok(ipc::Response::Done)
    });
    let routes = sender(keyd, || {
        DROPPED.fetch_add(1, Ordering::SeqCst);
    });
    let body = json(&SettleRequest::encode(&[1], &[2]));
    let first = tokio::spawn(call(routes.clone(), "POST", SETTLE_PATH, body));
    let wait = tokio::task::spawn_blocking(move || has_entered.recv().unwrap());
    wait.await.unwrap();
    assert_eq!(call(routes, "POST", ABORT_PATH, vec![]).await.0, 429);
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    release.send(()).unwrap();
    tokio::time::sleep(AFTER_LAST * 3).await;
    assert_eq!(DROPPED.load(Ordering::SeqCst), 1);
}
