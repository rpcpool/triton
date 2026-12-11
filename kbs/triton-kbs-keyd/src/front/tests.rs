//! The key holder's answers: what it issues, what it refuses and how much it allows.

use std::sync::Arc;
use std::time::{Duration, Instant};

use p384::elliptic_curve::sec1::ToSec1Point as _;
use p384::pkcs8::EncodePublicKey as _;
use sha2::{Digest as _, Sha256};
use triton_attest::testing::{self, ReportFields};
use triton_attest::{Allowlist, Expectations, Revocations, verify_evidence, verify_leaf};
use triton_kbs_ipc::{
    Channel, DecodeError, MAX_FRAME, PUBLIC_KEY_LEN, Refusal, Request, Response, VERSION, kind,
};
use x509_cert::der::{DecodePem as _, Encode as _};

use super::*;
use crate::doubles::FakeReports;
use crate::keys::DerivedKeys;
use crate::ratls::{Issuer, ServerNames, random_key};
use crate::snp::{Evidence, ReportSource};

const RELEASE: &str = "kbs-v0.1.0";

fn context_with(reports: Arc<dyn ReportSource>, limits: Limits) -> Arc<Context> {
    let keys = DerivedKeys::derive(&[5; 32], 0);
    let names = ServerNames::parse("kbs-a.ontriton.io").unwrap();
    let issuer = Issuer::new(&keys, 0, &[0x11; 64], RELEASE, &names).unwrap();
    Arc::new(Context::new(
        issuer,
        reports,
        testing::roots(),
        b"{\"genesis\":true}".to_vec(),
        limits,
    ))
}

fn context() -> Arc<Context> {
    context_with(
        Arc::new(FakeReports::new(ReportFields::default())),
        Limits::default(),
    )
}

fn sec1(key: &p384::SecretKey) -> [u8; PUBLIC_KEY_LEN] {
    key.public_key()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .unwrap()
}

/// One request through the session, decoded. The channel must stay open.
fn ask(session: &mut Session, request: &Request, now: Instant) -> Response {
    let step = session.handle(&request.encode(9), now);
    assert_eq!(step.close, None);
    let (id, response) = Response::decode(&step.answer).unwrap();
    assert_eq!(id, 9);
    response
}

fn issue(session: &mut Session, key: &p384::SecretKey) -> Response {
    let request = Request::IssueLeaf {
        public_key: sec1(key),
    };
    ask(session, &request, Instant::now())
}

fn allowlist() -> Allowlist {
    let fields = ReportFields::default();
    let json = format!(
        r#"{{"version":1,"releases":[{{"release":"{RELEASE}","measurement":"{}","policy":"0x30000"}}]}}"#,
        hex::encode(fields.measurement)
    );
    Allowlist::from_json(json.as_bytes()).unwrap()
}

fn expect<'a>(allow: &'a Allowlist, none: &'a Revocations) -> Expectations<'a> {
    Expectations {
        min_tcb: testing::TCB,
        allowlist: allow,
        revocations: none,
        report_data: [0; 64],
        host_data: [0; 32],
        vmpl: 0,
    }
}

#[test]
fn the_leaf_and_its_report_bind_the_key_that_the_front_sent() {
    let mut session = Session::new(context());
    let key = random_key().unwrap();
    let Response::Leaf { leaf, ca, binding } = issue(&mut session, &key) else {
        panic!("no leaf");
    };
    let allow = allowlist();
    let none = Revocations::default();
    // The verifier that the CLI uses accepts the leaf: the report binds the binding doc, and
    // the binding doc names the leaf's key.
    let (verified, doc) = verify_leaf(&leaf, &expect(&allow, &none), &testing::roots()).unwrap();
    assert_eq!(verified.release, RELEASE);
    assert_eq!(doc.canonical_json().unwrap(), binding);
    let spki = key.public_key().to_public_key_der().unwrap();
    assert_eq!(
        doc.tls_spki_sha256,
        hex::encode(Sha256::digest(spki.as_bytes()))
    );
    // The certificate holds that key and no other, and the CA of the issuer signed it.
    let cert = x509_cert::Certificate::from_der(&leaf).unwrap();
    assert_eq!(
        cert.tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .unwrap(),
        spki.as_bytes()
    );
    assert_eq!(ca, session.context.issuer.ca_der());
    triton_attest::genesis::check_issued_by(&ca, &doc.ca_pub).unwrap();

    // Evidence for a nonce binds the nonce and the same binding doc.
    let nonce = [0x6e; 32];
    let Response::Evidence { report, vcek_pem } =
        ask(&mut session, &Request::Evidence { nonce }, Instant::now())
    else {
        panic!("no evidence");
    };
    let vcek = x509_cert::Certificate::from_pem(&vcek_pem)
        .unwrap()
        .to_der()
        .unwrap();
    let roots = testing::roots();
    verify_evidence(
        &report,
        &vcek,
        &binding,
        &nonce,
        &leaf,
        &expect(&allow, &none),
        &roots,
    )
    .unwrap();
    let other = [0x6f; 32];
    assert!(
        verify_evidence(
            &report,
            &vcek,
            &binding,
            &other,
            &leaf,
            &expect(&allow, &none),
            &roots
        )
        .is_err()
    );
}

#[test]
fn a_channel_gets_one_leaf_and_evidence_only_for_it() {
    let context = context();
    let (mut a, mut b) = (Session::new(context.clone()), Session::new(context));
    let nonce = [1; 32];
    let evidence = Request::Evidence { nonce };
    assert_eq!(
        ask(&mut a, &evidence, Instant::now()),
        Response::Refused(Refusal::NoLeaf)
    );
    let (key_a, key_b) = (random_key().unwrap(), random_key().unwrap());
    let Response::Leaf { leaf: leaf_a, .. } = issue(&mut a, &key_a) else {
        panic!("no leaf");
    };
    // No second leaf on the channel, for the same key or another.
    for key in [&key_a, &key_b] {
        assert_eq!(
            issue(&mut a, key),
            Response::Refused(Refusal::AlreadyIssued)
        );
    }
    // Another channel gets its own leaf, and its evidence does not verify for the first leaf.
    let Response::Leaf {
        binding: binding_b, ..
    } = issue(&mut b, &key_b)
    else {
        panic!("no leaf");
    };
    let Response::Evidence { report, vcek_pem } = ask(&mut b, &evidence, Instant::now()) else {
        panic!("no evidence");
    };
    let vcek = x509_cert::Certificate::from_pem(&vcek_pem)
        .unwrap()
        .to_der()
        .unwrap();
    let allow = allowlist();
    let none = Revocations::default();
    let err = verify_evidence(
        &report,
        &vcek,
        &binding_b,
        &nonce,
        &leaf_a,
        &expect(&allow, &none),
        &testing::roots(),
    )
    .unwrap_err();
    assert!(matches!(err, triton_attest::Error::Binding(_)), "{err}");
}

#[test]
fn only_a_point_on_the_curve_gets_a_leaf() {
    let good = sec1(&random_key().unwrap());
    let mut off_curve = good;
    off_curve[PUBLIC_KEY_LEN - 1] ^= 1;
    let mut compressed = good;
    compressed[0] = 2;
    let mut identity = [0u8; PUBLIC_KEY_LEN];
    // A P-256 point is no P-384 point, with any padding.
    let p256 = {
        use p256::elliptic_curve::sec1::ToSec1Point as _;
        let key = p256::SecretKey::from_slice(&[7; 32]).unwrap().public_key();
        key.to_sec1_point(false).as_bytes().to_vec()
    };
    let mut p256_front = [0u8; PUBLIC_KEY_LEN];
    p256_front[..65].copy_from_slice(&p256);
    let mut p256_coordinates = [0u8; PUBLIC_KEY_LEN];
    p256_coordinates[0] = 4;
    p256_coordinates[17..49].copy_from_slice(&p256[1..33]);
    p256_coordinates[65..].copy_from_slice(&p256[33..]);
    for public_key in [
        off_curve,
        compressed,
        identity,
        [0xff; PUBLIC_KEY_LEN],
        p256_front,
        p256_coordinates,
    ] {
        let mut session = Session::new(context());
        let request = Request::IssueLeaf { public_key };
        assert_eq!(
            ask(&mut session, &request, Instant::now()),
            Response::Refused(Refusal::BadKey)
        );
        // A refused key leaves the channel without a leaf.
        assert_eq!(
            ask(
                &mut session,
                &Request::Evidence { nonce: [0; 32] },
                Instant::now()
            ),
            Response::Refused(Refusal::NoLeaf)
        );
    }
    identity[0] = 4;
    let mut session = Session::new(context());
    let request = Request::IssueLeaf {
        public_key: identity,
    };
    assert_eq!(
        ask(&mut session, &request, Instant::now()),
        Response::Refused(Refusal::BadKey)
    );
}

#[test]
fn the_documents_are_the_stored_genesis_record() {
    let mut session = Session::new(context());
    assert_eq!(
        ask(&mut session, &Request::Documents, Instant::now()),
        Response::Documents {
            genesis: b"{\"genesis\":true}".to_vec()
        }
    );
}

#[test]
fn handoff_requests_without_a_sender_are_refused_and_other_frames_close_the_channel() {
    let mut session = Session::new(context());
    let grant = Request::Grant(Box::new(triton_kbs_ipc::Grant {
        offer: vec![0x41; 32],
        report: vec![0; triton_kbs_ipc::MAX_REPORT],
        vcek: vec![0x30; 16],
        ..Default::default()
    }));
    for request in [Request::HandoffNonce, grant] {
        assert_eq!(
            ask(&mut session, &request, Instant::now()),
            Response::Refused(Refusal::Unsupported)
        );
    }
    // A handoff frame outside its format closes the channel like any other.
    for body in [1usize, 32, 4096] {
        let mut frame = vec![VERSION, kind::HANDOFF_NONCE, 7, 0, 0, 0];
        frame.resize(6 + body, 0x41);
        let step = Session::new(context()).handle(&frame, Instant::now());
        assert_eq!(step.close, Some(DecodeError::Trailing));
    }
    let step = Session::new(context())
        .handle(&[VERSION, kind::GRANT, 7, 0, 0, 0, 1, 2, 3], Instant::now());
    assert!(step.close.is_some());
    let evidence = Request::Evidence { nonce: [0; 32] }.encode(3);
    let mut long = evidence.clone();
    long.push(0);
    let mut answer_kind = evidence.clone();
    answer_kind[1] = kind::LEAF;
    let mut version = evidence.clone();
    version[0] = 2;
    for (frame, why) in [
        (vec![], DecodeError::Truncated),
        (vec![VERSION], DecodeError::Truncated),
        (evidence[..20].to_vec(), DecodeError::Truncated),
        (long, DecodeError::Trailing),
        (answer_kind, DecodeError::UnknownKind(kind::LEAF)),
        (version, DecodeError::Version(2)),
        (vec![VERSION, 0, 3, 0, 0, 0], DecodeError::UnknownKind(0)),
        (vec![VERSION; MAX_FRAME + 1], DecodeError::Oversized),
    ] {
        let step = session.handle(&frame, Instant::now());
        assert_eq!(step.close, Some(why), "{}", frame.len());
        let (_, response) = Response::decode(&step.answer).unwrap();
        assert_eq!(response, Response::Refused(Refusal::Malformed));
    }
}

#[test]
fn evidence_is_bounded_by_a_burst_and_a_rate_across_channels() {
    let limits = Limits {
        evidence_burst: 3,
        evidence_per_second: 2,
    };
    let reports = Arc::new(FakeReports::new(ReportFields::default()));
    let context = context_with(reports, limits);
    let (mut a, mut b) = (Session::new(context.clone()), Session::new(context));
    issue(&mut a, &random_key().unwrap());
    issue(&mut b, &random_key().unwrap());
    let evidence = Request::Evidence { nonce: [2; 32] };
    let start = Instant::now();
    let served = |session: &mut Session, at: Duration| {
        matches!(
            ask(session, &evidence, start + at),
            Response::Evidence { .. }
        )
    };
    // The burst is one budget for both channels.
    assert!(served(&mut a, Duration::ZERO));
    assert!(served(&mut b, Duration::ZERO));
    assert!(served(&mut a, Duration::ZERO));
    for session in [&mut a, &mut b] {
        assert_eq!(
            ask(session, &evidence, start),
            Response::Refused(Refusal::Busy)
        );
    }
    // Two per second after that.
    assert!(!served(&mut a, Duration::from_millis(499)));
    assert!(served(&mut a, Duration::from_millis(500)));
    assert!(!served(&mut b, Duration::from_millis(999)));
    assert!(served(&mut b, Duration::from_millis(1000)));
    // A long pause refills no more than the burst.
    let later = Duration::from_secs(3600);
    assert_eq!((0..10).filter(|_| served(&mut a, later)).count(), 3);
}

#[test]
fn the_bucket_counts_fractions_and_never_exceeds_its_burst() {
    let start = Instant::now();
    let at = |ms: u64| start + Duration::from_millis(ms);
    let mut bucket = Bucket::new(2, 4, start);
    assert!(bucket.take(start) && bucket.take(start));
    assert!(!bucket.take(start));
    // Many early calls do not lose the time between them.
    for ms in 1..250 {
        assert!(!bucket.take(at(ms)), "{ms}");
    }
    assert!(bucket.take(at(250)));
    assert!(!bucket.take(at(251)));
    // A clock that steps back earns nothing and breaks nothing.
    assert!(!bucket.take(at(100)));
    assert!(bucket.take(at(500)));
    // No refill at all: the burst is all there is.
    let mut fixed = Bucket::new(2, 0, start);
    assert!(fixed.take(start) && fixed.take(at(10_000)));
    assert!(!fixed.take(at(1_000_000)));
    let mut empty = Bucket::new(0, 1000, start);
    assert!(!empty.take(at(1_000_000)));
}

/// A firmware that fails every report.
struct NoReports;

impl ReportSource for NoReports {
    fn report(&self, _: &[u8; 64]) -> crate::Result<Evidence> {
        Err(crate::Error::Firmware("no report".into()))
    }
}

#[test]
fn a_firmware_failure_is_a_refusal_and_no_leaf() {
    let mut session = Session::new(context_with(Arc::new(NoReports), Limits::default()));
    assert_eq!(
        issue(&mut session, &random_key().unwrap()),
        Response::Refused(Refusal::Failed)
    );
    assert_eq!(
        ask(
            &mut session,
            &Request::Evidence { nonce: [0; 32] },
            Instant::now()
        ),
        Response::Refused(Refusal::NoLeaf)
    );
}

fn pair() -> (Channel, Channel) {
    use std::os::fd::{FromRawFd as _, OwnedFd};
    let mut fds = [0; 2];
    let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
    // SAFETY: socketpair writes two descriptors into the live array.
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) },
        0
    );
    // SAFETY: both descriptors are new and owned here.
    let [a, b] = fds.map(|fd| Channel::new(unsafe { OwnedFd::from_raw_fd(fd) }));
    (a, b)
}

#[test]
fn the_served_channel_ends_at_the_first_frame_outside_the_protocol() {
    let (ours, theirs) = pair();
    let context = context();
    let server = std::thread::spawn(move || serve(&ours, context));
    let call = |frame: &[u8]| {
        theirs.send(frame).unwrap();
        Response::decode(&theirs.recv().unwrap().unwrap()).unwrap()
    };
    assert!(matches!(
        call(&Request::Documents.encode(1)),
        (1, Response::Documents { .. })
    ));
    assert_eq!(
        call(&Request::HandoffNonce.encode(2)),
        (2, Response::Refused(Refusal::Unsupported))
    );
    assert_eq!(
        call(&[VERSION, 0x7f, 3, 0, 0, 0]),
        (3, Response::Refused(Refusal::Malformed))
    );
    // The key holder closed its end: no further answer, and its thread is done.
    assert!(theirs.recv().unwrap().is_none());
    server.join().unwrap();
    assert!(theirs.send(&Request::Documents.encode(4)).is_err());
}

#[test]
fn the_served_channel_ends_when_the_front_goes_away() {
    let (ours, theirs) = pair();
    let server = std::thread::spawn(move || serve(&ours, context()));
    drop(theirs);
    server.join().unwrap();
}

/// The front gets exactly two more descriptors than any other service: its channel and the listener.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_linked_service_inherits_the_channel_and_the_listener_only() {
    use crate::supervise::Service;
    // Exits with the count of its open descriptors, after it checks that both arguments are
    // sockets. It uses shell builtins only: the service has no PATH.
    let script = "for fd in \"$@\"; do test -S /proc/$$/fd/$fd || exit 99; done; \
                  set -- /proc/$$/fd/*; exit $#";
    let argv = ["/bin/sh", "-c", script, "sh"];
    let plain = Service::unconfined(&argv);
    let base = plain.start().unwrap().wait().await.unwrap().code().unwrap();
    assert!(base < 90, "{base}");

    let link = Arc::new(Link::bind("127.0.0.1:0", context()).unwrap());
    assert_ne!(link.local_addr().unwrap().port(), 0);
    let linked = plain.linked(link);
    for _ in 0..3 {
        // Each start gets a new channel, and the old one leaves nothing behind.
        let code = linked
            .start()
            .unwrap()
            .wait()
            .await
            .unwrap()
            .code()
            .unwrap();
        assert_eq!(code, base + 2);
    }
}
