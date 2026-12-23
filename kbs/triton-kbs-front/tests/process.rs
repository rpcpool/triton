//! Starts the built `triton-kbs-front` as the key holder does: a new channel and the bound
//! listeners as its last arguments. A client then verifies what it serves as the CLI does.
#![cfg(target_os = "linux")]

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{Child, Command};
use tokio_rustls::TlsConnector;
use triton_attest::testing::{self, ReportFields};
use triton_attest::{Allowlist, Expectations, GenesisRecord};
use triton_kbs_front::evidence::{self, EvidenceResponse};
use triton_kbs_front::{genesis, tls};
use triton_kbs_keyd::front::{Context, Limits, Link};
use triton_kbs_keyd::keys::DerivedKeys;
use triton_kbs_keyd::ratls::{Issuer, ServerNames};
use triton_kbs_keyd::snp::{Evidence, ReportSource};
use x509_cert::der::{DecodePem as _, Encode as _};

const FRONT: &str = env!("CARGO_BIN_EXE_triton-kbs-front");
const RELEASE: &str = "kbs-v0.1.0";
const TMK: [u8; 32] = [0x33; 32];

/// Reports signed by the test VCEK.
struct Reports;

impl ReportSource for Reports {
    fn report(&self, report_data: &[u8; 64]) -> triton_kbs_keyd::Result<Evidence> {
        let fields = ReportFields {
            report_data: *report_data,
            ..ReportFields::default()
        };
        Ok(Evidence {
            report: testing::signed_report(&fields),
            vcek: testing::VCEK_DER.to_vec(),
        })
    }
}

fn tempdir() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("triton-kbs-front-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    dir
}

/// The key holder's side: a genesis record on disk, the issuer and the bound listeners.
fn key_holder() -> (Arc<Link>, GenesisRecord, Vec<u8>) {
    let dir = tempdir();
    let roots = testing::roots();
    triton_kbs_keyd::boot::write_genesis_record(&dir, &TMK, RELEASE, "a", &Reports, &roots)
        .unwrap();
    let record = triton_kbs_keyd::boot::load_genesis_record(&dir, &TMK).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let keys = DerivedKeys::derive(&TMK, 0);
    let names = ServerNames::parse("kbs-a.ontriton.io").unwrap();
    let issuer = Issuer::new(&keys, 0, &record.hash().unwrap(), RELEASE, &names).unwrap();
    let ca = issuer.ca_der().to_vec();
    let context = Context::new(
        issuer,
        Arc::new(Reports),
        roots,
        record.to_json().unwrap(),
        Limits::default(),
    );
    let link = Link::bind("127.0.0.1:0", "127.0.0.1:0", Arc::new(context)).unwrap();
    (Arc::new(link), record, ca)
}

/// Starts the front with an empty environment, as the supervisor does.
fn start(link: &Link) -> Child {
    let mut command = Command::new(FRONT);
    command.env_clear().stdin(Stdio::null()).kill_on_drop(true);
    let attached = link.attach(&mut command).unwrap();
    let child = command.spawn().unwrap();
    attached.serve().unwrap();
    child
}

/// One GET over TLS, checked against the KBS CA. Returns the leaf, the status and the body.
async fn get(port: u16, ca: &[u8], path: &str) -> std::io::Result<(Vec<u8>, u16, String)> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca.to_vec())).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    let name = ServerName::try_from("kbs-a.ontriton.io").unwrap();
    let mut stream = TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await?;
    let leaf = stream.get_ref().1.peer_certificates().unwrap()[0].to_vec();
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: kbs-a.ontriton.io\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw).await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head.split_whitespace().nth(1).and_then(|s| s.parse().ok());
    Ok((leaf, status.unwrap_or(0), body.to_owned()))
}

/// Verifies the served genesis record, the leaf and fresh evidence as `triton kbs verify` does.
async fn verify(port: u16, ca: &[u8], record: &GenesisRecord) -> Vec<u8> {
    let fields = ReportFields::default();
    let allow = Allowlist::from_json(
        format!(
            r#"{{"version":1,"releases":[{{"release":"{RELEASE}","measurement":"{}","policy":"0x30000"}}]}}"#,
            hex::encode(fields.measurement)
        )
        .as_bytes(),
    )
    .unwrap();
    let expect = Expectations {
        min_tcb: testing::TCB,
        allowlist: &allow,
        report_data: [0; 64],
        host_data: [0; 32],
        vmpl: 0,
    };
    let roots = testing::roots();

    // The new process may still be starting: the connection waits in the listener's queue.
    let (leaf, status, body) =
        tokio::time::timeout(Duration::from_secs(30), get(port, ca, genesis::PATH))
            .await
            .expect("the front answers")
            .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body.as_bytes(), record.to_json().unwrap());
    let served = GenesisRecord::from_json(body.as_bytes()).unwrap();
    served.verify(&expect, &roots).unwrap();
    triton_attest::verify_leaf_for_genesis(&leaf, &served.doc, &expect, &roots).unwrap();

    let nonce = [0x4e; 32];
    let path = format!("{}?nonce={}", evidence::PATH, hex::encode(nonce));
    let (same, status, body) = get(port, ca, &path).await.unwrap();
    assert_eq!((status, &same), (200, &leaf));
    let answer: EvidenceResponse = serde_json::from_str(&body).unwrap();
    let report = base64::engine::general_purpose::STANDARD
        .decode(&answer.report)
        .unwrap();
    let vcek = x509_cert::Certificate::from_pem(answer.vcek_pem.as_bytes())
        .unwrap()
        .to_der()
        .unwrap();
    let binding = answer.binding.as_bytes();
    triton_attest::verify_evidence(&report, &vcek, binding, &nonce, &leaf, &expect, &roots)
        .unwrap();

    // The reserved paths and Trustee's admin paths end at the front.
    for path in [
        "/.well-known/triton-kbs/handoff/grant",
        "/.well-known/triton-kbs/handoff/nonce",
        "/.well-known/triton-kbs/handoff/offer",
        "/.well-known/triton-kbs/handoff/accept",
        "/kbs/v0/resource-policy",
    ] {
        assert_eq!(get(port, ca, path).await.unwrap().1, 404, "{path}");
    }
    // Generation 0 serves the chain with no record.
    let (_, status, chain) = get(port, ca, "/.well-known/triton-kbs/chain")
        .await
        .unwrap();
    let chain: serde_json::Value = serde_json::from_str(&chain).unwrap();
    assert_eq!(status, 200);
    assert_eq!(chain["records"], serde_json::json!([]));
    assert_eq!(chain["genesis"].as_str().unwrap().len(), 128);
    leaf
}

#[tokio::test]
async fn the_front_process_serves_and_a_new_process_gets_a_new_leaf() {
    let (link, record, ca) = key_holder();
    let [port, handoff] = link.local_addrs().unwrap()[..] else {
        panic!("not a public and a handoff listener")
    };
    let (port, handoff) = (port.port(), handoff.port());

    let mut first = start(&link);
    let old = verify(port, &ca, &record).await;
    // The handoff listener presents the same leaf and has none of the public routes.
    let evidence = format!("{}?nonce={}", evidence::PATH, "4e".repeat(32));
    for path in [genesis::PATH, "/.well-known/triton-kbs/chain", &evidence] {
        let (leaf, status, _) = get(handoff, &ca, path).await.unwrap();
        assert_eq!((status, &leaf), (404, &old), "{path}");
    }
    first.kill().await.unwrap();
    // No front runs now. The key holder still holds the listeners, so the ports stay taken.
    for port in [port, handoff] {
        assert!(std::net::TcpListener::bind(("127.0.0.1", port)).is_err());
    }

    let mut second = start(&link);
    let new = verify(port, &ca, &record).await;
    assert_ne!(old, new);
    second.kill().await.unwrap();
}

#[tokio::test]
async fn the_front_process_stops_without_its_descriptors() {
    let run = |args: &[&str]| {
        let mut command = Command::new(FRONT);
        command.args(args).env_clear().stdin(Stdio::null());
        command.stderr(Stdio::piped()).stdout(Stdio::null());
        async move { command.output().await.unwrap() }
    };
    // No arguments, standard streams, a descriptor that is not open, and text.
    for args in [
        &[][..],
        &["0", "1"],
        &["3", "4"],
        &["3", "4", "5"],
        &["x", "y"],
        &["900", "901", "902"],
    ] {
        let out = run(args).await;
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.starts_with("triton-kbs-front: stopped: "),
            "{stderr}"
        );
    }

    // A front whose channel the key holder closes gets no leaf and stops by itself.
    let (link, _, _) = key_holder();
    let mut command = Command::new(FRONT);
    command.env_clear().stdin(Stdio::null());
    command.stderr(Stdio::piped()).stdout(Stdio::null());
    let attached = link.attach(&mut command).unwrap();
    let child = command.spawn().unwrap();
    drop(attached);
    let out = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .expect("the front stops")
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.starts_with("triton-kbs-front: stopped: "),
        "{stderr}"
    );
}
