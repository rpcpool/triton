//! `triton kbs verify`: fetches the genesis doc and a fresh evidence answer over TLS. It checks the
//! doc against the pin of the signed trust document, and the live VM against the approved releases.
//! `triton machine` runs the same checks before it trusts the KBS. Crypto checks come from `triton-attest`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context as _, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use triton_attest::genesis::{MAX_DOC_LEN, check_issued_by};
use triton_attest::trust::{Release, Signed};
use triton_attest::{
    Allowlist, BindingDoc, Cpu, Expectations, GenesisDoc, Product, Roots, Tcb, Verified,
    check_server_name, verify_evidence, verify_leaf_for_genesis, verify_with_roots,
};
use x509_cert::Certificate;
use x509_cert::der::{Decode as _, DecodePem as _, Encode as _, EncodePem as _, pem::LineEnding};

use super::{http, release};

/// The path where the KBS serves its genesis doc.
pub const GENESIS_PATH: &str = "/.well-known/triton-kbs/genesis";
/// The path where the KBS answers a nonce with a fresh report.
pub const EVIDENCE_PATH: &str = "/.well-known/triton-kbs/evidence";
const MAX_EVIDENCE_LEN: usize = 64 * 1024;
pub(super) const TIMEOUT: Duration = Duration::from_secs(30);

/// How to reach and trust the KBS. `triton kbs verify` and `triton machine` share these flags.
#[derive(clap::Args, Debug, Clone)]
pub struct TrustArgs {
    /// KBS series label, such as a. The KBS of a series is at https://kbs-<series>.ontriton.io.
    /// Without it: `kbs_series` in the config file, then the label that the trust document at
    /// https://kbs.ontriton.io/.well-known/triton-kbs/v1.json names. The label only selects a
    /// host. The genesis pin in the signed trust document decides the trust.
    #[arg(
        long = "kbs-series",
        visible_alias = "series",
        env = "TRITON_KBS_SERIES",
        verbatim_doc_comment
    )]
    pub series: Option<String>,
    /// KBS base URL instead of the URL of the series. It must be https://, and its host must
    /// be the host of the series in the pinned genesis doc.
    #[arg(
        long = "kbs-url",
        visible_alias = "url",
        env = "TRITON_KBS_URL",
        hide = true,
        verbatim_doc_comment
    )]
    pub url: Option<String>,
    /// Folder of KBS release assets, one subfolder per tag [default: ~/.cache/triton/kbs-releases].
    /// `triton kbs fetch-release` saves each release's measurements.json, SHA256SUMS and
    /// SHA256SUMS.sigstore.json there. Every run checks the cosign signature of this repository's
    /// release workflow on SHA256SUMS and the measurements.json hash in it. A missing release is fetched.
    #[arg(
        long,
        env = "TRITON_KBS_MEASUREMENTS",
        value_name = "DIR",
        hide = true,
        verbatim_doc_comment
    )]
    pub measurements: Option<PathBuf>,
}

#[derive(clap::Args)]
pub struct Args {
    #[command(flatten)]
    trust: TrustArgs,
    /// Print JSON instead of text.
    #[arg(long)]
    json: bool,
    /// Report each completed verification stage and where verification fails.
    #[arg(long)]
    verbose: bool,
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    if args.verbose {
        return run_verbose(args).await;
    }
    let checked = establish(&args.trust).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&checked)?);
    } else {
        print!("{}", render(&checked));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Stage {
    Configuration,
    TrustDocument,
    KbsTarget,
    KbsSession,
    TlsHostname,
    Genesis,
    LiveRaTls,
    FreshEvidence,
    GenesisCa,
    ReleaseAssets,
}

impl Stage {
    fn label(self) -> &'static str {
        match self {
            Self::Configuration => "Local configuration",
            Self::TrustDocument => "Signed trust document",
            Self::KbsTarget => "KBS target selection",
            Self::KbsSession => "KBS session fetch",
            Self::TlsHostname => "TLS hostname check",
            Self::Genesis => "Genesis pin",
            Self::LiveRaTls => "Live RA-TLS attestation",
            Self::FreshEvidence => "Fresh nonce evidence",
            Self::GenesisCa => "Genesis CA match",
            Self::ReleaseAssets => "Signed release assets",
        }
    }
}

#[derive(Serialize)]
struct Report<'a> {
    completed: Vec<Stage>,
    #[serde(flatten)]
    outcome: Outcome<'a>,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Outcome<'a> {
    Verified { series: &'a str, release: &'a str },
    Failed { stage: Stage, error: String },
}

async fn run_verbose(args: Args) -> anyhow::Result<()> {
    let mut current = Stage::Configuration;
    let mut completed = Vec::new();
    let result = establish_with_progress(&args.trust, &mut |next| {
        completed.push(std::mem::replace(&mut current, next));
    })
    .await;
    let outcome = match &result {
        Ok(checked) => {
            completed.push(current);
            Outcome::Verified {
                series: &checked.series,
                release: &checked.evidence.release,
            }
        }
        Err(err) => Outcome::Failed {
            stage: current,
            error: format!("{err:#}"),
        },
    };
    let report = Report { completed, outcome };
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return result
            .map(drop)
            .map_err(|_| anyhow::anyhow!("KBS verification failed. See the JSON diagnostics"));
    }
    for stage in report.completed {
        println!("Complete  {}", stage.label());
    }
    match report.outcome {
        Outcome::Verified { series, release } => {
            println!("Verified KBS series {series}, release {release}");
            Ok(())
        }
        Outcome::Failed { stage, .. } => result
            .map(drop)
            .with_context(|| format!("{} failed", stage.label())),
    }
}

/// What a live VM must meet.
pub struct Policy {
    /// The approved releases of the signed trust document.
    pub releases: Allowlist,
    /// The TCB minimum of each product: `triton_attest::tcb::floor` outside tests.
    pub floor: fn(Product, Option<Cpu>) -> Tcb,
}

impl Policy {
    pub(super) fn of(signed: &Signed, floor: fn(Product, Option<Cpu>) -> Tcb) -> Self {
        let releases = signed.allowlist();
        Self {
            releases: Allowlist {
                version: 1,
                releases,
            },
            floor,
        }
    }

    /// `triton-attest` gets the lowest TCB here; [`Policy::check`] applies the product's minimum.
    fn expectations(&self) -> Expectations<'_> {
        Expectations {
            min_tcb: Tcb::ZERO,
            allowlist: &self.releases,
            report_data: [0; 64],
            host_data: [0; 32],
            vmpl: 0,
        }
    }

    /// Verifies a report over `report_data` of a VM that no client reads yet.
    pub(super) fn verify(
        &self,
        report: &[u8],
        vcek: &[u8],
        report_data: [u8; 64],
        roots: &Roots,
    ) -> anyhow::Result<Live> {
        let expect = Expectations {
            report_data,
            ..self.expectations()
        };
        let v = verify_with_roots(report, vcek, &expect, roots)?;
        self.check(&v)?;
        Ok(Live::of(v))
    }

    fn check(&self, v: &Verified) -> anyhow::Result<()> {
        let min = (self.floor)(v.product, v.cpu);
        ensure!(
            v.tcb.meets(&min),
            "the {} TCB {} is below the minimum {min}",
            v.product,
            v.tcb
        );
        Ok(())
    }
}

/// What the TLS connections to the KBS returned.
#[derive(Clone)]
pub struct Session {
    pub genesis: Vec<u8>,
    pub evidence: Vec<u8>,
    listed_resources: bool,
    pub nonce: [u8; 32],
    /// Every leaf the server presented, and the other certificates it sent.
    pub leaves: Vec<Vec<u8>>,
    pub chain: Vec<Vec<u8>>,
}

/// The evidence endpoint's answer. `report` is standard base64 of the raw report.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceResponse {
    report: String,
    vcek_pem: String,
    binding: String,
}

/// One verified report of the live VM.
#[derive(Debug, Serialize)]
pub struct Live {
    pub release: String,
    pub measurement: String,
    pub tcb: String,
    pub product: String,
    pub chip_id: String,
    #[serde(skip)]
    pub build: Release,
}

impl Live {
    fn of(v: Verified) -> Self {
        Self {
            measurement: hex::encode(v.measurement),
            tcb: v.tcb.to_string(),
            product: v.product.to_string(),
            chip_id: hex::encode(&v.chip_id),
            build: Release {
                measurement: v.measurement,
                policy: v.policy,
            },
            release: v.release,
        }
    }
}

/// The result of a successful verification.
#[derive(Debug, Serialize)]
pub struct Checked {
    pub url: String,
    pub series: String,
    /// The genesis hash, which the signed trust document pins.
    pub genesis: String,
    pub genesis_release: String,
    /// The report in each RA-TLS leaf of the session.
    pub live: Vec<Live>,
    /// The fresh nonce, and the report that answered it.
    pub nonce: String,
    pub evidence: Live,
    /// The verified TLS endpoint advertises enforcement of the Machine's resource list.
    #[serde(skip)]
    pub listed_resources: bool,
    /// The genesis CA certificate, PEM. Its key is the genesis `ca_pub`.
    pub ca_certificate: String,
    /// The ID of the approval key of this triton build, which signs the trust document.
    pub approval_key: String,
    /// The DER of every leaf this run verified. The writer connects only to one of them.
    #[serde(skip)]
    pub leaves: Vec<Vec<u8>>,
}

/// Resolves the series once, runs every check against its KBS and handles the pin of that
/// series. The result holds the genesis CA that `triton machine` hands to the guest.
pub async fn establish(args: &TrustArgs) -> anyhow::Result<Checked> {
    establish_with_progress(args, &mut |_| {}).await
}

async fn establish_with_progress(
    args: &TrustArgs,
    advance: &mut impl FnMut(Stage),
) -> anyhow::Result<Checked> {
    let dir = release::dir_or_default(args.measurements.as_deref())?;
    let net = super::establish::Live::new(dir, None)?;
    super::establish::run(args, &net, &super::establish::Ground::compiled()?, advance).await
}

/// Trims the URL and requires https://.
pub fn check_url(url: &str) -> anyhow::Result<String> {
    let url = url.trim_end_matches('/');
    ensure!(
        url.starts_with("https://"),
        "the KBS URL {url:?} must start with https://"
    );
    ensure!(
        url.bytes().all(|b| b.is_ascii_graphic()),
        "the KBS URL {url:?} has spaces or control characters"
    );
    Ok(url.to_owned())
}

/// Verifies every leaf and the evidence answer against the pinned genesis doc, and finds the
/// genesis CA certificate.
pub(super) fn check(
    session: &Session,
    doc: &GenesisDoc,
    policy: &Policy,
    roots: &Roots,
    advance: &mut impl FnMut(Stage),
) -> anyhow::Result<Checked> {
    advance(Stage::LiveRaTls);
    ensure!(
        !session.leaves.is_empty(),
        "the KBS presented no TLS certificate"
    );
    let mut live = Vec::new();
    for leaf in &session.leaves {
        let (v, _) = verify_leaf_for_genesis(leaf, doc, &policy.expectations(), roots)
            .context("verify the live RA-TLS certificate against the genesis identity")?;
        policy
            .check(&v)
            .context("verify the live RA-TLS certificate")?;
        live.push(Live::of(v));
    }
    advance(Stage::FreshEvidence);
    let evidence = check_evidence(session, doc, policy, roots)
        .context("verify the evidence answer to a fresh nonce")?;
    advance(Stage::GenesisCa);
    let ca_certificate = find_ca(&session.chain, &session.leaves, &doc.ca_pub)?;
    Ok(Checked {
        url: String::new(),
        series: doc.series.clone(),
        genesis: hex::encode(doc.hash()?),
        genesis_release: doc.release.clone(),
        live,
        nonce: hex::encode(session.nonce),
        evidence: Live::of(evidence),
        listed_resources: session.listed_resources,
        ca_certificate,
        approval_key: String::new(),
        leaves: session.leaves.clone(),
    })
}

/// Verifies the evidence answer: REPORT_DATA commits to the nonce and to the binding doc of one
/// leaf of this session, and the binding doc names the genesis keys.
fn check_evidence(
    session: &Session,
    doc: &GenesisDoc,
    policy: &Policy,
    roots: &Roots,
) -> anyhow::Result<Verified> {
    let answer: EvidenceResponse =
        serde_json::from_slice(&session.evidence).context("parse the evidence answer")?;
    let report = STANDARD
        .decode(&answer.report)
        .context("the evidence report is not base64")?;
    let vcek = Certificate::from_pem(answer.vcek_pem.as_bytes())
        .context("the evidence VCEK")?
        .to_der()?;
    let mut last = anyhow::anyhow!("the session has no leaf");
    for leaf in &session.leaves {
        match verify_evidence(
            &report,
            &vcek,
            answer.binding.as_bytes(),
            &session.nonce,
            leaf,
            &policy.expectations(),
            roots,
        ) {
            Ok((v, binding)) => {
                check_binding_keys(&binding, doc)?;
                policy.check(&v)?;
                return Ok(v);
            }
            Err(e) => last = e.into(),
        }
    }
    Err(last)
}

fn check_binding_keys(binding: &BindingDoc, doc: &GenesisDoc) -> anyhow::Result<()> {
    for (name, live, genesis) in [
        ("ca_pub", &binding.ca_pub, &doc.ca_pub),
        ("token_pub", &binding.token_pub, &doc.token_pub),
        ("reg_pub", &binding.reg_pub, &doc.reg_pub),
    ] {
        ensure!(
            live == genesis,
            "the evidence {name} is not the genesis {name}"
        );
    }
    Ok(())
}

/// The PEM genesis CA certificate from the chain the server sent: its key is `ca_pub`, it signed
/// itself and every leaf names it as the issuer.
pub fn find_ca(chain: &[Vec<u8>], leaves: &[Vec<u8>], ca_pub: &str) -> anyhow::Result<String> {
    for der in chain {
        let Ok(cert) = Certificate::from_der(der) else {
            continue;
        };
        let spki = cert.tbs_certificate().subject_public_key_info().to_der()?;
        if URL_SAFE_NO_PAD.encode(spki) != ca_pub || check_issued_by(der, ca_pub).is_err() {
            continue;
        }
        let subject = cert.tbs_certificate().subject();
        for leaf in leaves {
            let leaf = Certificate::from_der(leaf).context("parse a leaf")?;
            ensure!(
                leaf.tbs_certificate().issuer() == subject,
                "a leaf names another issuer than the genesis CA"
            );
        }
        return Ok(cert.to_pem(LineEnding::LF)?);
    }
    bail!("the KBS did not send the genesis CA certificate with its leaf")
}

/// Checks that every leaf names the host in `url`, as a DNS or IP subjectAltName. The attested
/// leaf replaces WebPKI, so this check replaces its host name match.
pub fn check_host(url: &str, leaves: &[Vec<u8>]) -> anyhow::Result<()> {
    let parsed = reqwest::Url::parse(url).with_context(|| format!("parse {url}"))?;
    let host = parsed
        .host_str()
        .with_context(|| format!("the KBS URL {url:?} names no host"))?;
    for leaf in leaves {
        check_server_name(leaf, host).with_context(|| format!("the KBS certificate for {url}"))?;
    }
    Ok(())
}

/// Compares the genesis hash of the KBS with the pin of `series` in the trust document at
/// `trust_url`. Without a pin the KBS cannot be verified.
pub fn check_pin(
    series: &str,
    genesis: &str,
    pin: Option<&String>,
    trust_url: &str,
) -> anyhow::Result<()> {
    match pin {
        Some(pin) if pin == genesis => Ok(()),
        Some(pin) => bail!(
            "the KBS genesis {genesis} is not the pinned genesis {pin} of series {series}: this \
             KBS is another series"
        ),
        None => bail!(
            "the signed trust document {trust_url} pins no genesis for KBS series {series}, so \
             this triton build cannot verify that KBS"
        ),
    }
}

pub fn render(c: &Checked) -> String {
    let mut out = format!(
        "url          {}\nseries       {}\ngenesis      {}: matches the pin, started by {}\n",
        c.url, c.series, c.genesis, c.genesis_release
    );
    for l in &c.live {
        out.push_str(&format!(
            "live         {} measurement {} tcb {}: signed by the genesis CA\n",
            l.release, l.measurement, l.tcb
        ));
    }
    let e = &c.evidence;
    out.push_str(&format!(
        "evidence     {} tcb {}: fresh for nonce {}\nchip         {} {}\n\
         trust        the signed trust document, under the approval key {}\n",
        e.release, e.tcb, c.nonce, e.product, e.chip_id, c.approval_key
    ));
    out
}

/// `url` with the port of `at`, because a port in the URL wins over the one of the client.
pub(super) fn url_at(url: &str, at: Option<SocketAddr>) -> anyhow::Result<String> {
    let mut parsed = reqwest::Url::parse(url).with_context(|| format!("parse {url}"))?;
    if let Some(at) = at {
        ensure!(
            parsed.set_port(Some(at.port())).is_ok(),
            "the KBS URL {url:?} takes no port"
        );
    }
    Ok(parsed.as_str().trim_end_matches('/').to_owned())
}

/// A client for the KBS at `url` that records every leaf in `capture`. When `at` is set, it
/// connects there directly, without DNS or a proxy. The requests go to [`url_at`].
pub(super) fn client(
    url: &str,
    at: Option<SocketAddr>,
    capture: Arc<CaptureLeaves>,
    timeout: Duration,
) -> anyhow::Result<reqwest::Client> {
    let tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(capture)
        .with_no_client_auth();
    let mut builder = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .timeout(timeout);
    if let Some(at) = at {
        let parsed = reqwest::Url::parse(url).with_context(|| format!("parse {url}"))?;
        let host = parsed.domain().with_context(|| {
            format!("the KBS URL {url:?} needs a host name to connect to {at}, and it has none")
        })?;
        builder = builder.no_proxy().resolve(host, at);
    }
    Ok(builder.build()?)
}

/// Fetches the genesis doc and an evidence answer for a fresh random nonce, and returns them
/// with every certificate the server presented.
pub(super) async fn fetch(url: &str, at: Option<SocketAddr>) -> anyhow::Result<Session> {
    let url = check_url(url)?;
    let capture = Arc::new(CaptureLeaves::new());
    let client = client(&url, at, capture.clone(), TIMEOUT)?;
    let base = url_at(&url, at)?;
    let genesis = http::get_bounded(&client, &format!("{base}{GENESIS_PATH}"), MAX_DOC_LEN)
        .await
        .context("fetch the genesis doc")?;
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|e| anyhow::anyhow!("random nonce: {e}"))?;
    let target = format!("{base}{EVIDENCE_PATH}?nonce={}", hex::encode(nonce));
    let response = http::send_retry(&client, &target)
        .await
        .context("fetch the evidence")?;
    ensure!(
        response.status().is_success(),
        "fetch the evidence: {}",
        response.status()
    );
    let listed_resources = lists_resources(response.headers());
    let evidence = http::read_bounded(response, MAX_EVIDENCE_LEN)
        .await
        .context("fetch the evidence")?;
    let (leaves, chain) = capture.take();
    Ok(Session {
        genesis,
        evidence,
        listed_resources,
        nonce,
        leaves,
        chain,
    })
}

fn lists_resources(headers: &reqwest::header::HeaderMap) -> bool {
    let mut values = headers.get_all("triton-resource-policy").iter();
    values.next().is_some_and(|v| v == "listed-v1") && values.next().is_none()
}

/// The only handshake signature the KBS makes: ECDSA P-384 with SHA-384.
static SIGNATURES: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[webpki::ring::ECDSA_P384_SHA384],
    mapping: &[(
        SignatureScheme::ECDSA_NISTP384_SHA384,
        &[webpki::ring::ECDSA_P384_SHA384],
    )],
};

/// The rustls provider for the KBS connection. It agrees keys on secp384r1 only.
pub(super) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::CryptoProvider {
        signature_verification_algorithms: SIGNATURES,
        kx_groups: vec![rustls::crypto::ring::kx_group::SECP384R1],
        ..rustls::crypto::ring::default_provider()
    })
}

/// The leaves and the other certificates of every handshake.
type Seen = (Vec<Vec<u8>>, Vec<Vec<u8>>);

/// Accepts any server certificate for the handshake and records it. The caller then verifies
/// each recorded leaf against the attested genesis identity before it trusts the answer.
/// Handshake signatures are still checked against the presented key, which must be P-384.
#[derive(Debug)]
pub(super) struct CaptureLeaves {
    seen: Mutex<Seen>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl CaptureLeaves {
    pub(super) fn new() -> Self {
        Self {
            seen: Mutex::new((Vec::new(), Vec::new())),
            algorithms: SIGNATURES,
        }
    }

    fn take(&self) -> Seen {
        std::mem::take(&mut *self.seen.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl ServerCertVerifier for CaptureLeaves {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.0.push(end_entity.to_vec());
        seen.1.extend(intermediates.iter().map(|c| c.to_vec()));
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use triton_attest::{AllowlistEntry, RaTlsEvidence, evidence_report_data, testing};

    /// A genesis doc, a leaf and the CA from one TMK, and a leaf from another TMK, from the test AMD
    /// chain. `write_cli_fixtures` in triton-kbs-keyd writes them.
    pub(crate) const GENESIS: &[u8] = include_bytes!("testdata/genesis.json");
    pub(crate) const LEAF: &[u8] = include_bytes!("testdata/leaf.der");
    pub(crate) const CA: &[u8] = include_bytes!("testdata/ca.der");
    const OTHER_LEAF: &[u8] = include_bytes!("testdata/other-leaf.der");
    const RELEASE: &str = "kbs-v0.1.0";
    pub(crate) const NONCE: [u8; 32] = [0x5a; 32];

    /// Set in the child process of the proxy test to the address for `at`, or to `none`.
    const PROXY_CHILD: &str = "TRITON_TEST_PROXY_CHILD";

    /// Sends one request with the proxy of the environment. Its outcome does not matter.
    #[tokio::test]
    #[ignore = "the child process of a_direct_address_bypasses_the_proxy"]
    async fn proxy_child() {
        let at = std::env::var(PROXY_CHILD).unwrap().parse().ok();
        let url = "https://kbs.invalid";
        let capture = Arc::new(CaptureLeaves::new());
        let client = client(url, at, capture, Duration::from_secs(10)).unwrap();
        let target = url_at(url, at).unwrap();
        client.get(target).send().await.unwrap_err();
    }

    #[test]
    fn a_direct_address_bypasses_the_proxy() {
        use std::net::TcpListener;
        for direct in [true, false] {
            let listen = || TcpListener::bind("127.0.0.1:0").unwrap();
            let (proxy, kbs) = (listen(), listen());
            let at = kbs.local_addr().unwrap().to_string();
            // Each side closes its first connection, so the request ends.
            let contacted = [proxy, kbs].map(|listener| {
                let address = listener.local_addr().unwrap();
                let (tell, told) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    for stream in listener.incoming() {
                        let _ = tell.send(());
                        drop(stream);
                    }
                });
                (address, told)
            });
            let proxy = format!("http://{}", contacted[0].0);
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            for name in ["NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy"] {
                child.env_remove(name);
            }
            let done = child
                .args(["--ignored", "--exact", "kbs::verify::tests::proxy_child"])
                .env("HTTPS_PROXY", &proxy)
                .env("https_proxy", &proxy)
                .env(PROXY_CHILD, if direct { &at } else { "none" })
                .output()
                .unwrap();
            let out = String::from_utf8_lossy(&done.stdout);
            assert!(done.status.success() && out.contains("1 passed"), "{out}");
            let [through, straight] = contacted.map(|(_, told)| told.try_recv().is_ok());
            assert_eq!((through, straight), (!direct, direct));
        }
    }

    #[test]
    fn a_direct_address_needs_a_host_name_in_the_url() {
        let at = "127.0.0.1:1".parse().unwrap();
        for (url, named) in [
            ("https://kbs.invalid", true),
            ("https://192.0.2.1", false),
            ("https://[2001:db8::1]:8443", false),
        ] {
            let client = |at| client(url, at, Arc::new(CaptureLeaves::new()), TIMEOUT);
            assert_eq!(client(Some(at)).is_ok(), named, "{url}");
            client(None).unwrap();
        }
    }

    fn releases(measurement: [u8; 48]) -> Allowlist {
        Allowlist {
            version: 1,
            releases: vec![AllowlistEntry {
                release: RELEASE.into(),
                measurement,
                policy: triton_attest::GuestPolicy(0x30000),
            }],
        }
    }

    pub(crate) fn good_releases() -> Allowlist {
        releases(testing::ReportFields::default().measurement)
    }

    /// An evidence answer for `nonce` from the instance that holds `leaf`.
    fn evidence(leaf: &[u8], nonce: [u8; 32]) -> Vec<u8> {
        let binding = RaTlsEvidence::from_certificate(leaf).unwrap().binding;
        let doc = BindingDoc::from_canonical_json(&binding).unwrap();
        evidence_of(&doc, nonce, testing::ReportFields::default())
    }

    /// The evidence answer of an instance with `doc` and the report `fields`.
    pub(crate) fn evidence_of(
        doc: &BindingDoc,
        nonce: [u8; 32],
        fields: testing::ReportFields,
    ) -> Vec<u8> {
        let binding = doc.canonical_json().unwrap();
        let report = testing::signed_report(&testing::ReportFields {
            report_data: evidence_report_data(&nonce, &doc.report_data().unwrap()),
            ..fields
        });
        let vcek = Certificate::from_der(testing::VCEK_DER)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap();
        serde_json::to_vec(&serde_json::json!({
            "report": STANDARD.encode(report),
            "vcek_pem": vcek,
            "binding": String::from_utf8(binding).unwrap(),
        }))
        .unwrap()
    }

    pub(crate) fn session(genesis: &[u8], leaves: &[&[u8]]) -> Session {
        Session {
            genesis: genesis.to_vec(),
            evidence: evidence(LEAF, NONCE),
            listed_resources: false,
            nonce: NONCE,
            leaves: leaves.iter().map(|l| l.to_vec()).collect(),
            chain: vec![CA.to_vec()],
        }
    }

    #[tokio::test]
    async fn a_connect_address_wins_over_the_port_of_the_url() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        for url in ["https://kbs.invalid:1", "https://kbs.invalid"] {
            let run = tokio::spawn(super::fetch(url, Some(at)));
            let reached =
                tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept());
            assert!(reached.await.is_ok(), "{url}");
            run.abort();
        }
    }

    fn test_floor(_: Product, _: Option<Cpu>) -> Tcb {
        testing::TCB
    }

    fn doc() -> GenesisDoc {
        GenesisDoc::from_canonical_json(GENESIS).unwrap()
    }

    fn run_with(
        s: &Session,
        r: &Allowlist,
        floor: fn(Product, Option<Cpu>) -> Tcb,
    ) -> anyhow::Result<Checked> {
        let policy = Policy {
            releases: r.clone(),
            floor,
        };
        check(s, &doc(), &policy, &testing::roots(), &mut |_| {})
    }

    fn run_check(leaves: &[&[u8]], r: &Allowlist) -> anyhow::Result<Checked> {
        run_with(&session(GENESIS, leaves), r, test_floor)
    }

    pub(crate) fn verified_kbs(policies: &[&str]) -> Checked {
        let mut headers = reqwest::header::HeaderMap::new();
        for value in policies {
            headers.append("triton-resource-policy", value.parse().unwrap());
        }
        let mut s = session(GENESIS, &[LEAF]);
        s.listed_resources = lists_resources(&headers);
        let mut checked = run_with(&s, &good_releases(), test_floor).unwrap();
        checked.url = "https://kbs-a.ontriton.io".into();
        checked
    }

    #[test]
    fn a_good_leaf_and_evidence_verify() {
        let mut c = run_check(&[LEAF], &good_releases()).unwrap();
        assert_eq!(c.genesis, hex::encode(doc().hash().unwrap()));
        assert_eq!(
            (c.series.as_str(), c.genesis_release.as_str()),
            ("a", RELEASE)
        );
        assert_eq!(c.live.len(), 1);
        assert_eq!(c.live[0].release, RELEASE);
        assert_eq!(c.evidence.release, RELEASE);
        assert_eq!(c.nonce, hex::encode(NONCE));
        c.approval_key = "test-only:v1".into();
        let text = render(&c);
        assert!(text.contains(&format!("genesis      {}: matches", c.genesis)));
        assert!(text.contains("fresh for nonce"));
        assert!(
            text.ends_with("under the approval key test-only:v1\n"),
            "{text}"
        );
    }

    #[test]
    fn the_ca_certificate_is_the_genesis_ca() {
        let c = run_check(&[LEAF], &good_releases()).unwrap();
        let pem = Certificate::from_pem(c.ca_certificate.as_bytes()).unwrap();
        assert_eq!(pem.to_der().unwrap(), CA);
        // No CA, a CA with another key, or the leaf itself as the CA all fail.
        for chain in [vec![], vec![OTHER_LEAF.to_vec()], vec![LEAF.to_vec()]] {
            let err = find_ca(&chain, &[LEAF.to_vec()], &doc().ca_pub).unwrap_err();
            assert!(err.to_string().contains("genesis CA"), "{err}");
        }
        let mut s = session(GENESIS, &[LEAF]);
        s.chain.clear();
        assert!(run_with(&s, &good_releases(), test_floor).is_err());
    }

    #[test]
    fn the_evidence_must_answer_this_nonce() {
        let mut s = session(GENESIS, &[LEAF]);
        s.nonce = [0x5b; 32];
        let err = run_with(&s, &good_releases(), test_floor).unwrap_err();
        assert!(format!("{err:#}").contains("fresh nonce"), "{err:#}");
        // Evidence from another instance's binding doc does not match this session's leaf.
        let mut s = session(GENESIS, &[LEAF]);
        s.evidence = evidence(OTHER_LEAF, NONCE);
        assert!(run_with(&s, &good_releases(), test_floor).is_err());
        let mut s = session(GENESIS, &[LEAF]);
        s.evidence = b"{}".to_vec();
        assert!(run_with(&s, &good_releases(), test_floor).is_err());
    }

    #[test]
    fn a_live_vm_meets_the_minimum_of_its_product() {
        // The test chain's Milan TCB is below the compiled Milan minimum.
        let s = session(GENESIS, &[LEAF]);
        let err = run_with(&s, &good_releases(), triton_attest::tcb::floor).unwrap_err();
        assert!(format!("{err:#}").contains("below the minimum"), "{err:#}");
    }

    /// The genesis doc of the fixtures names series a. Its KBS is trusted at the host of series a
    /// alone, and only as series a.
    #[test]
    fn the_genesis_series_must_be_the_series_of_the_connected_host() {
        use crate::kbs::series::{Source, Target, check_target};
        let c = run_check(&[LEAF], &good_releases()).unwrap();
        let at = |url: &str, series: Option<&str>| Target {
            url: url.into(),
            series: series.map(|s| (s.to_owned(), Source::Flag)),
        };
        check_target(&at("https://kbs-a.ontriton.io", Some("a")), &c.series).unwrap();
        check_target(&at("https://KBS-A.ontriton.io:8443", None), &c.series).unwrap();
        for url in [
            "https://kbs-b.ontriton.io",
            "https://kbs.ontriton.io",
            "https://192.0.2.51:8443",
            "https://kbs-a.ontriton.io.example.org",
        ] {
            let err = check_target(&at(url, None), &c.series).unwrap_err();
            assert!(err.to_string().contains("holds series a"), "{url}: {err}");
        }
        // The user selected series b, and the KBS at the URL holds series a.
        for url in ["https://kbs-a.ontriton.io", "https://kbs-b.ontriton.io"] {
            let err = check_target(&at(url, Some("b")), &c.series).unwrap_err();
            assert!(
                err.to_string().contains("not the selected series b"),
                "{err}"
            );
        }
    }

    #[test]
    fn the_leaf_must_name_the_host_of_the_url() {
        let leaves = [LEAF.to_vec()];
        check_host("https://kbs-a.ontriton.io", &leaves).unwrap();
        check_host("https://KBS-A.ontriton.io:443/", &leaves).unwrap();
        check_host("https://192.0.2.51:8443", &leaves).unwrap();
        for url in [
            "https://other.ontriton.io",
            "https://kbs.ontriton.io",
            "https://kbs-b.ontriton.io",
            "https://192.0.2.52",
            "https://[::1]",
        ] {
            let err = check_host(url, &leaves).unwrap_err();
            assert!(format!("{err:#}").contains("does not name"), "{err:#}");
        }
        check_host("https://kbs.example.org", &[]).unwrap();
    }

    #[test]
    fn only_https_urls_work() {
        let url = check_url("https://kbs-a.ontriton.io/").unwrap();
        assert_eq!(url, "https://kbs-a.ontriton.io");
        for bad in [
            "http://kbs.ontriton.io",
            "kbs.ontriton.io",
            "https://kbs .io",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_pinned_amd_roots_reject_the_test_chain() {
        let policy = Policy {
            releases: good_releases(),
            floor: test_floor,
        };
        let err = check(
            &session(GENESIS, &[LEAF]),
            &doc(),
            &policy,
            &Roots::pinned().unwrap(),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("VCEK"), "{err:#}");
    }

    #[test]
    fn a_wrong_measurement_fails() {
        let r = releases([0x22; 48]);
        let err = run_check(&[LEAF], &r).unwrap_err();
        assert!(
            format!("{err:#}").contains("not in the allowlist"),
            "{err:#}"
        );
    }

    #[test]
    fn a_leaf_from_another_ca_fails() {
        let err = run_check(&[OTHER_LEAF], &good_releases()).unwrap_err();
        assert!(format!("{err:#}").contains("genesis CA"), "{err:#}");
        let err = run_check(&[LEAF, OTHER_LEAF], &good_releases()).unwrap_err();
        assert!(format!("{err:#}").contains("genesis CA"), "{err:#}");
        assert!(run_check(&[], &good_releases()).is_err());
    }

    #[test]
    fn the_genesis_must_be_the_pinned_one() {
        let g = hex::encode(doc().hash().unwrap());
        let url = "https://kbs.ontriton.io/.well-known/triton-kbs/v1.json";
        check_pin("a", &g, Some(&g), url).unwrap();
        let err = check_pin("a", &g, Some(&"07".repeat(64)), url).unwrap_err();
        assert!(err.to_string().contains("another series"), "{err}");
        let err = check_pin("a", &g, None, url).unwrap_err();
        assert!(err.to_string().contains("pins no genesis"), "{err}");
    }

    #[test]
    fn the_handshake_accepts_only_ecdsa_p384_sha384() {
        assert_eq!(
            CaptureLeaves::new().supported_verify_schemes(),
            [SignatureScheme::ECDSA_NISTP384_SHA384]
        );
    }

    #[test]
    fn the_handshake_offers_secp384r1_only() {
        let groups: Vec<_> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, [rustls::NamedGroup::secp384r1]);
    }

    /// The trust flags of `args`, without what the environment of the test run selects.
    fn trust(args: &[&str]) -> TrustArgs {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            trust: TrustArgs,
        }
        let mut argv = vec!["t"];
        argv.extend(args);
        let mut trust = Cli::try_parse_from(argv).unwrap().trust;
        if !args.contains(&"--series") {
            trust.series = None;
        }
        if !args.contains(&"--kbs-url") {
            trust.url = None;
        }
        if !args.contains(&"--measurements") {
            trust.measurements = None;
        }
        trust
    }

    /// The long help of a command that takes the trust flags.
    fn trust_help() -> String {
        use clap::CommandFactory as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            trust: TrustArgs,
        }
        Cli::command().render_long_help().to_string()
    }

    #[test]
    fn the_help_shows_the_flags_of_the_default_path_and_of_stricter_trust() {
        let help = trust_help();
        assert!(help.contains("--kbs-series"), "{help}");
        for hidden in ["--kbs-url", "--url", "--measurements"] {
            assert!(!help.contains(hidden), "{hidden}: {help}");
        }
        // The hidden flags still parse.
        let t = trust(&["--measurements", "/m"]);
        assert_eq!(t.measurements.as_deref(), Some(std::path::Path::new("/m")));
        trust(&["--kbs-url", "https://kbs-a.ontriton.io"]);
        // `fetch-release` keeps its folder flag in the help.
        use clap::CommandFactory as _;
        #[derive(clap::Parser)]
        struct Kbs {
            #[command(subcommand)]
            command: crate::kbs::Command,
        }
        let mut kbs = Kbs::command();
        let fetch = kbs.find_subcommand_mut("fetch-release").unwrap();
        let help = fetch.render_long_help().to_string();
        assert!(help.contains("--measurements"), "{help}");
    }
}
