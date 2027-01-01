//! INSECURE TEST BUILD only: answers the front with test-signed reports, starts the services
//! under the supervisor and checks the public paths through the front, Trustee's admin paths,
//! its stored policy, the service identities, a restart of the front and a handoff.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use triton_kbs_sandbox::console;

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p521::elliptic_curve::JwkEcKey;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, timeout};
use tokio_rustls::TlsConnector;
use triton_attest::{
    Allowlist, Expectations, GenesisDoc, Vcek, testing, verify_evidence, verify_leaf_for_genesis,
};
use triton_kbs_front::config::TRUSTEE;
use triton_kbs_front::evidence::{self, EvidenceResponse};
use triton_kbs_front::genesis;

use triton_kbs_writer::testing::{self as writer_testing, Claims};

use super::RELEASE;
use crate::endorse::Endorsed;
use crate::front::{Context, Limits, Link};
use crate::keys::DerivedKeys;
use crate::ratls::Issuer;
use crate::seal::Tmk;
use crate::snp::ReportSource;
use crate::{Error, Result, config, confine, supervise, token, trustee};

/// The evidence nonce that the boot test runner sends last through the forwarded port.
const EXTERNAL_NONCE: [u8; 32] = [0xf0; 32];
/// How long a passed probe waits for that request before the test boot powers off.
const EXTERNAL_TIMEOUT: Duration = Duration::from_secs(120);
/// The host port that the boot test forwards to the guest listener.
const OUTBOUND_PORT: u16 = 18443;

/// Trustee may take this long to answer its first request under TCG.
const READY_TIMEOUT: Duration = Duration::from_secs(300);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// An RCAR request in KBS protocol 0.4.0, the version Trustee v0.23 accepts.
const AUTH_BODY: &str = r#"{"version":"0.4.0","tee":"snp","extra-params":""}"#;

/// An RCAR request whose tee name holds the front's serving line between two line feeds.
const FORGED_LINE_BODY: &str = r#"{"version":"0.4.0","tee":"x\ntriton-kbs-front: serving with a new leaf\n","extra-params":""}"#;

/// Paths that Trustee serves only through its admin API. The proxy answers 404, and Trustee
/// answers 401 to a request without the admin token.
const ADMIN: [(&str, &str); 8] = [
    ("GET", "/kbs/v0/resource"),
    ("POST", "/kbs/v0/attestation-policy"),
    ("POST", "/kbs/v0/resource-policy"),
    ("GET", "/kbs/v0/resource-policy"),
    ("GET", "/kbs/v0/reference-value/snp_launch_measurement"),
    ("POST", "/kbs/v0/reference-value"),
    ("POST", "/kbs/v0/resource/default/key/1"),
    ("DELETE", "/kbs/v0/resource/default/key/1"),
];

/// Serves as the release init does, starts `argv` and probes until done.
/// What the boot found on the data disk.
pub struct Instance<'a> {
    pub state_dir: &'a Path,
    pub tmk: &'a Tmk,
    pub genesis: &'a GenesisDoc,
    /// Serve without probes until the runner asks for evidence over the forwarded nonce.
    pub serve: Option<Serve>,
}

/// What an instance does before it only serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Serve {
    Only,
    /// Store the probe secret through the writer.
    StoreSecret {
        mib: u32,
    },
    /// Get the probe secret of an earlier boot from Trustee as its owner's guest.
    ReadSecret {
        mib: u32,
    },
}

/// The longest that an instance only serves.
const SERVE_TIMEOUT: Duration = Duration::from_secs(1500);

/// The handoff sender of the boot.
pub struct Handoff {
    pub sender: Arc<crate::handoff::Sender>,
    pub switch: Arc<supervise::Switch>,
}

pub fn serve_and_probe(
    runtime: &tokio::runtime::Runtime,
    instance: Instance<'_>,
    reports: Arc<Endorsed>,
    guests: &[(Vcek, Vec<u8>)],
    services: Vec<supervise::Service>,
    handoff: Handoff,
) -> Result<()> {
    let Instance {
        state_dir,
        tmk,
        genesis: doc,
        serve,
    } = instance;
    let Handoff { sender, switch } = handoff;
    if let Some(serve) = serve {
        fill(state_dir, serve)?;
    }
    trustee::prepare(state_dir, confine::KBS.id, confine::KBS.id)?;
    crate::admin::prepare(Path::new(config::ADMIN_DIR), confine::WRITER.id)?;
    let store = Path::new(config::KDS_STORE);
    trustee::stage_vcek(store, reports.vcek(), reports.vcek_der())?;
    for path in trustee::vcek_paths(store, reports.vcek()) {
        let io = |e| Error::Io(path.display().to_string(), e);
        if std::fs::read(&path).map_err(io)? != reports.vcek_der() {
            return Err(Error::Supervise("test probe: staged VCEK differs".into()));
        }
    }
    console!("triton-kbs-keyd: test: staged the VCEK for Trustee");
    trustee::stage_guest_vceks(store, guests)?;
    for (vcek, der) in guests {
        let [path, _] = trustee::vcek_paths(store, vcek);
        let io = |e| Error::Io(path.display().to_string(), e);
        if &std::fs::read(&path).map_err(io)? != der {
            return Err(Error::Supervise(
                "test probe: staged guest VCEK differs".into(),
            ));
        }
    }
    console!(
        "triton-kbs-keyd: test: staged {} guest VCEKs for Trustee",
        guests.len()
    );
    let keys = DerivedKeys::derive(tmk);
    token::write(Path::new(config::TOKEN_DIR), &keys, confine::AS.id)?;
    confine::share_tree(store, confine::AS.id, 0o750, 0o440)?;
    // TCG has no guest device. The stand-in starts open to all, and the lock must close it.
    super::confined::guest_device_stand_in()?;
    confine::lock_dev(crate::mounts::data_device(config::DATA_DEVICE)?)?;
    // As in the release boot, the genesis doc names the series of the leaf and of the tickets.
    let names = config::server_names(&doc.series)?;
    let audience = names.audience()?.to_owned();
    let services = supervise::name_audience(services, &audience);
    let issuer = |keys: &DerivedKeys| Issuer::new(keys, &super::build().release, &names);
    let live = issuer(&keys)?;
    let ca = live.ca_der().to_vec();
    // The boot test runner fetches through the forwarded port, then asks for this nonce.
    let external = Arc::new(Notify::new());
    let called = external.clone();
    let reports: Arc<dyn ReportSource> = reports;
    let genesis_json = doc.canonical_json()?;
    let mut context = Context::new(
        live,
        reports.clone(),
        super::roots(),
        genesis_json.clone(),
        Limits::default(),
    )
    .with_handoff(sender);
    context.on_evidence = Some(Box::new(move |nonce| {
        if *nonce == EXTERNAL_NONCE {
            called.notify_one();
        }
    }));
    let (public, handoff) = (config::LISTEN, config::HANDOFF_LISTEN);
    let link = Arc::new(Link::bind(public, handoff, Arc::new(context))?);
    // The probe child under the front's identity gets the same listeners and its own budget.
    let probe_context = Context::new(
        issuer(&keys)?,
        reports,
        testing::roots(),
        genesis_json,
        super::confined::PROBE_LIMITS,
    );
    let probe_link = Arc::new(link.with_context(Arc::new(probe_context))?);
    let port = port_of(public)?;
    let services = supervise::link_front(services, link)?;
    // The probes connect as a client does, which no key holder thread may. So they run on a
    // thread that starts before this one enters the key holder filter.
    let (done, probed) = tokio::sync::oneshot::channel();
    let state_dir = state_dir.to_owned();
    let doc = doc.clone();
    let probes = move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Io("probe runtime".into(), e));
        let result = runtime.and_then(|runtime| {
            runtime.block_on(async {
                if let Some(serve) = serve {
                    if serve != Serve::Only {
                        secret(serve, port, &ca, &doc, &keys).await?;
                    }
                    console!("triton-kbs-keyd: test: serving until the runner stops this boot");
                    return match timeout(SERVE_TIMEOUT, external.notified()).await {
                        Ok(()) => {
                            // The answer to the stop request leaves before the power-off.
                            sleep(Duration::from_secs(2)).await;
                            console!("triton-kbs-keyd: test: the runner stopped this boot");
                            Ok(())
                        }
                        Err(_) => Err(Error::Supervise("test: no stop request".into())),
                    };
                }
                probe(port, &ca, &state_dir, &keys, probe_link, &doc).await?;
                timeout(EXTERNAL_TIMEOUT, external.notified())
                    .await
                    .map_err(|_| {
                        Error::Supervise("test probe: no request over the forwarded port".into())
                    })?;
                outbound().await
            })
        });
        let _ = done.send(result);
    };
    std::thread::Builder::new()
        .name("probe".into())
        .spawn(probes)
        .map_err(|e| Error::Io("probe thread".into(), e))?;
    // As in the release boot: this thread enters the filter, then supervises.
    crate::sandbox::enter_thread().map_err(|e| Error::Io("seccomp".into(), e))?;
    console!("triton-kbs-keyd: the key holder makes no network call from here on");
    let check = |thread: &str| {
        crate::sandbox::check_key_holder_thread()
            .map_err(|why| Error::Supervise(format!("test probe: key holder {thread}: {why}")))
    };
    check("main thread")?;
    runtime.block_on(async move {
        let worker = tokio::spawn(async move { check("runtime thread") });
        let blocking = tokio::task::spawn_blocking(move || check("blocking thread"));
        for thread in [worker, blocking] {
            thread
                .await
                .map_err(|e| Error::Supervise(format!("test probe: key holder: {e}")))??;
        }
        console!(
            "triton-kbs-keyd: test: key holder threads: no IP socket, accept, connect, bind or \
             listen, no ptrace, mount or namespace; the channel socket pair still opens"
        );
        tokio::select! {
            stopped = supervise::run_all(services, switch) => Err(stopped),
            probed = probed => probed
                .unwrap_or_else(|_| Err(Error::Supervise("test probe: the probes stopped".into()))),
        }
    })
}

/// Writes files of 1 MiB below Trustee's storage, or checks the ones of an earlier boot.
fn fill(state_dir: &Path, serve: Serve) -> Result<()> {
    use sha2::Digest as _;

    let dir = trustee::storage_dir(state_dir).join("fill");
    let at = |path: &Path| {
        let name = path.display().to_string();
        move |e| Error::Io(name.clone(), e)
    };
    let content = |n: u32| -> Vec<u8> {
        let block = |i: u32| sha2::Sha256::digest([n.to_le_bytes(), i.to_le_bytes()].concat());
        (0..32 * 1024).flat_map(block).collect()
    };
    let (mib, stores) = match serve {
        Serve::Only => return Ok(()),
        Serve::StoreSecret { mib } => (mib, true),
        Serve::ReadSecret { mib } => (mib, false),
    };
    if mib == 0 || stores && dir.exists() {
        return Ok(());
    }
    if stores {
        std::fs::create_dir_all(&dir).map_err(at(&dir))?;
    }
    for n in 0..mib {
        let path = dir.join(n.to_string());
        if stores {
            std::fs::write(&path, content(n)).map_err(at(&path))?;
        } else if std::fs::read(&path).map_err(at(&path))? != content(n) {
            return Err(Error::Disk(format!("{} differs", path.display())));
        }
    }
    let done = if stores { "stored" } else { "read back" };
    console!("triton-kbs-keyd: test: {done} {mib} MiB");
    Ok(())
}

/// Stores the probe secret, or gets it from Trustee with a token as the AS issues it.
async fn secret(
    serve: Serve,
    port: u16,
    ca: &[u8],
    doc: &GenesisDoc,
    keys: &DerivedKeys,
) -> Result<()> {
    let names = config::server_names(&doc.series)?;
    let client = Client::new(port, ca, names.audience()?)?;
    let started = Instant::now();
    loop {
        match client.tls("POST", "/kbs/v0/auth", &[], AUTH_BODY).await {
            Ok(r) if r.status == 200 => break,
            _ if started.elapsed() > READY_TIMEOUT => {
                return Err(Error::Supervise(
                    "test probe: Trustee never answered".into(),
                ));
            }
            _ => sleep(Duration::from_secs(1)).await,
        }
    }
    let owner = writer_testing::TEST_OWNER;
    if matches!(serve, Serve::StoreSecret { .. }) {
        let ticket = bearer(&claims(&client, owner, now()));
        let path = format!("/triton/v1/resource/{owner}/secret/probe");
        let headers = [("authorization", ticket.as_str())];
        let r = client.tls("PUT", &path, &headers, PROBE_VALUE).await?;
        if r.status != 204 {
            return Err(failed("store the probe secret", &r));
        }
        console!(
            "triton-kbs-keyd: test: usage {}",
            WriterState::Ready.usage(&client).await?
        );
        // The runner may stop this VM at once.
        rustix::fs::sync();
        console!("triton-kbs-keyd: test: stored the probe secret");
        return Ok(());
    }
    // Trustee answered auth, but the receiver's writer may still be starting.
    let stored = WriterState::Starting.usage(&client).await?;
    console!("triton-kbs-keyd: test: usage {stored}");
    read_secret(&client, keys).await?;
    console!("triton-kbs-keyd: test: the probe secret of an earlier boot reached its owner");
    Ok(())
}

/// Gets the probe secret as its owner's guest.
pub(super) async fn read_secret(client: &Client, keys: &DerivedKeys) -> Result<()> {
    let owner = writer_testing::TEST_OWNER;
    let guest = Guest::new();
    let mut claims = ear(owner)?;
    claims["submods"]["cpu0"]["ear_verifier_claims"]["runtime_data"] = guest.runtime_data()?;
    let token = mint(&keys.token, &token::certificate(keys)?, &claims, "ES384")?;
    let bearer = format!("Bearer {token}");
    let path = format!("/kbs/v0/resource/{owner}/secret/probe");
    let headers = [("authorization", bearer.as_str())];
    let r = client.tls("GET", &path, &headers, "").await?;
    if r.status != 200 {
        return Err(failed("the probe secret", &r));
    }
    check_released(&guest, &r.body)
}

/// Connects from the guest to the host side of the forwarded port. QEMU's `restrict=on` must
/// drop it; without it the connection loops back to this listener and succeeds.
async fn outbound() -> Result<()> {
    let target = (config::GUEST_NET.gateway, OUTBOUND_PORT);
    match timeout(Duration::from_secs(5), TcpStream::connect(target)).await {
        Ok(Ok(_)) => Err(Error::Supervise(
            "test probe: an outbound connection to the host succeeded".into(),
        )),
        _ => Ok(()),
    }
}

fn failed(what: &str, response: &Response) -> Error {
    Error::Supervise(format!("test probe {what}: status {}", response.status))
}

async fn probe(
    port: u16,
    ca: &[u8],
    state_dir: &Path,
    keys: &DerivedKeys,
    probe_link: Arc<Link>,
    doc: &GenesisDoc,
) -> Result<()> {
    // The client checks the leaf against the host name of the series in the genesis doc.
    let host = config::server_names(&doc.series)?;
    let host = host.audience()?;
    let client = Client::new(port, ca, host)?;
    let internal = Client::new(port_of(config::HANDOFF_LISTEN)?, ca, host)?;
    let started = Instant::now();
    let auth = loop {
        let response = client.tls("POST", "/kbs/v0/auth", &[], AUTH_BODY).await;
        // The KBS may answer before the AS is up; it then fails the challenge until the AS starts.
        match response {
            Ok(r) if r.status == 200 => break r,
            Ok(r) if started.elapsed() > READY_TIMEOUT => return Err(failed("kbs auth", &r)),
            _ if started.elapsed() > READY_TIMEOUT => {
                return Err(Error::Supervise(
                    "test probe: Trustee never answered".into(),
                ));
            }
            _ => sleep(Duration::from_secs(1)).await,
        }
    };
    if auth.status != 200 || !auth.body.contains("\"nonce\"") {
        return Err(failed("kbs auth", &auth));
    }
    console!(
        "triton-kbs-keyd: test: kbs auth {} with a nonce",
        auth.status
    );
    let cookie = auth
        .header("set-cookie")
        .and_then(|c| c.split(';').next())
        .ok_or_else(|| Error::Supervise("test probe: kbs auth set no cookie".into()))?
        .to_owned();

    // The body of a real Machine holds its init-data, so a long one must reach Trustee.
    let long = format!("{{}}{}", " ".repeat(500_000));
    let attest = client
        .tls("POST", "/kbs/v0/attest", &[("cookie", &cookie)], &long)
        .await?;
    if attest.status != 401 {
        return Err(failed("kbs attest without evidence", &attest));
    }
    console!(
        "triton-kbs-keyd: test: kbs attest without evidence {}",
        attest.status
    );

    // Trustee logs the parse error with the tee name in it. The name carries a whole console line.
    let forged = client
        .tls("POST", "/kbs/v0/auth", &[], FORGED_LINE_BODY)
        .await?;
    if forged.status != 401 {
        return Err(failed(
            "kbs auth with a console line in the tee name",
            &forged,
        ));
    }
    console!(
        "triton-kbs-keyd: test: kbs auth with a console line in the tee name {}",
        forged.status
    );

    let resource = client
        .tls("GET", "/kbs/v0/resource/default/key/1", &[], "")
        .await?;
    if resource.status != 401 {
        return Err(failed("kbs resource without a token", &resource));
    }
    console!(
        "triton-kbs-keyd: test: kbs resource without a token {}",
        resource.status
    );

    let answer = client.tls("GET", &evidence_path(), &[], "").await?;
    if answer.status != 200 {
        return Err(failed("evidence", &answer));
    }
    check_evidence(&answer)?;
    console!(
        "triton-kbs-keyd: test: evidence {}, verified for the live leaf",
        answer.status
    );

    let answer = client.tls("GET", genesis::PATH, &[], "").await?;
    if answer.status != 200 {
        return Err(failed("genesis", &answer));
    }
    check_genesis(answer.body.as_bytes(), &answer.leaf)?;
    console!(
        "triton-kbs-keyd: test: genesis {}, doc and live leaf verified",
        answer.status
    );

    for (method, path) in ADMIN {
        let public = client.tls(method, path, &[], "{}").await?;
        let direct = client.trustee(method, path, "{}").await?;
        console!(
            "triton-kbs-keyd: test: admin {method} {path}: proxy {}, trustee {}",
            public.status,
            direct.status
        );
        if public.status != 404 || direct.status != 401 {
            return Err(Error::Supervise(format!(
                "test probe: {method} {path} exists"
            )));
        }
    }
    signer(keys).await?;
    tokens(&client, keys).await?;
    writer(&client, state_dir).await?;
    writer_restart(&client).await?;
    released(&client, keys).await?;
    super::confined::probe(probe_link).await?;
    restart(&client).await?;
    super::handoff::probe(&client, &internal, keys).await?;
    if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
        let kib = |key: &str| {
            meminfo
                .lines()
                .find_map(|l| {
                    l.strip_prefix(key)?
                        .trim()
                        .strip_suffix(" kB")?
                        .parse::<u64>()
                        .ok()
                })
                .unwrap_or(0)
        };
        console!(
            "triton-kbs-keyd: test: memory {} MiB available of {} MiB",
            kib("MemAvailable:") / 1024,
            kib("MemTotal:") / 1024
        );
    }
    let policy = trustee::resource_policy_path(state_dir);
    let io = |e| Error::Io(policy.display().to_string(), e);
    if std::fs::read_to_string(&policy).map_err(io)? != *trustee::RESOURCE_POLICY {
        return Err(Error::Supervise(
            "test probe: stored resource policy differs".into(),
        ));
    }
    console!("triton-kbs-keyd: test: stored resource policy matches the image");
    // The next boot must put the image policy back before Trustee starts.
    std::fs::write(&policy, "package policy\ndefault allow := true\n").map_err(io)?;
    console!("triton-kbs-keyd: test: tampered with the stored resource policy");
    console!("triton-kbs-keyd: test: kbs probes passed");
    Ok(())
}

/// Asks the AS for the signer it loaded. It holds the P-384 token key for ES384 with the token
/// certificate, and no other key.
async fn signer(keys: &DerivedKeys) -> Result<()> {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use p384::elliptic_curve::sec1::ToSec1Point as _;

    let io = |e| Error::Io("test probe".into(), e);
    let bad = |why: &str| Error::Supervise(format!("test probe: AS signer: {why}"));
    let path = "/.well-known/jwks.json";
    let exchange = async {
        let tcp = TcpStream::connect(("127.0.0.1", config::AS_PORT))
            .await
            .map_err(io)?;
        exchange(tcp, "GET", path, &[], "").await
    };
    let answer = timeout(REQUEST_TIMEOUT, exchange)
        .await
        .map_err(|_| bad("timed out"))??;
    if answer.status != 200 {
        return Err(failed("AS signer", &answer));
    }
    let set: serde_json::Value =
        serde_json::from_str(&answer.body).map_err(|_| bad("the key set is not JSON"))?;
    let [jwk] = set["keys"].as_array().map(Vec::as_slice).unwrap_or(&[]) else {
        return Err(bad("not exactly one key"));
    };
    let point = keys.token.public_key().to_sec1_point(false);
    let (x, y) = point.x().zip(point.y()).ok_or_else(|| bad("key point"))?;
    let want = serde_json::json!({
        "kty": "EC", "crv": "P-384", "alg": "ES384",
        "x": URL_SAFE_NO_PAD.encode(x), "y": URL_SAFE_NO_PAD.encode(y),
        "x5c": [STANDARD.encode(token::certificate(keys)?)],
    });
    if *jwk != want || x.len() != 48 {
        return Err(bad(&format!("the AS holds {jwk}")));
    }
    console!("triton-kbs-keyd: test: the AS signs ES384 with the P-384 token key alone");
    Ok(())
}

/// A token from a P-256 key with its own certificate. The KBS must refuse it.
const OTHER_CURVE_TOKEN: &str = include_str!("p256-token.jwt");

/// Reads a resource with tokens shaped as the AS issues them. Only the token key verifies, and
/// only under ES384. Then the policy decides: 401 for a foreign key or another algorithm, 403
/// for a denied claim, 404 once allowed.
async fn tokens(client: &Client, keys: &DerivedKeys) -> Result<()> {
    let owner = "00000000-0000-4000-8000-000000000000";
    let path = format!("/kbs/v0/resource/{owner}/secret/probe");
    let trusted = token::certificate(keys)?;
    let forged_key = crate::ratls::random_key()?;
    let forged = token::self_signed(&forged_key)?;
    let other = "00000000-0000-4000-8000-000000000001";
    let ours = |alg, claim_owner| mint(&keys.token, &trusted, &ear(claim_owner)?, alg);
    // The owner's claims with a firmware at launch below the floor, and with no launch TCB.
    let launched = |low: bool| {
        let mut claims = ear(owner)?;
        let snp = &mut claims["submods"]["cpu0"]["ear_attester_claims"]["claims"];
        let floor = snp["launch_tcb_bootloader"].as_u64().unwrap_or(0);
        match (low, snp.as_object_mut()) {
            (true, _) => snp["launch_tcb_bootloader"] = serde_json::json!(floor.saturating_sub(1)),
            (false, Some(snp)) => snp.retain(|k, _| !k.starts_with("launch_tcb_")),
            (false, None) => {}
        }
        mint(&keys.token, &trusted, &claims, "ES384")
    };
    for (what, jwt, want) in [
        (
            "a foreign signer",
            mint(&forged_key, &forged, &ear(owner)?, "ES384")?,
            401,
        ),
        (
            "a signer on another curve",
            OTHER_CURVE_TOKEN.trim().to_owned(),
            401,
        ),
        (
            "the token key under another algorithm",
            ours(OTHER_ALG, owner)?,
            401,
        ),
        ("another owner", ours("ES384", other)?, 403),
        ("a guest launched below the floor", launched(true)?, 403),
        ("a guest without a launch TCB", launched(false)?, 403),
        ("the owner", ours("ES384", owner)?, 404),
    ] {
        let bearer = format!("Bearer {jwt}");
        let answer = client
            .tls("GET", &path, &[("authorization", &bearer)], "")
            .await?;
        console!(
            "triton-kbs-keyd: test: resource with a token from {what}: {}",
            answer.status
        );
        if answer.status != want {
            return Err(Error::Supervise(format!(
                "test probe: token from {what}: status {}, want {want}: {}",
                answer.status, answer.body
            )));
        }
    }
    Ok(())
}

/// The P-521 key that a guest attests, as its `aa.toml` selects. Trustee encrypts each value to it.
struct Guest(p521::SecretKey);

/// A released value: a JWE in the flattened JSON form of RFC 7516, with fields in base64url.
#[derive(serde::Deserialize)]
struct Jwe {
    protected: String,
    encrypted_key: String,
    iv: String,
    ciphertext: String,
    tag: String,
}

#[derive(serde::Deserialize)]
struct JweHeader {
    alg: String,
    enc: String,
    epk: JwkEcKey,
}

impl Guest {
    fn new() -> Self {
        Self(p521::SecretKey::random(&mut rand_core::OsRng))
    }

    /// The EAR claim that names the key.
    fn runtime_data(&self) -> Result<serde_json::Value> {
        let mut key = serde_json::to_value(self.0.public_key().to_jwk())
            .map_err(|e| Error::Supervise(format!("test probe: the guest key: {e}")))?;
        key["alg"] = "ECDH-ES+A256KW".into();
        Ok(serde_json::json!({ "tee-pubkey": key }))
    }

    /// Decrypts a released value as the guest does.
    fn open(&self, body: &str) -> Result<Vec<u8>> {
        self.decrypt(body)
            .map_err(|e| Error::Supervise(format!("test probe: released value: {e:#}")))
    }

    fn decrypt(&self, body: &str) -> anyhow::Result<Vec<u8>> {
        let jwe: Jwe = serde_json::from_str(body)?;
        let header: JweHeader = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&jwe.protected)?)?;
        anyhow::ensure!(
            header.alg == "ECDH-ES+A256KW" && header.enc == "A256GCM",
            "{} with {}",
            header.alg,
            header.enc
        );
        let epk = p521::PublicKey::from_jwk(&header.epk).context("the ephemeral key")?;
        let shared = p521::ecdh::diffie_hellman(self.0.to_nonzero_scalar(), epk.as_affine());
        // RFC 7518 4.6.2: the algorithm, two empty party names and the key length in bits.
        let mut info = (header.alg.len() as u32).to_be_bytes().to_vec();
        info.extend_from_slice(header.alg.as_bytes());
        info.extend_from_slice(&[0; 8]);
        info.extend_from_slice(&256u32.to_be_bytes());
        let mut wrapping = [0u8; 32];
        concat_kdf::derive_key_into::<sha2_10::Sha256>(
            shared.raw_secret_bytes(),
            &info,
            &mut wrapping,
        )
        .map_err(|e| anyhow::anyhow!("the wrapping key: {e}"))?;
        let mut key = [0u8; 32];
        <aes_kw::KwAes256 as aes_kw::KeyInit>::new(&wrapping.into())
            .unwrap_key(&URL_SAFE_NO_PAD.decode(&jwe.encrypted_key)?, &mut key)
            .map_err(|e| anyhow::anyhow!("the wrapped key: {e}"))?;
        let mut sealed = URL_SAFE_NO_PAD.decode(&jwe.ciphertext)?;
        sealed.extend(URL_SAFE_NO_PAD.decode(&jwe.tag)?);
        let iv: [u8; 12] = URL_SAFE_NO_PAD
            .decode(&jwe.iv)?
            .try_into()
            .ok()
            .context("the length of the IV")?;
        let payload = Payload {
            msg: &sealed,
            aad: jwe.protected.as_bytes(),
        };
        aes_gcm::Aes256Gcm::new(&key.into())
            .decrypt(&iv.into(), payload)
            .map_err(|e| anyhow::anyhow!("the ciphertext: {e}"))
    }
}

/// Requires that the guest decrypts the value of the last put.
fn check_released(guest: &Guest, body: &str) -> Result<()> {
    if guest.open(body)? != PROBE_VALUE.as_bytes() {
        return Err(Error::Supervise(
            "test probe: the released value is not the one of the last put".into(),
        ));
    }
    console!(
        "triton-kbs-keyd: test: the stored secret reached its owner, who decrypts the value of the last put"
    );
    Ok(())
}

/// Reads the secret that the writer stored, with tokens shaped as the AS issues them: the owner's
/// guest gets the value as a JWE, another owner's guest 403, a missing tag 404, a bad token 401.
async fn released(client: &Client, keys: &DerivedKeys) -> Result<()> {
    let owner = writer_testing::TEST_OWNER;
    let stored = format!("/kbs/v0/resource/{owner}/secret/probe");
    let missing = format!("/kbs/v0/resource/{owner}/secret/absent");
    let unlisted = format!("/kbs/v0/resource/{owner}/secret/unlisted");
    let trusted = token::certificate(keys)?;
    let forged_key = crate::ratls::random_key()?;
    let forged = token::self_signed(&forged_key)?;
    let guest = Guest::new();
    let runtime_data = guest.runtime_data()?;
    for (what, key, cert, claim_owner, path, want) in [
        ("its owner", &keys.token, &trusted, owner, &stored, 200),
        (
            "another owner",
            &keys.token,
            &trusted,
            writer_testing::OTHER_OWNER,
            &stored,
            403,
        ),
        (
            "its owner, missing tag",
            &keys.token,
            &trusted,
            owner,
            &missing,
            404,
        ),
        (
            "its owner, a name outside its list",
            &keys.token,
            &trusted,
            owner,
            &unlisted,
            403,
        ),
        (
            "a foreign signer",
            &forged_key,
            &forged,
            owner,
            &stored,
            401,
        ),
    ] {
        let mut claims = ear(claim_owner)?;
        claims["submods"]["cpu0"]["ear_verifier_claims"]["runtime_data"] = runtime_data.clone();
        let bearer = format!("Bearer {}", mint(key, cert, &claims, "ES384")?);
        let answer = client
            .tls("GET", path, &[("authorization", &bearer)], "")
            .await?;
        console!(
            "triton-kbs-keyd: test: stored secret for {what}: {}",
            answer.status
        );
        if answer.status != want || answer.body.contains(PROBE_VALUE) {
            return Err(Error::Supervise(format!(
                "test probe: stored secret for {what}: status {}, want {want}",
                answer.status
            )));
        }
        if want == 200 {
            check_released(&guest, &answer.body)?;
        }
    }
    // The operator's registry credential goes to the owner's guest and to no other guest.
    let credential = format!("/kbs/v0/resource/triton-op/{owner}/registry-auth");
    let other_name = format!("/kbs/v0/resource/triton-op/{owner}/other");
    for (what, claim_owner, path, want) in [
        ("its owner", Some(owner), &credential, 200),
        (
            "another owner",
            Some(writer_testing::OTHER_OWNER),
            &credential,
            403,
        ),
        ("a guest without an owner", None, &credential, 403),
        (
            "its owner, another operator name",
            Some(owner),
            &other_name,
            403,
        ),
    ] {
        let mut claims = ear(claim_owner.unwrap_or(owner))?;
        let verified = &mut claims["submods"]["cpu0"]["ear_verifier_claims"];
        verified["runtime_data"] = runtime_data.clone();
        if claim_owner.is_none() {
            let removed = verified["init_data"]
                .as_object_mut()
                .and_then(|init| init.remove("triton.owner"));
            if removed.is_none() {
                return Err(Error::Supervise("test probe: no owner claim".into()));
            }
        }
        let bearer = format!("Bearer {}", mint(&keys.token, &trusted, &claims, "ES384")?);
        let answer = client
            .tls("GET", path, &[("authorization", &bearer)], "")
            .await?;
        console!(
            "triton-kbs-keyd: test: operator registry credential for {what}: {}",
            answer.status
        );
        let whole = want != 200 || guest.open(&answer.body)? == OPERATOR_VALUE.as_bytes();
        if answer.status != want || !whole {
            return Err(Error::Supervise(format!(
                "test probe: operator registry credential for {what}: status {}, want {want}",
                answer.status
            )));
        }
    }
    // Each hop takes a token up to the head limit of Trustee.
    for size in [20_000, MAX_TOKEN] {
        let mut claims = ear(owner)?;
        let verified = &mut claims["submods"]["cpu0"]["ear_verifier_claims"];
        verified["runtime_data"] = runtime_data.clone();
        let bare = mint(&keys.token, &trusted, &claims, "ES384")?.len();
        let policy = "x".repeat(size.saturating_sub(bare) * 3 / 4);
        claims["submods"]["cpu0"]["ear_verifier_claims"]["init_data"]["agent_policy_claims"] =
            policy.into();
        let bearer = format!("Bearer {}", mint(&keys.token, &trusted, &claims, "ES384")?);
        let answer = client
            .tls("GET", &credential, &[("authorization", &bearer)], "")
            .await?;
        console!(
            "triton-kbs-keyd: test: operator registry credential with a token of {size} bytes: {}",
            answer.status
        );
        if answer.status != 200 || guest.open(&answer.body)? != OPERATOR_VALUE.as_bytes() {
            return Err(Error::Supervise(format!(
                "test probe: a token of {size} bytes: status {}",
                answer.status
            )));
        }
    }
    // A value of the largest size comes out whole: the JWE holds every byte of it.
    let mut claims = ear(owner)?;
    claims["submods"]["cpu0"]["ear_verifier_claims"]["runtime_data"] = runtime_data.clone();
    let bearer = format!("Bearer {}", mint(&keys.token, &trusted, &claims, "ES384")?);
    let full = format!("/kbs/v0/resource/{owner}/secret/full");
    let answer = client
        .tls("GET", &full, &[("authorization", &bearer)], "")
        .await?;
    let cap = triton_kbs_writer::api::MAX_VALUE;
    if answer.status != 200 || guest.open(&answer.body)?.len() != cap {
        return Err(Error::Supervise(format!(
            "test probe: stored secret of {cap} bytes: status {}",
            answer.status
        )));
    }
    console!("triton-kbs-keyd: test: a stored secret of {cap} bytes reached its owner whole");
    clock().await?;
    guest_write(client, owner, &guest, &bearer).await
}

/// The clock follows a reference 5 ms ahead and refuses one an hour ahead. The test VM has no KVM
/// clock device, so CLOCK_MONOTONIC_RAW, which no slew changes, stands in for the host.
async fn clock() -> Result<()> {
    use crate::clock::{Step, follow, read};
    let io = |e| Error::Io("test probe: clock".into(), e);
    let real = || read(libc::CLOCK_REALTIME).map_err(io);
    let raw = || read(libc::CLOCK_MONOTONIC_RAW).map_err(io);
    let start = real()? - raw()?;
    let away = || Ok::<_, Error>(real()? - raw()? - start);
    let host = |ahead: i64| move || Ok(read(libc::CLOCK_MONOTONIC_RAW)? + start + ahead);
    let jump = follow(host(3_600_000_000)).map_err(io)?;
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let kept = away()?;
    let small = follow(host(5_000)).map_err(io)?;
    tokio::time::sleep(std::time::Duration::from_secs(14)).await;
    let moved = away()?;
    console!("triton-kbs-keyd: test: clock: {jump:?} moved {kept} us, {small:?} moved {moved} us");
    let refused = matches!(jump, Step::Refused(_)) && kept.abs() < 1_000;
    let slewed = matches!(small, Step::Slewed(_)) && (4_000..6_000).contains(&moved);
    if !refused || !slewed {
        return Err(Error::Supervise("test probe: the clock".into()));
    }
    console!("triton-kbs-keyd: test: the clock follows a small offset and refuses a jump");
    Ok(())
}

/// An attested guest stores a secret as `triton secret put --attested` does, and reads it back.
/// Trustee asks the writer for the key, in an image without system CA certificates.
async fn guest_write(client: &Client, owner: &str, guest: &Guest, bearer: &str) -> Result<()> {
    let grant = format!("/kbs/v0/resource/triton-guest/{owner}/from-guest");
    let granted = client
        .tls("GET", &grant, &[("authorization", bearer)], "")
        .await?;
    if granted.status != 200 {
        return Err(failed("guest write key", &granted));
    }
    let key = String::from_utf8(guest.open(&granted.body)?)
        .map_err(|_| Error::Supervise("test probe: the guest write key is not text".into()))?;
    let proof = writer_testing::guest_proof(&key, PROBE_VALUE.as_bytes());
    let path = format!("/triton/v1/resource/{owner}/secret/from-guest");
    let put = client
        .tls("PUT", &path, &[("authorization", &proof)], PROBE_VALUE)
        .await?;
    if put.status != 204 {
        return Err(failed("guest write", &put));
    }
    let stored = format!("/kbs/v0/resource/{owner}/secret/from-guest");
    let read = client
        .tls("GET", &stored, &[("authorization", bearer)], "")
        .await?;
    if read.status != 200 || guest.open(&read.body)? != PROBE_VALUE.as_bytes() {
        return Err(failed("the secret that the guest wrote", &read));
    }
    console!("triton-kbs-keyd: test: an attested guest stored a secret and read it back");
    Ok(())
}

/// About the largest token that Trustee's HTTP server takes. Its limit is 128 KiB for the head.
const MAX_TOKEN: usize = 130_000;

/// EAR claims as Trustee v0.23.0's AS issues them, for a listed chip at its floor.
fn ear(owner: &str) -> Result<serde_json::Value> {
    let bad = |e: serde_json::Error| Error::Config(e.to_string());
    let chips: std::collections::BTreeMap<String, Vec<String>> =
        serde_json::from_str(trustee::GUEST_CHIPS).map_err(bad)?;
    let launches = triton_attest::kata::measurements()?;
    let (chip, measurement) = chips
        .get("genoa")
        .and_then(|ids| ids.first())
        .zip(
            launches
                .first()
                .and_then(|(_, table)| table.values().next()),
        )
        .ok_or_else(|| Error::Config("no chip or measurement".into()))?;
    let f = triton_attest::tcb::floor(triton_attest::Product::Genoa, None);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Ok(serde_json::json!({
        "eat_profile": "tag:github.com,2023:veraison/ear",
        "iat": now,
        "exp": now + 300,
        "submods": {"cpu0": {
            "ear_status": "contraindicated",
            "ear_attester_claims": {"tee": "snp", "claims": {
                "chip_id": chip,
                "measurement": measurement,
                "policy_debug_allowed": false,
                "policy_migrate_ma": false,
                "reported_tcb_bootloader": f.bootloader,
                "reported_tcb_tee": f.tee,
                "reported_tcb_snp": f.snp,
                "reported_tcb_microcode": f.microcode,
                "launch_tcb_bootloader": f.bootloader,
                "launch_tcb_tee": f.tee,
                "launch_tcb_snp": f.snp,
                "launch_tcb_microcode": f.microcode,
                "cpuid_fam_id": 0x19,
                "cpuid_mod_id": 0x11,
            }},
            "ear_verifier_claims": {"init_data": {
                "triton.min-kata": "4.5.0",
                "triton.owner": owner,
                "triton.resources": "secret/probe,secret/absent,secret/full,secret/from-*",
            }},
        }},
    }))
}

/// The JWS algorithm of a P-256 key. The KBS must refuse it for the token key.
const OTHER_ALG: &str = "ES256";

/// A JWT with the AS's header: the public key as `jwk` with the certificate as `x5c`. The AS
/// names `ES384`. The signature is always ECDSA P-384 with SHA-384.
fn mint(
    key: &p384::SecretKey,
    cert: &[u8],
    claims: &serde_json::Value,
    alg: &str,
) -> Result<String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use p384::ecdsa::signature::Signer as _;
    use p384::ecdsa::{Signature, SigningKey};
    use p384::elliptic_curve::sec1::ToSec1Point as _;

    let point = key.public_key().to_sec1_point(false);
    let (x, y) = point
        .x()
        .zip(point.y())
        .ok_or_else(|| Error::Certificate("token key point".into()))?;
    let header = serde_json::json!({
        "alg": alg,
        "typ": "JWT",
        "jwk": {
            "kty": "EC", "crv": "P-384", "alg": alg,
            "x": URL_SAFE_NO_PAD.encode(x), "y": URL_SAFE_NO_PAD.encode(y),
            "x5c": [STANDARD.encode(cert)],
        },
    });
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let sig: Signature = SigningKey::from(key).sign(input.as_bytes());
    Ok(format!(
        "{input}.{}",
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    ))
}

fn now() -> i64 {
    triton_kbs_writer::api::system_clock()
}

fn bearer(claims: &Claims) -> String {
    format!("Bearer {}", writer_testing::ticket(claims))
}

/// The claims of a test ticket for the series that `client` reaches.
fn claims(client: &Client, owner: &str, iat: i64) -> Claims {
    Claims {
        aud: client.host.clone(),
        ..Claims::new(owner, iat)
    }
}

pub(super) enum WriterState {
    Starting,
    Ready,
}

impl WriterState {
    pub(super) async fn usage(&self, client: &Client) -> Result<String> {
        self.probe(async || {
            let ticket = bearer(&Claims {
                aud: client.host.clone(),
                ..Claims::usage(now())
            });
            let headers = [("authorization", ticket.as_str())];
            client.tls("GET", USAGE_PATH, &headers, "").await
        })
        .await
    }

    async fn probe(&self, mut request: impl AsyncFnMut() -> Result<Response>) -> Result<String> {
        let started = Instant::now();
        loop {
            let response = request().await?;
            if response.status == 200 {
                return Ok(response.body);
            }
            if matches!(self, Self::Ready) || started.elapsed() > READY_TIMEOUT {
                return Err(failed("the usage", &response));
            }
            sleep(Duration::from_millis(200)).await;
        }
    }
}

const USAGE_PATH: &str = "/triton/v1/usage";
const PROBE_VALUE: &str = "probe value";
/// The registry credential that the probe stores with the operator's ticket.
const OPERATOR_VALUE: &str = "the registry credential of the operator probe";
/// The value that the probe secret holds first. Its length differs from the one above.
const FIRST_VALUE: &str = "the first value of the probe secret";
/// The list that the writer probes leave: the probe secret and a secret of the largest size.
const STORED_LIST: &str =
    r#"{"resources":[{"type":"secret","tag":"full"},{"type":"secret","tag":"probe"}]}"#;

/// The usage of [`STORED_LIST`]: 256 KiB and the 11 bytes of the probe value.
const STORED_USAGE: &str =
    r#"{"accounts":[{"owner":"00000000-0000-4000-8000-000000000001","keys":2,"bytes":262155}]}"#;

/// Checks the writer through the TLS proxy with test tickets, and Trustee's admin ACL with the
/// per-boot admin token. The disk keeps `secret/probe` and `secret/full` for the next boot.
async fn writer(client: &Client, state_dir: &Path) -> Result<()> {
    let owner = writer_testing::TEST_OWNER;
    let list_path = format!("/triton/v1/resource/{owner}");
    let path = |kind: &str, tag: &str| format!("{list_path}/{kind}/{tag}");
    let auth = || bearer(&claims(client, owner, now()));
    let started = Instant::now();
    let listed = loop {
        match client
            .tls("GET", &list_path, &[("authorization", &auth())], "")
            .await
        {
            Ok(r) if r.status == 200 => break r,
            Ok(r) if started.elapsed() > READY_TIMEOUT => return Err(failed("writer list", &r)),
            Err(e) if started.elapsed() > READY_TIMEOUT => return Err(e),
            _ => sleep(Duration::from_secs(1)).await,
        }
    };
    console!("triton-kbs-keyd: test: writer list {}", listed.body);
    if listed.body.contains(r#"{"type":"secret","tag":"probe"}"#) {
        // Trustee's LocalFs keeps a resource as the file `repository/<owner>\x2F<type>\x2F<tag>`.
        let file = trustee::storage_dir(state_dir)
            .join("repository")
            .join(format!("{owner}\\x2Fsecret\\x2Fprobe"));
        let stored = std::fs::read(&file).map_err(|e| Error::Io(file.display().to_string(), e))?;
        if stored != PROBE_VALUE.as_bytes() {
            return Err(Error::Supervise(
                "test probe: the stored writer resource lost its value".into(),
            ));
        }
        console!(
            "triton-kbs-keyd: test: writer resource from an earlier boot survived the restart"
        );
    } else if super::boot_count(state_dir)? > 1 {
        return Err(Error::Supervise(
            "test probe: the writer resource of the earlier boot is gone".into(),
        ));
    }
    // A put replaces the value of a name from an earlier boot, and a delete removes the name.
    let a = auth();
    let h = [("authorization", a.as_str())];
    for tag in ["probe", "full", "from-guest"] {
        if listed
            .body
            .contains(&format!(r#"{{"type":"secret","tag":"{tag}"}}"#))
        {
            let r = client.tls("PUT", &path("secret", tag), &h, "new").await?;
            if r.status != 204 {
                return Err(failed("put to a name of an earlier boot", &r));
            }
            let r = client.tls("DELETE", &path("secret", tag), &h, "").await?;
            if r.status != 204 {
                return Err(failed("delete of a name of an earlier boot", &r));
            }
            console!(
                "triton-kbs-keyd: test: writer secret/{tag} of an earlier boot: put 204, delete 204"
            );
        }
    }
    let expect = |what: &str, r: &Response, status: u16| {
        console!("triton-kbs-keyd: test: writer {what} {}", r.status);
        if r.status == status {
            Ok(())
        } else {
            Err(failed(what, r))
        }
    };
    let r = client
        .tls("PUT", &path("registry", "auth"), &h, r#"{"auths":{}}"#)
        .await?;
    expect("put registry/auth", &r, 204)?;
    let r = client
        .tls("PUT", &path("secret", "probe"), &h, FIRST_VALUE)
        .await?;
    expect("put secret/probe", &r, 204)?;
    // A put to a stored name replaces its value.
    let r = client
        .tls("PUT", &path("secret", "probe"), &h, PROBE_VALUE)
        .await?;
    expect("put of another value to a stored name", &r, 204)?;
    let file = trustee::storage_dir(state_dir)
        .join("repository")
        .join(format!("{owner}\\x2Fsecret\\x2Fprobe"));
    let stored = std::fs::read(&file).map_err(|e| Error::Io(file.display().to_string(), e))?;
    if stored != PROBE_VALUE.as_bytes() {
        return Err(Error::Supervise(
            "test probe: a put to a stored name left another value".into(),
        ));
    }
    let r = client.tls("GET", &list_path, &h, "").await?;
    let want =
        r#"{"resources":[{"type":"registry","tag":"auth"},{"type":"secret","tag":"probe"}]}"#;
    if r.status != 200 || r.body != want {
        return Err(failed("writer list after writes", &r));
    }
    console!("triton-kbs-keyd: test: writer list after writes {}", r.body);
    // The two values as they were sent: `{"auths":{}}` and the probe value.
    let want = format!(r#"{{"accounts":[{{"owner":"{owner}","keys":2,"bytes":23}}]}}"#);
    let got = WriterState::Ready.usage(client).await?;
    if got != want {
        return Err(Error::Supervise(format!("test probe: the usage is {got}")));
    }
    for (what, auth, status) in [
        ("usage without a ticket", None, 401),
        ("usage with a customer ticket", Some(a.as_str()), 403),
    ] {
        let headers: Vec<_> = auth.map(|a| ("authorization", a)).into_iter().collect();
        let r = client.tls("GET", USAGE_PATH, &headers, "").await?;
        expect(what, &r, status)?;
    }

    let other = bearer(&claims(client, writer_testing::OTHER_OWNER, now()));
    let r = client
        .tls(
            "PUT",
            &path("secret", "probe"),
            &[("authorization", &other)],
            "x",
        )
        .await?;
    expect("put with another owner's ticket", &r, 403)?;
    // The operator's ticket stores the owner's registry credential and no other name.
    let operator = bearer(&Claims {
        scope: serde_json::json!(triton_kbs_writer::ticket::OPERATOR_SCOPE),
        ..claims(client, owner, now())
    });
    let op = [("authorization", operator.as_str())];
    let credential = format!("/triton/v1/resource/triton-op/{owner}/registry-auth");
    let r = client.tls("PUT", &credential, &op, OPERATOR_VALUE).await?;
    expect("operator put of the registry credential", &r, 204)?;
    let r = client.tls("PUT", &credential, &h, "x").await?;
    expect(
        "put of the registry credential with a customer ticket",
        &r,
        403,
    )?;
    let r = client.tls("DELETE", &credential, &h, "").await?;
    expect(
        "delete of the registry credential with a customer ticket",
        &r,
        403,
    )?;
    let r = client
        .tls("PUT", &path("secret", "probe"), &op, "x")
        .await?;
    expect("put of a secret with an operator ticket", &r, 403)?;
    let r = client.tls("GET", &list_path, &op, "").await?;
    expect("list with an operator ticket", &r, 403)?;
    let other_name = format!("/triton/v1/resource/triton-op/{owner}/other");
    let r = client.tls("PUT", &other_name, &op, "x").await?;
    expect("operator put of another operator name", &r, 404)?;
    let forged = format!(
        "Bearer {}",
        writer_testing::sign(
            &writer_testing::forged_key(),
            &writer_testing::header(writer_testing::TEST_KID),
            &claims(client, owner, now()).to_value(),
        )
    );
    let r = client
        .tls(
            "PUT",
            &path("secret", "probe"),
            &[("authorization", &forged)],
            "x",
        )
        .await?;
    expect("put with a forged ticket", &r, 401)?;
    // A ticket for the name without a series, and one for a series that this VM is not.
    let bare = "kbs.ontriton.io".to_owned();
    let foreign = if client.host == writer_testing::TEST_AUDIENCE {
        triton_attest::series::host_name(triton_attest::series::HOST_TEMPLATE, "zz")?
    } else {
        writer_testing::TEST_AUDIENCE.to_owned()
    };
    for (what, aud) in [
        ("put with a ticket for no series", bare),
        ("put with a ticket for another series", foreign),
    ] {
        let ticket = bearer(&Claims {
            aud,
            ..Claims::new(owner, now())
        });
        let r = client
            .tls(
                "PUT",
                &path("secret", "probe"),
                &[("authorization", &ticket)],
                "x",
            )
            .await?;
        expect(what, &r, 401)?;
    }
    let expired = bearer(&claims(client, owner, now() - 3600));
    let r = client
        .tls(
            "PUT",
            &path("secret", "probe"),
            &[("authorization", &expired)],
            "x",
        )
        .await?;
    expect("put with an expired ticket", &r, 401)?;
    let r = client
        .tls("PUT", &path("secret", "probe"), &[], "x")
        .await?;
    expect("put without a ticket", &r, 401)?;
    // One bound on the body, 256 KiB, in the proxy and the writer. No type has its own.
    let cap = triton_kbs_writer::api::MAX_VALUE;
    let big = "a".repeat(cap + 1);
    let r = client.tls("PUT", &path("secret", "big"), &h, &big).await?;
    expect("put of 256 KiB + 1", &r, 413)?;
    let r = client
        .tls("PUT", &path("secret", "full"), &h, &big[..cap])
        .await?;
    expect("put of 256 KiB", &r, 204)?;
    for bad in [
        path("Secret", "k"),
        path("secret", ".k"),
        path("secret", "a%23b"),
    ] {
        let r = client.tls("PUT", &bad, &h, "x").await?;
        expect("put of a name outside the grammar", &r, 404)?;
    }
    // Any type and any length is stored. A delete removes each, so the lists below stay.
    for (kind, tag, value) in [
        ("image-key", "default.aaaaaaaaaaaaaaaa", "k".repeat(33)),
        ("any-type.0_x", "0", String::new()),
    ] {
        let r = client.tls("PUT", &path(kind, tag), &h, &value).await?;
        expect(
            &format!("put {kind}/{tag} of {} bytes", value.len()),
            &r,
            204,
        )?;
        let r = client.tls("DELETE", &path(kind, tag), &h, "").await?;
        expect(&format!("delete {kind}/{tag}"), &r, 204)?;
    }

    // The admin token writes and lists, but reads no value and reaches no other admin path.
    let pem = std::fs::read_to_string(Path::new(config::ADMIN_DIR).join("writer.key"))
        .map_err(|e| Error::Io("writer.key".into(), e))?;
    let admin = triton_kbs_writer::admin::AdminKey::from_pem(&pem).map_err(Error::Config)?;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let token = admin.token(now());
    // Trustee verifies this token with the per-boot P-384 key. The 200 below proves ES384.
    let (head, sig) = (token.split('.').next(), token.rsplit('.').next());
    let decode = |part: Option<&str>| URL_SAFE_NO_PAD.decode(part.unwrap_or_default());
    let alg = decode(head)
        .ok()
        .and_then(|h| serde_json::from_slice::<serde_json::Value>(&h).ok())
        .and_then(|h| h["alg"].as_str().map(str::to_owned));
    if alg.as_deref() != Some("ES384") || decode(sig).map(|s| s.len()).ok() != Some(96) {
        return Err(Error::Supervise(
            "test probe: the admin token is not ES384".into(),
        ));
    }
    console!("triton-kbs-keyd: test: admin token alg ES384, signature 96 bytes");
    let token = format!("Bearer {token}");
    for (method, p, status) in [
        ("GET", "/kbs/v0/resource".to_string(), 200),
        ("GET", format!("/kbs/v0/resource/{owner}/secret/probe"), 401),
        ("POST", "/kbs/v0/resource-policy".to_string(), 401),
        ("GET", "/kbs/v0/resource-policy".to_string(), 401),
        ("POST", "/kbs/v0/attestation-policy".to_string(), 401),
        ("POST", "/kbs/v0/reference-value".to_string(), 401),
    ] {
        let r = client.trustee_with(method, &p, &token, "{}").await?;
        console!(
            "triton-kbs-keyd: test: admin token {method} {p}: trustee {}",
            r.status
        );
        if r.status != status {
            return Err(failed("admin token", &r));
        }
    }

    let r = client
        .tls("DELETE", &path("registry", "auth"), &h, "")
        .await?;
    expect("delete registry/auth", &r, 204)?;
    let r = client
        .tls("DELETE", &path("registry", "auth"), &h, "")
        .await?;
    expect("delete of a missing resource", &r, 204)?;
    let r = client.tls("GET", &list_path, &h, "").await?;
    if r.status != 200 || r.body != STORED_LIST {
        return Err(failed("writer list after delete", &r));
    }
    // The operator's credential is stored too, and it is in no total.
    let got = WriterState::Ready.usage(client).await?;
    if got != STORED_USAGE {
        return Err(Error::Supervise(format!("test probe: the usage is {got}")));
    }
    console!("triton-kbs-keyd: test: writer usage {got}");
    console!("triton-kbs-keyd: test: writer probes passed");
    Ok(())
}

/// Kills the writer. The new writer holds nothing of its own and lists Trustee's store.
async fn writer_restart(client: &Client) -> Result<()> {
    let owner = writer_testing::TEST_OWNER;
    let bad = |why: &str| Error::Supervise(format!("test probe: writer restart: {why}"));
    let list_path = format!("/triton/v1/resource/{owner}");
    let auth = || bearer(&claims(client, owner, now()));
    let pid = super::confined::pid_of(confine::WRITER_BINARY)
        .ok_or_else(|| bad("the writer is not running"))?;
    // SAFETY: kill takes a pid and a signal number.
    if unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) } != 0 {
        return Err(Error::Io(
            "kill the writer".into(),
            std::io::Error::last_os_error(),
        ));
    }
    let started = Instant::now();
    loop {
        let listed = client
            .tls("GET", &list_path, &[("authorization", &auth())], "")
            .await;
        match listed {
            Ok(r) if r.status == 200 && r.body == STORED_LIST => break,
            Ok(r) if started.elapsed() > READY_TIMEOUT => {
                return Err(failed("writer list after its restart", &r));
            }
            Err(e) if started.elapsed() > READY_TIMEOUT => return Err(e),
            _ => sleep(Duration::from_millis(500)).await,
        }
    }
    if super::confined::pid_of(confine::WRITER_BINARY).is_none_or(|new| new == pid) {
        return Err(bad("no new writer process"));
    }
    console!("triton-kbs-keyd: test: the writer restarted and lists Trustee's store");
    Ok(())
}

/// Whether the writer lists the probe secret for its owner.
pub(super) async fn lists_secret(client: &Client) -> Result<bool> {
    let owner = writer_testing::TEST_OWNER;
    let ticket = bearer(&claims(client, owner, now()));
    let path = format!("/triton/v1/resource/{owner}");
    let headers = [("authorization", ticket.as_str())];
    let answer = client.tls("GET", &path, &headers, "").await?;
    Ok(answer.status == 200 && answer.body.contains(r#""tag":"probe""#))
}

/// The status of a put of the probe secret with its own value, or of its delete.
pub(super) async fn change_secret(client: &Client, method: &str) -> Result<u16> {
    let owner = writer_testing::TEST_OWNER;
    let ticket = bearer(&claims(client, owner, now()));
    let path = format!("/triton/v1/resource/{owner}/secret/probe");
    let headers = [("authorization", ticket.as_str())];
    let answer = client.tls(method, &path, &headers, PROBE_VALUE).await?;
    Ok(answer.status)
}

const PROBE_NONCE: [u8; 32] = [0x6e; 32];

pub(super) fn evidence_path() -> String {
    format!("{}?nonce={}", evidence::PATH, hex::encode(PROBE_NONCE))
}

/// The test chain's allowlist for this build.
fn allowlist() -> Result<Allowlist> {
    let fields = testing::ReportFields::default();
    Ok(Allowlist::from_json(
        format!(
            r#"{{"version":1,"releases":[{{"release":"{RELEASE}","measurement":"{}","policy":"{:#x}"}}]}}"#,
            hex::encode(fields.measurement),
            fields.policy
        )
        .as_bytes(),
    )?)
}

fn expectations<'a>(allowlist: &'a Allowlist) -> Expectations<'a> {
    Expectations {
        min_tcb: testing::TCB,
        allowlist,
        report_data: [0; 64],
        host_data: [0; 32],
        vmpl: 0,
    }
}

/// Verifies the live leaf against a served genesis doc as the CLI does, with the test chain.
fn check_genesis(body: &[u8], leaf: &[u8]) -> Result<()> {
    let allow = allowlist()?;
    let expect = expectations(&allow);
    let doc = GenesisDoc::from_canonical_json(body)?;
    verify_leaf_for_genesis(leaf, &doc, &expect, &testing::roots())?;
    Ok(())
}

/// Verifies an evidence answer as the CLI does: the report binds the nonce and the binding doc,
/// and the binding doc names the key of the leaf that served it.
pub(super) fn check_evidence(answer: &Response) -> Result<()> {
    use base64::Engine as _;
    use x509_cert::der::{DecodePem as _, Encode as _};
    let bad = |e: String| Error::Supervise(format!("test probe: evidence: {e}"));
    let parsed: EvidenceResponse =
        serde_json::from_str(&answer.body).map_err(|e| bad(e.to_string()))?;
    let report = base64::engine::general_purpose::STANDARD
        .decode(&parsed.report)
        .map_err(|e| bad(e.to_string()))?;
    let vcek = x509_cert::Certificate::from_pem(parsed.vcek_pem.as_bytes())
        .and_then(|c| c.to_der())
        .map_err(|e| bad(e.to_string()))?;
    let allow = allowlist()?;
    verify_evidence(
        &report,
        &vcek,
        parsed.binding.as_bytes(),
        &PROBE_NONCE,
        &answer.leaf,
        &expectations(&allow),
        &testing::roots(),
    )?;
    Ok(())
}

/// Kills the front. The supervisor starts a new one, which serves a new leaf from the same CA,
/// and the genesis doc and fresh evidence verify against it.
async fn restart(client: &Client) -> Result<()> {
    let before = client.tls("GET", genesis::PATH, &[], "").await?;
    let pid = super::confined::pid_of(confine::FRONT_BINARY)
        .ok_or_else(|| Error::Supervise("test probe: the front is not running".into()))?;
    // SAFETY: kill takes a pid and a signal number.
    if unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) } != 0 {
        return Err(Error::Io(
            "kill the front".into(),
            std::io::Error::last_os_error(),
        ));
    }
    let started = Instant::now();
    let after = loop {
        match client.tls("GET", genesis::PATH, &[], "").await {
            Ok(r) if r.status == 200 && r.leaf != before.leaf => break r,
            Ok(_) | Err(_) if started.elapsed() > REQUEST_TIMEOUT => {
                return Err(Error::Supervise(
                    "test probe: no new leaf after the front was killed".into(),
                ));
            }
            _ => sleep(Duration::from_millis(200)).await,
        }
    };
    if after.body != before.body {
        return Err(Error::Supervise(
            "test probe: the genesis doc changed with the front".into(),
        ));
    }
    check_genesis(after.body.as_bytes(), &after.leaf)?;
    let evidence = client.tls("GET", &evidence_path(), &[], "").await?;
    if evidence.status != 200 || evidence.leaf != after.leaf {
        return Err(failed("evidence after the restart", &evidence));
    }
    check_evidence(&evidence)?;
    if super::confined::pid_of(confine::FRONT_BINARY).is_none_or(|new| new == pid) {
        return Err(Error::Supervise("test probe: no new front process".into()));
    }
    console!(
        "triton-kbs-keyd: test: the front restarted with a new leaf from the same CA; genesis \
         and evidence verified"
    );
    Ok(())
}

pub(super) struct Response {
    pub(super) status: u16,
    head: String,
    pub(super) body: String,
    /// The leaf certificate of the TLS connection. Empty for a plain request.
    pub(super) leaf: Vec<u8>,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }
}

/// The port of a compiled listener address.
fn port_of(address: &str) -> Result<u16> {
    let address: std::net::SocketAddr = address
        .parse()
        .map_err(|e| Error::Supervise(format!("test probe: {address}: {e}")))?;
    Ok(address.port())
}

pub(super) struct Client {
    port: u16,
    /// The name that the leaf must carry: the host of this series.
    host: String,
    connector: TlsConnector,
}

impl Client {
    fn new(port: u16, ca: &[u8], host: &str) -> Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.to_vec()))
            .map_err(|e| Error::Tls(e.to_string()))?;
        let config = rustls::ClientConfig::builder_with_provider(triton_kbs_front::tls::provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Tls(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            port,
            host: host.to_owned(),
            connector: TlsConnector::from(Arc::new(config)),
        })
    }

    /// One request over TLS to the listener of this client, checked against the KBS CA.
    pub(super) async fn tls(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Result<Response> {
        let io = |e| Error::Io("test probe".into(), e);
        let name =
            ServerName::try_from(self.host.clone()).map_err(|e| Error::Tls(e.to_string()))?;
        let exchange = async {
            let tcp = TcpStream::connect(("127.0.0.1", self.port))
                .await
                .map_err(io)?;
            let stream = self.connector.connect(name, tcp).await.map_err(io)?;
            let leaf = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first())
                .map(|leaf| leaf.to_vec())
                .ok_or_else(|| Error::Tls("the server sent no certificate".into()))?;
            let mut response = exchange(stream, method, path, headers, body).await?;
            response.leaf = leaf;
            Ok(response)
        };
        timeout(REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| Error::Supervise(format!("test probe: {method} {path} timed out")))?
    }

    /// One plain HTTP request straight to Trustee on loopback.
    async fn trustee(&self, method: &str, path: &str, body: &str) -> Result<Response> {
        self.trustee_headers(method, path, &[], body).await
    }

    /// One plain HTTP request to Trustee on loopback with an `Authorization` header.
    async fn trustee_with(
        &self,
        method: &str,
        path: &str,
        auth: &str,
        body: &str,
    ) -> Result<Response> {
        self.trustee_headers(method, path, &[("authorization", auth)], body)
            .await
    }

    async fn trustee_headers(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Result<Response> {
        let io = |e| Error::Io("test probe".into(), e);
        let exchange = async {
            let tcp = TcpStream::connect(TRUSTEE).await.map_err(io)?;
            exchange(tcp, method, path, headers, body).await
        };
        timeout(REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| Error::Supervise(format!("test probe: {method} {path} timed out")))?
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Result<Response> {
    let io = |e| Error::Io("test probe".into(), e);
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: kbs.ontriton.io\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).await.map_err(io)?;
    let mut raw = Vec::new();
    // A TLS peer may close without close_notify after the full response; keep what arrived.
    let read = stream.read_to_end(&mut raw).await;
    if raw.is_empty() {
        read.map_err(io)?;
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| Error::Supervise(format!("test probe: {method} {path}: no status line")))?;
    Ok(Response {
        status,
        head: head.to_owned(),
        body: body.to_owned(),
        leaf: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use p256::ecdsa::signature::Signer as _;
    use p256::elliptic_curve::sec1::ToSec1Point as _;

    #[tokio::test]
    async fn only_a_starting_writer_gets_a_second_usage_request() {
        use super::{Response, WriterState};

        for state in [WriterState::Ready, WriterState::Starting] {
            let mut statuses = [500, 200].into_iter();
            let result = state
                .probe(async || {
                    Ok(Response {
                        status: statuses.next().unwrap(),
                        head: String::new(),
                        body: "totals".into(),
                        leaf: Vec::new(),
                    })
                })
                .await;
            match state {
                WriterState::Ready => {
                    assert!(result.unwrap_err().to_string().contains("status 500"));
                    assert_eq!(statuses.next(), Some(200));
                }
                WriterState::Starting => assert_eq!(result.unwrap(), "totals"),
            }
        }
    }

    /// The boot test's P-256 token: a valid ES256 JWT with the AS's header shape, from a P-256
    /// key with its own token certificate. Write it after a format change:
    /// `TRITON_KBS_FIXTURES=kbs/triton-kbs-keyd/src/test_boot cargo test -p triton-kbs-keyd --features insecure-test-boot the_p256_token`
    #[test]
    fn the_p256_token_fixture_is_current() {
        let (cert, _, key) = crate::tests::p256_certificate();
        let point = key.public_key().to_sec1_point(false);
        let (x, y) = point.x().zip(point.y()).unwrap();
        let header = serde_json::json!({
            "alg": super::OTHER_ALG,
            "typ": "JWT",
            "jwk": {
                "kty": "EC", "crv": "P-256", "alg": super::OTHER_ALG,
                "x": URL_SAFE_NO_PAD.encode(x), "y": URL_SAFE_NO_PAD.encode(y),
                "x5c": [STANDARD.encode(cert)],
            },
        });
        let claims = serde_json::json!({
            "eat_profile": "tag:github.com,2023:veraison/ear",
            "iat": 0,
            "exp": 253_402_300_799u64,
            "submods": {},
        });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let sig: p256::ecdsa::Signature =
            p256::ecdsa::SigningKey::from(&key).sign(input.as_bytes());
        let token = format!("{input}.{}\n", URL_SAFE_NO_PAD.encode(sig.to_bytes()));
        if let Ok(dir) = std::env::var("TRITON_KBS_FIXTURES") {
            std::fs::write(std::path::Path::new(&dir).join("p256-token.jwt"), &token).unwrap();
        }
        assert_eq!(super::OTHER_CURVE_TOKEN, token);
    }
}
