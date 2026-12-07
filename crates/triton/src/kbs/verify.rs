//! `triton kbs verify`: fetches the genesis record over TLS, verifies it and every RA-TLS leaf
//! that the connection presented, then checks the genesis hash against the pin.
//! All parsing and crypto checks come from `triton-attest`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context as _, bail};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use triton_attest::allowlist::check_release_tag;
use triton_attest::genesis::{MAX_RECORD_LEN, MAX_VCEK_LEN, kds_vcek_urls, parse_pin};
use triton_attest::{
    Allowlist, AllowlistEntry, Expectations, GenesisRecord, GuestPolicy, Revocations, Roots, Tcb,
    check_server_name, verify_leaf_for_genesis,
};

use crate::machine::{attest, config};

/// The public KBS endpoint.
pub const DEFAULT_URL: &str = "https://kbs.ontriton.io";
/// The path where the KBS serves its genesis record.
pub const GENESIS_PATH: &str = "/.well-known/triton-kbs/genesis";
const TIMEOUT: Duration = Duration::from_secs(30);

#[derive(clap::Args)]
pub struct Args {
    /// KBS base URL.
    #[arg(long, env = "TRITON_KBS_URL", default_value = DEFAULT_URL)]
    url: String,
    /// Allowed KBS MEASUREMENTs: an allowlist.json, or a KBS release's measurements.json with --release.
    #[arg(long)]
    measurements: PathBuf,
    /// The release tag of a KBS release's measurements.json, such as kbs-v0.1.0.
    #[arg(long)]
    release: Option<String>,
    /// Revoked KBS releases, as revocations.json.
    #[arg(long)]
    revocations: Option<PathBuf>,
    /// Lowest acceptable reported TCB, such as `bl=3,tee=2,snp=6,ucode=98`.
    #[arg(long, default_value_t = attest::DEFAULT_MIN_TCB, value_parser = attest::parse_min_tcb)]
    min_tcb: Tcb,
    /// The pinned genesis hash, 128 hex characters. It overrides `kbs_genesis` in the config file.
    #[arg(long, env = "TRITON_KBS_GENESIS")]
    genesis: Option<String>,
    /// With no pin, trust this genesis on first use and save its hash to the config file.
    #[arg(long)]
    tofu: bool,
    /// Print JSON instead of text.
    #[arg(long)]
    json: bool,
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let path = config::path()?;
    let file = config::load(&path)?;
    let pin = match args.genesis.as_deref().filter(|g| !g.is_empty()) {
        Some(p) => Some(parse_pin(p).context("--genesis")?),
        None => match &file.kbs_genesis {
            Some(p) => {
                Some(parse_pin(p).with_context(|| format!("kbs_genesis in {}", path.display()))?)
            }
            None => None,
        },
    };
    let raw = std::fs::read(&args.measurements)
        .with_context(|| format!("read {}", args.measurements.display()))?;
    let allowlist = load_allowlist(&raw, args.release.as_deref())
        .with_context(|| format!("parse {}", args.measurements.display()))?;
    let revocations = match &args.revocations {
        Some(p) => {
            let raw = std::fs::read(p).with_context(|| format!("read {}", p.display()))?;
            Revocations::from_json(&raw).with_context(|| format!("parse {}", p.display()))?
        }
        None => Revocations::default(),
    };
    let expect = expectations(&allowlist, &revocations, args.min_tcb);

    let url = args.url.trim_end_matches('/').to_owned();
    let (body, leaves) = fetch(&url).await?;
    check_host(&url, &leaves)?;
    let record = GenesisRecord::from_json(&body).context("parse the genesis record")?;
    let kds = match record.vcek {
        Some(_) => None,
        None => Some(fetch_kds_vcek(&record.report).await?),
    };
    let mut checked = check(&body, kds.as_deref(), &leaves, &expect, &Roots::pinned()?)?;
    checked.url = url;
    let action = check_pin(&checked.genesis, pin.as_ref(), args.tofu, &path)?;
    checked.pin = match action {
        PinAction::Matched => "matched".into(),
        PinAction::Trust => {
            save_pin(&path, &checked.genesis)?;
            format!("trusted on first use and saved to {}", path.display())
        }
    };
    if args.json {
        println!("{}", serde_json::to_string_pretty(&checked)?);
    } else {
        print!("{}", render(&checked));
    }
    Ok(())
}

/// What a KBS verifier requires of every report: HOST_DATA zero and VMPL 0.
pub fn expectations<'a>(
    allowlist: &'a Allowlist,
    revocations: &'a Revocations,
    min_tcb: Tcb,
) -> Expectations<'a> {
    Expectations {
        min_tcb,
        allowlist,
        revocations,
        report_data: [0; 64],
        host_data: [0; 32],
        vmpl: 0,
    }
}

/// A KBS release's `measurements.json`: one MEASUREMENT per vCPU type and the launch policy.
#[derive(Deserialize)]
struct ImageMeasurements {
    measurements: BTreeMap<String, String>,
    launch: Launch,
}

#[derive(Deserialize)]
struct Launch {
    policy: GuestPolicy,
}

/// Reads an `allowlist.json`, or a release's `measurements.json` for the tag `release`.
pub fn load_allowlist(raw: &[u8], release: Option<&str>) -> anyhow::Result<Allowlist> {
    let value: serde_json::Value = serde_json::from_slice(raw)?;
    if value.get("releases").is_some() {
        if release.is_some() {
            bail!("--release applies only to a KBS release's measurements.json");
        }
        return Ok(Allowlist::from_json(raw)?);
    }
    let release = release
        .context("a measurements.json names no release: pass --release with its kbs-v tag")?;
    check_release_tag(release)?;
    let image: ImageMeasurements =
        serde_json::from_value(value).context("not an allowlist.json or a measurements.json")?;
    image.launch.policy.check_confidential()?;
    let mut releases = Vec::new();
    for (cpu, m) in &image.measurements {
        let mut measurement = [0u8; 48];
        if m.len() != 96 || m.bytes().any(|b| b.is_ascii_uppercase()) {
            bail!("the {cpu} MEASUREMENT is not 96 lowercase hex characters");
        }
        hex::decode_to_slice(m, &mut measurement)
            .with_context(|| format!("the {cpu} MEASUREMENT"))?;
        releases.push(AllowlistEntry {
            release: release.to_owned(),
            measurement,
            policy: image.launch.policy,
        });
    }
    if releases.is_empty() {
        bail!("the measurements.json holds no MEASUREMENT");
    }
    Ok(Allowlist {
        version: 1,
        releases,
    })
}

/// One verified RA-TLS leaf of the live endpoint.
#[derive(Debug, Serialize)]
pub struct Live {
    pub release: String,
    pub measurement: String,
    pub tcb: String,
}

/// The result of a successful verification.
#[derive(Debug, Serialize)]
pub struct Checked {
    pub url: String,
    /// The genesis hash: SHA-512 of the genesis doc, and the genesis report's REPORT_DATA.
    pub genesis: String,
    pub genesis_id: String,
    pub genesis_release: String,
    pub genesis_measurement: String,
    pub genesis_tcb: String,
    pub product: String,
    pub chip_id: String,
    /// Where the VCEK came from: the record (the host's certificate table) or AMD KDS.
    pub vcek_source: String,
    pub live: Vec<Live>,
    pub pin: String,
}

/// Verifies the genesis record, then every leaf against the genesis identity. `kds_vcek` is
/// the VCEK from AMD KDS, for a record that carries none.
pub fn check(
    record_json: &[u8],
    kds_vcek: Option<&[u8]>,
    leaves: &[Vec<u8>],
    expect: &Expectations<'_>,
    roots: &Roots,
) -> anyhow::Result<Checked> {
    let record = GenesisRecord::from_json(record_json).context("parse the genesis record")?;
    let (vcek, vcek_source) = match (&record.vcek, kds_vcek) {
        (Some(v), _) => (v.as_slice(), "host certificate table"),
        (None, Some(v)) => (v, "AMD KDS"),
        (None, None) => bail!("the genesis record carries no VCEK and none came from AMD KDS"),
    };
    let genesis = record
        .verify_with_vcek(vcek, expect, roots)
        .context("verify the genesis record")?;
    if leaves.is_empty() {
        bail!("the KBS presented no TLS certificate");
    }
    let mut live = Vec::new();
    for leaf in leaves {
        let (v, _) = verify_leaf_for_genesis(leaf, &record.doc, expect, roots)
            .context("verify the live RA-TLS certificate against the genesis identity")?;
        live.push(Live {
            release: v.release,
            measurement: hex::encode(v.measurement),
            tcb: v.tcb.to_string(),
        });
    }
    Ok(Checked {
        url: String::new(),
        genesis: hex::encode(record.hash()?),
        genesis_id: record.doc.genesis_id.clone(),
        genesis_release: genesis.release,
        genesis_measurement: hex::encode(genesis.measurement),
        genesis_tcb: genesis.tcb.to_string(),
        product: genesis.product.to_string(),
        chip_id: hex::encode(genesis.chip_id),
        vcek_source: vcek_source.into(),
        live,
        pin: String::new(),
    })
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

/// What to do with the pin after the record verified.
#[derive(Debug, PartialEq, Eq)]
pub enum PinAction {
    Matched,
    /// No pin, and the caller asked to trust on first use.
    Trust,
}

/// Compares the verified genesis hash with the pin. With no pin it fails unless `tofu` is set.
pub fn check_pin(
    genesis: &str,
    pin: Option<&[u8; 64]>,
    tofu: bool,
    config: &Path,
) -> anyhow::Result<PinAction> {
    match pin {
        Some(p) if hex::encode(p) == genesis => Ok(PinAction::Matched),
        Some(p) => bail!(
            "the KBS genesis {genesis} is not the pinned genesis {}: this KBS has another identity",
            hex::encode(p)
        ),
        None if tofu => Ok(PinAction::Trust),
        None => bail!(
            "no genesis pin. The verified KBS genesis is {genesis}. Compare it with the published \
             value, then pass --genesis {genesis} or put kbs_genesis = \"{genesis}\" in {}. \
             --tofu trusts it on first use",
            config.display()
        ),
    }
}

/// Appends `kbs_genesis` to the config file and creates the file with mode 0600 if needed.
/// It holds an exclusive lock and re-reads the pin first, so concurrent first runs never write
/// two keys. Another pinned genesis is an error; the same one is left as it is.
pub fn save_pin(path: &Path, genesis: &str) -> anyhow::Result<()> {
    use std::io::Write as _;
    parse_pin(genesis)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    file.lock()
        .with_context(|| format!("lock {}", path.display()))?;
    match config::load(path)?.kbs_genesis {
        Some(p) if p == genesis => return Ok(()),
        Some(p) => bail!(
            "{} already pins the KBS genesis {p}, not {genesis}: this KBS has another identity",
            path.display()
        ),
        None => {}
    }
    writeln!(file, "\nkbs_genesis = \"{genesis}\"")
        .and_then(|()| file.sync_all())
        .with_context(|| format!("write {}", path.display()))
}

pub fn render(c: &Checked) -> String {
    let mut out = format!(
        "url          {}\ngenesis      {}\ngenesis id   {}\nrelease      {} at genesis\nmeasurement  {}\ntcb          {}\nchip         {} {}\nvcek         from the {}\n",
        c.url,
        c.genesis,
        c.genesis_id,
        c.genesis_release,
        c.genesis_measurement,
        c.genesis_tcb,
        c.product,
        c.chip_id,
        c.vcek_source
    );
    for l in &c.live {
        out.push_str(&format!(
            "live         {} measurement {} tcb {}: signed by the genesis CA\n",
            l.release, l.measurement, l.tcb
        ));
    }
    out.push_str(&format!("pin          {}\n", c.pin));
    out
}

/// Fetches the VCEK for a report from AMD KDS. It tries each product that fits the report and
/// retries rate limits and server errors. The caller checks the VCEK against the pinned roots.
async fn fetch_kds_vcek(report: &[u8]) -> anyhow::Result<Vec<u8>> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .timeout(TIMEOUT)
        .build()?;
    for url in kds_vcek_urls(report)? {
        for attempt in 1..=3u32 {
            let response = client
                .get(&url)
                .send()
                .await
                .with_context(|| format!("GET {url}"))?;
            let status = response.status();
            if status == reqwest::StatusCode::NOT_FOUND {
                break;
            }
            if status.is_success() {
                let body = response.bytes().await?;
                if body.is_empty() || body.len() > MAX_VCEK_LEN {
                    bail!("GET {url}: a VCEK of {} bytes", body.len());
                }
                return Ok(body.to_vec());
            }
            let retry =
                status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error();
            if !retry || attempt == 3 {
                bail!("GET {url}: {status}");
            }
            tokio::time::sleep(Duration::from_secs(2u64.pow(attempt))).await;
        }
    }
    bail!("AMD KDS has no VCEK for this report's chip and TCB")
}

/// Fetches the genesis record and returns it with every leaf certificate the server presented.
async fn fetch(url: &str) -> anyhow::Result<(Vec<u8>, Vec<Vec<u8>>)> {
    if !url.starts_with("https://") {
        bail!("the KBS URL {url:?} must start with https://");
    }
    let capture = Arc::new(CaptureLeaves::new());
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .dangerous()
    .with_custom_certificate_verifier(capture.clone())
    .with_no_client_auth();
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .timeout(TIMEOUT)
        .build()?;
    let target = format!("{url}{GENESIS_PATH}");
    let mut response = client
        .get(&target)
        .send()
        .await
        .with_context(|| format!("GET {target}"))?;
    if !response.status().is_success() {
        bail!("GET {target}: {}", response.status());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_RECORD_LEN {
            bail!("the genesis record is larger than {MAX_RECORD_LEN} bytes");
        }
    }
    Ok((body, capture.take()))
}

/// Accepts any server certificate for the handshake and records it. The caller then verifies
/// each recorded leaf against the attested genesis identity before it trusts the answer.
/// Handshake signatures are still checked against the presented key.
#[derive(Debug)]
struct CaptureLeaves {
    leaves: Mutex<Vec<Vec<u8>>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl CaptureLeaves {
    fn new() -> Self {
        Self {
            leaves: Mutex::new(Vec::new()),
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }

    fn take(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.leaves.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl ServerCertVerifier for CaptureLeaves {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.leaves
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(end_entity.to_vec());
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
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use triton_attest::testing;

    /// A record, a leaf from the same TMK and a leaf from another TMK, from the test AMD chain.
    /// `write_cli_fixtures` in triton-kbs-init writes them.
    const GENESIS: &[u8] = include_bytes!("testdata/genesis.json");
    const LEAF: &[u8] = include_bytes!("testdata/leaf.der");
    const OTHER_LEAF: &[u8] = include_bytes!("testdata/other-leaf.der");
    const RELEASE: &str = "kbs-v0.1.0";

    fn allowlist(measurement: [u8; 48]) -> Allowlist {
        let json = format!(
            r#"{{"version":1,"releases":[{{"release":"{RELEASE}","measurement":"{}","policy":"0x30000"}}]}}"#,
            hex::encode(measurement)
        );
        load_allowlist(json.as_bytes(), None).unwrap()
    }

    fn run_check(record: &[u8], leaves: &[&[u8]], allow: &Allowlist) -> anyhow::Result<Checked> {
        let none = Revocations::default();
        let leaves: Vec<Vec<u8>> = leaves.iter().map(|l| l.to_vec()).collect();
        check(
            record,
            None,
            &leaves,
            &expectations(allow, &none, testing::TCB),
            &testing::roots(),
        )
    }

    fn good_allowlist() -> Allowlist {
        allowlist(testing::ReportFields::default().measurement)
    }

    /// The fixture record with one JSON field changed by `f`.
    fn edited(f: impl Fn(&mut serde_json::Map<String, serde_json::Value>)) -> Vec<u8> {
        let mut v: serde_json::Value = serde_json::from_slice(GENESIS).unwrap();
        f(v.as_object_mut().unwrap());
        serde_json::to_vec(&v).unwrap()
    }

    #[test]
    fn a_good_record_and_leaf_verify() {
        let c = run_check(GENESIS, &[LEAF], &good_allowlist()).unwrap();
        let record = GenesisRecord::from_json(GENESIS).unwrap();
        assert_eq!(c.genesis, hex::encode(record.hash().unwrap()));
        assert_eq!(c.genesis_release, RELEASE);
        assert_eq!(c.live.len(), 1);
        assert_eq!(c.live[0].release, RELEASE);
        let text = render(&c);
        assert!(text.contains(&format!("genesis      {}\n", c.genesis)));
    }

    #[test]
    fn the_leaf_must_name_the_host_of_the_url() {
        let leaves = [LEAF.to_vec()];
        check_host("https://kbs.ontriton.io", &leaves).unwrap();
        check_host("https://KBS.ontriton.io:443/", &leaves).unwrap();
        check_host("https://10.43.0.51:8443", &leaves).unwrap();
        for url in [
            "https://other.ontriton.io",
            "https://10.43.0.52",
            "https://[::1]",
        ] {
            let err = check_host(url, &leaves).unwrap_err();
            assert!(format!("{err:#}").contains("does not name"), "{err:#}");
        }
        check_host("https://kbs.example.org", &[]).unwrap();
    }

    #[test]
    fn the_pinned_amd_roots_reject_the_test_chain() {
        let allow = good_allowlist();
        let none = Revocations::default();
        let err = check(
            GENESIS,
            None,
            &[LEAF.to_vec()],
            &expectations(&allow, &none, testing::TCB),
            &Roots::pinned().unwrap(),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("VCEK"), "{err:#}");
    }

    #[test]
    fn a_wrong_measurement_fails() {
        let err = run_check(GENESIS, &[LEAF], &allowlist([0x22; 48])).unwrap_err();
        assert!(
            format!("{err:#}").contains("not in the allowlist"),
            "{err:#}"
        );
    }

    #[test]
    fn a_bad_report_signature_fails() {
        let record = edited(|m| {
            let mut report = URL_SAFE_NO_PAD
                .decode(m["report"].as_str().unwrap())
                .unwrap();
            report[0x90] ^= 1;
            m.insert("report".into(), URL_SAFE_NO_PAD.encode(report).into());
        });
        let err = run_check(&record, &[LEAF], &good_allowlist()).unwrap_err();
        assert!(format!("{err:#}").contains("signature"), "{err:#}");
    }

    #[test]
    fn a_doc_that_the_report_does_not_bind_fails() {
        let record = edited(|m| {
            let doc = m["doc"].as_str().unwrap();
            let id = &doc[doc.find("genesis_id\":\"").unwrap() + 13..][..32];
            m.insert("doc".into(), doc.replace(id, &"0".repeat(32)).into());
        });
        let err = run_check(&record, &[LEAF], &good_allowlist()).unwrap_err();
        assert!(format!("{err:#}").contains("REPORT_DATA"), "{err:#}");
    }

    #[test]
    fn a_leaf_from_another_ca_fails() {
        let err = run_check(GENESIS, &[OTHER_LEAF], &good_allowlist()).unwrap_err();
        assert!(format!("{err:#}").contains("genesis CA"), "{err:#}");
        let err = run_check(GENESIS, &[LEAF, OTHER_LEAF], &good_allowlist()).unwrap_err();
        assert!(format!("{err:#}").contains("genesis CA"), "{err:#}");
        assert!(run_check(GENESIS, &[], &good_allowlist()).is_err());
    }

    #[test]
    fn malformed_records_fail() {
        for bad in [
            edited(|m| {
                m.insert("extra".into(), 1.into());
            }),
            b"{}".to_vec(),
            vec![b' '; MAX_RECORD_LEN + 1],
        ] {
            assert!(run_check(&bad, &[LEAF], &good_allowlist()).is_err());
        }
    }

    #[test]
    fn the_pin_must_match_unless_tofu_is_explicit() {
        let c = run_check(GENESIS, &[LEAF], &good_allowlist()).unwrap();
        let pin = parse_pin(&c.genesis).unwrap();
        let path = Path::new("/nonexistent/config.toml");
        assert_eq!(
            check_pin(&c.genesis, Some(&pin), false, path).unwrap(),
            PinAction::Matched
        );
        assert_eq!(
            check_pin(&c.genesis, Some(&pin), true, path).unwrap(),
            PinAction::Matched
        );
        let err = check_pin(&c.genesis, Some(&[7; 64]), true, path).unwrap_err();
        assert!(err.to_string().contains("another identity"), "{err}");
        let err = check_pin(&c.genesis, None, false, path).unwrap_err();
        assert!(err.to_string().contains(&c.genesis), "{err}");
        assert_eq!(
            check_pin(&c.genesis, None, true, path).unwrap(),
            PinAction::Trust
        );
    }

    #[test]
    fn a_saved_pin_loads_from_the_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("triton").join("config.toml");
        let genesis = hex::encode([0xab; 64]);
        save_pin(&path, &genesis).unwrap();
        let file = config::load(&path).unwrap();
        assert_eq!(file.kbs_genesis.as_deref(), Some(genesis.as_str()));
        assert!(save_pin(&path, "short").is_err());
        // The same pin again writes nothing; another pin fails and leaves the file alone.
        let before = std::fs::read(&path).unwrap();
        save_pin(&path, &genesis).unwrap();
        let err = save_pin(&path, &hex::encode([0xcd; 64])).unwrap_err();
        assert!(err.to_string().contains("another identity"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0);
        }
    }

    #[test]
    fn a_release_measurements_json_needs_its_tag() {
        let m = hex::encode(testing::ReportFields::default().measurement);
        let json = format!(
            r#"{{"artifacts":{{}},"launch":{{"policy":"0x30000","vcpus":4}},"measurements":{{"EPYC-Milan":"{m}","EPYC-Turin":"{}"}}}}"#,
            hex::encode([0x33; 48])
        );
        assert!(load_allowlist(json.as_bytes(), None).is_err());
        assert!(load_allowlist(json.as_bytes(), Some("v1")).is_err());
        let allow = load_allowlist(json.as_bytes(), Some(RELEASE)).unwrap();
        assert_eq!(allow.releases.len(), 2);
        run_check(GENESIS, &[LEAF], &allow).unwrap();
        let debug = json.replace("0x30000", "0xb0000");
        assert!(load_allowlist(debug.as_bytes(), Some(RELEASE)).is_err());
        let list = format!(
            r#"{{"version":1,"releases":[{{"release":"{RELEASE}","measurement":"{m}","policy":"0x30000"}}]}}"#
        );
        assert!(load_allowlist(list.as_bytes(), Some(RELEASE)).is_err());
    }
}

#[cfg(test)]
mod kds_tests {
    use super::*;
    use triton_attest::testing;

    #[test]
    fn a_record_without_a_vcek_uses_the_kds_vcek() {
        let mut v: serde_json::Value =
            serde_json::from_slice(include_bytes!("testdata/genesis.json")).unwrap();
        v.as_object_mut().unwrap().remove("vcek");
        let record = serde_json::to_vec(&v).unwrap();
        let json = format!(
            r#"{{"version":1,"releases":[{{"release":"kbs-v0.1.0","measurement":"{}","policy":"0x30000"}}]}}"#,
            hex::encode(testing::ReportFields::default().measurement)
        );
        let allow = load_allowlist(json.as_bytes(), None).unwrap();
        let none = Revocations::default();
        let expect = expectations(&allow, &none, testing::TCB);
        let leaf = include_bytes!("testdata/leaf.der").to_vec();
        let roots = testing::roots();
        let err = check(&record, None, std::slice::from_ref(&leaf), &expect, &roots).unwrap_err();
        assert!(format!("{err:#}").contains("KDS"), "{err:#}");
        let c = check(
            &record,
            Some(testing::VCEK_DER),
            std::slice::from_ref(&leaf),
            &expect,
            &roots,
        )
        .unwrap();
        assert_eq!(c.vcek_source, "AMD KDS");
        // A VCEK for another chip fails the report checks.
        let other = include_bytes!("../../../triton-attest/tests/data/vcek_milan.der");
        assert!(check(&record, Some(other), &[leaf], &expect, &roots).is_err());
    }
}

#[cfg(test)]
mod pin_tests {
    use super::*;

    #[test]
    fn concurrent_first_runs_write_one_pin() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("triton").join("config.toml");
        let pins: Vec<String> = (0..8u8)
            .map(|i| hex::encode([if i % 2 == 0 { 0xab } else { 0xcd }; 64]))
            .collect();
        let results: Vec<bool> = std::thread::scope(|scope| {
            let handles: Vec<_> = pins
                .iter()
                .map(|pin| scope.spawn(|| save_pin(&path, pin).is_ok()))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let saved = config::load(&path).unwrap().kbs_genesis.unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches("kbs_genesis").count(), 1, "{text}");
        // Only the runs with the saved pin succeed.
        for (pin, ok) in pins.iter().zip(results) {
            assert_eq!(ok, *pin == saved, "{pin}");
        }
    }
}
