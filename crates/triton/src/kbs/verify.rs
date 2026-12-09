//! `triton kbs verify`: fetches the genesis record and a fresh evidence answer over TLS, verifies
//! them and every RA-TLS leaf that the connection presented, then checks the genesis pin.
//! `triton machine` runs the same checks before it trusts the KBS. Crypto checks come from `triton-attest`.

use std::path::{Path, PathBuf};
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
use triton_attest::genesis::{
    MAX_RECORD_LEN, MAX_VCEK_LEN, check_issued_by, kds_vcek_urls, parse_pin,
};
use triton_attest::{
    BindingDoc, Expectations, GenesisDoc, GenesisRecord, Origin, Product, Revocations, Roots, Tcb,
    Verified, check_server_name, verify_evidence, verify_leaf_for_genesis,
};
use x509_cert::Certificate;
use x509_cert::der::{Decode as _, DecodePem as _, Encode as _, EncodePem as _, pem::LineEnding};

use super::release::{self, Releases};
use super::{floor, http};
use crate::machine::config;

/// The public KBS endpoint.
pub const DEFAULT_URL: &str = "https://kbs.ontriton.io";
/// The genesis hash of the production KBS at [`DEFAULT_URL`]. Empty until production genesis runs.
pub const DEFAULT_GENESIS: &str = "";
/// The path where the KBS serves its genesis record.
pub const GENESIS_PATH: &str = "/.well-known/triton-kbs/genesis";
/// The path where the KBS answers a nonce with a fresh report.
pub const EVIDENCE_PATH: &str = "/.well-known/triton-kbs/evidence";
const MAX_EVIDENCE_LEN: usize = 64 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);

/// How to reach and trust the KBS. `triton kbs verify` and `triton machine` share these flags.
#[derive(clap::Args, Debug, Clone)]
pub struct TrustArgs {
    /// KBS base URL. It must be https://.
    #[arg(long = "kbs-url", visible_alias = "url", env = "TRITON_KBS_URL", default_value = DEFAULT_URL)]
    pub url: String,
    /// KBS release tags to accept, such as kbs-v0.1.0. Repeat it or separate tags with commas.
    #[arg(long = "release", env = "TRITON_KBS_RELEASES", value_delimiter = ',')]
    pub releases: Vec<String>,
    /// Folder of KBS release assets, one subfolder per tag [default: ~/.cache/triton/kbs-releases].
    /// `triton kbs fetch-release` saves each release's measurements.json, SHA256SUMS and
    /// SHA256SUMS.sigstore.json there. Every run checks the cosign signature of this repository's
    /// release workflow on SHA256SUMS and the measurements.json hash in it. A missing release is fetched.
    #[arg(
        long,
        env = "TRITON_KBS_MEASUREMENTS",
        value_name = "DIR",
        verbatim_doc_comment
    )]
    pub measurements: Option<PathBuf>,
    /// Revoked KBS releases, as revocations.json. Pass this or --no-revocations.
    #[arg(
        long,
        env = "TRITON_KBS_REVOCATIONS",
        conflicts_with = "no_revocations"
    )]
    pub revocations: Option<PathBuf>,
    /// Accept every listed release without a revocation list.
    #[arg(long)]
    pub no_revocations: bool,
    /// Raise the per-product TCB floor, such as `ucode=230` or `fmc=2`. Keys: bl, tee, snp, ucode,
    /// fmc. It never lowers a floor; `fmc` applies to products that report it (Turin).
    #[arg(long, value_parser = parse_tcb_raise, verbatim_doc_comment)]
    pub min_tcb: Option<TcbRaise>,
    /// The pinned genesis hash, 128 hex characters. It overrides `kbs_genesis` in the config file.
    #[arg(long, env = "TRITON_KBS_GENESIS")]
    pub genesis: Option<String>,
    /// DANGEROUS. With no pin, trust this KBS genesis on first use and save its hash with mode 0600
    /// to ~/.config/triton/config.toml. A network attacker can serve an honest public KBS image
    /// under a genesis it controls. Compare the hash with the published value instead.
    #[arg(long, verbatim_doc_comment)]
    pub tofu: bool,
}

#[derive(clap::Args)]
pub struct Args {
    #[command(flatten)]
    trust: TrustArgs,
    /// Print JSON instead of text.
    #[arg(long)]
    json: bool,
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let checked = establish(&args.trust).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&checked)?);
    } else {
        print!("{}", render(&checked));
    }
    Ok(())
}

/// TCB components that `--min-tcb` raises above the per-product floor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcbRaise {
    pub bootloader: Option<u8>,
    pub tee: Option<u8>,
    pub snp: Option<u8>,
    pub microcode: Option<u8>,
    pub fmc: Option<u8>,
}

impl TcbRaise {
    /// The floor with each given component raised. A component below the floor keeps the floor.
    pub fn apply(&self, floor: Tcb, product: Product) -> Tcb {
        let up = |f: u8, r: Option<u8>| r.map_or(f, |r| r.max(f));
        let fmc = match (product.has_fmc(), floor.fmc, self.fmc) {
            (false, f, _) => f,
            (true, f, r) => Some(up(f.unwrap_or(0), r)),
        };
        Tcb {
            bootloader: up(floor.bootloader, self.bootloader),
            tee: up(floor.tee, self.tee),
            snp: up(floor.snp, self.snp),
            microcode: up(floor.microcode, self.microcode),
            fmc,
        }
    }
}

/// Parses `snp=32,ucode=230,fmc=2`; spaces also separate keys. Each key may appear once.
pub fn parse_tcb_raise(s: &str) -> Result<TcbRaise, String> {
    let mut r = TcbRaise::default();
    for kv in s.split([',', ' ']).filter(|kv| !kv.is_empty()) {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| format!("{kv}: want key=value"))?;
        let v: u8 = v.parse().map_err(|_| format!("{kv}: not a number 0-255"))?;
        let slot = match k.trim() {
            "bl" | "bootloader" => &mut r.bootloader,
            "tee" => &mut r.tee,
            "snp" => &mut r.snp,
            "ucode" | "microcode" => &mut r.microcode,
            "fmc" => &mut r.fmc,
            k => return Err(format!("unknown TCB component {k}")),
        };
        if slot.replace(v).is_some() {
            return Err(format!("{kv}: the component appears twice"));
        }
    }
    if r == TcbRaise::default() {
        return Err("name at least one component, such as ucode=230".into());
    }
    Ok(r)
}

/// What a report must meet beyond `triton-attest`'s checks.
pub struct Policy<'a> {
    pub releases: &'a Releases,
    pub revocations: &'a Revocations,
    /// The per-product floor: `triton_attest::tcb::floor` outside tests.
    pub floor: fn(Product) -> Tcb,
    /// `--min-tcb`, which only raises the floor.
    pub raise: TcbRaise,
}

impl Policy<'_> {
    /// `triton-attest` gets the lowest TCB here; [`Policy::check`] applies the product's minimum.
    fn expectations(&self) -> Expectations<'_> {
        Expectations {
            min_tcb: Tcb {
                bootloader: 0,
                tee: 0,
                snp: 0,
                microcode: 0,
                fmc: None,
            },
            allowlist: &self.releases.allowlist,
            revocations: self.revocations,
            report_data: [0; 64],
            host_data: [0; 32],
            vmpl: 0,
        }
    }

    /// The TCB minimum for `product`: the shared floor, raised by `--min-tcb`.
    fn min_for(&self, product: Product) -> Tcb {
        self.raise.apply((self.floor)(product), product)
    }

    /// Checks the product binding of the MEASUREMENT and the product's TCB minimum.
    fn check(&self, v: &Verified) -> anyhow::Result<()> {
        self.releases
            .check_product(&v.release, &v.measurement, v.product)?;
        let min = self.min_for(v.product);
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
pub struct Session {
    pub genesis: Vec<u8>,
    pub evidence: Vec<u8>,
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
    /// The genesis hash: `triton-attest` hashes the doc with the genesis domain prefix.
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
    /// The fresh nonce that the evidence report answered.
    pub nonce: String,
    pub evidence_release: String,
    pub evidence_tcb: String,
    /// The generation in the evidence binding doc, when the doc carries one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// The genesis CA certificate, PEM. Its key is the genesis `ca_pub`.
    pub ca_certificate: String,
    pub pin: String,
    /// The DER of every leaf this run verified. The writer connects only to one of them.
    #[serde(skip)]
    pub leaves: Vec<Vec<u8>>,
}

/// Runs every check against the KBS at `args.url` and handles the pin. The result holds the
/// genesis CA that `triton machine` hands to the guest.
pub async fn establish(args: &TrustArgs) -> anyhow::Result<Checked> {
    let url = check_url(&args.url)?;
    let revocations = match (&args.revocations, args.no_revocations) {
        (Some(p), _) => {
            let raw = std::fs::read(p).with_context(|| format!("read {}", p.display()))?;
            Revocations::from_json(&raw).with_context(|| format!("parse {}", p.display()))?
        }
        (None, true) => Revocations::default(),
        (None, false) => bail!(
            "pass --revocations with the published revocations.json, or --no-revocations to \
             accept every listed release"
        ),
    };
    let path = config::path()?;
    let file = config::load(&path)?;
    let pin = resolve_pin(
        args.genesis.as_deref(),
        file.kbs_genesis.as_deref(),
        &path,
        &url,
    )?;
    let dir = match &args.measurements {
        Some(d) => d.clone(),
        None => release::default_dir()?,
    };
    for tag in &args.releases {
        triton_attest::allowlist::check_release_tag(tag)?;
        if !release::complete(&dir.join(tag)) {
            eprintln!("triton: fetching KBS release {tag} into {}", dir.display());
            release::fetch(&dir, tag).await?;
        }
    }
    let releases = release::load(&dir, &args.releases)?;
    let policy = Policy {
        releases: &releases,
        revocations: &revocations,
        floor: triton_attest::tcb::floor,
        raise: args.min_tcb.unwrap_or_default(),
    };

    let session = fetch(&url).await?;
    check_host(&url, &session.leaves)?;
    let record = GenesisRecord::from_json(&session.genesis).context("parse the genesis record")?;
    let kds = match record.vcek {
        Some(_) => None,
        None => Some(fetch_kds_vcek(&record.report).await?),
    };
    let mut checked = check(
        &session,
        kds.as_deref(),
        pin.as_ref(),
        &policy,
        &Roots::pinned()?,
    )?;
    checked.url = url;
    let action = check_pin(&checked.genesis, pin.as_ref(), args.tofu, &path)?;
    checked.pin = match action {
        PinAction::Matched => "matched".into(),
        PinAction::Trust => {
            eprintln!(
                "triton: WARNING: --tofu trusts KBS genesis {} on first use. A network attacker \
                 can serve an honest public KBS image under a genesis it controls. Compare this \
                 hash with the published value.",
                checked.genesis
            );
            save_pin(&path, &checked.genesis)?;
            format!("trusted on first use and saved to {}", path.display())
        }
    };
    if let Some(generation) = checked.generation {
        floor::advance(&floor::root()?, &checked.genesis, generation)?;
    }
    Ok(checked)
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

/// The pin: the flag or `TRITON_KBS_GENESIS`, then the config file, then the compiled-in pin
/// for the default URL.
pub fn resolve_pin(
    flag: Option<&str>,
    file: Option<&str>,
    path: &Path,
    url: &str,
) -> anyhow::Result<Option<[u8; 64]>> {
    if let Some(p) = flag.filter(|g| !g.is_empty()) {
        return Ok(Some(parse_pin(p).context("--genesis")?));
    }
    if let Some(p) = file {
        return Ok(Some(
            parse_pin(p).with_context(|| format!("kbs_genesis in {}", path.display()))?,
        ));
    }
    if url == DEFAULT_URL && !DEFAULT_GENESIS.is_empty() {
        return Ok(Some(parse_pin(DEFAULT_GENESIS)?));
    }
    Ok(None)
}

/// Verifies the genesis record, every leaf and the evidence answer against the genesis identity,
/// and finds the genesis CA certificate. `kds_vcek` is the AMD KDS VCEK for a record without one.
/// A record with the hash `pin` needs a valid VCEK chain, signature and REPORT_DATA only. With no
/// pin the record also meets `policy`. Every leaf and the evidence always meet `policy`.
pub fn check(
    session: &Session,
    kds_vcek: Option<&[u8]>,
    pin: Option<&[u8; 64]>,
    policy: &Policy<'_>,
    roots: &Roots,
) -> anyhow::Result<Checked> {
    let expect = policy.expectations();
    let record = GenesisRecord::from_json(&session.genesis).context("parse the genesis record")?;
    let (vcek, vcek_source) = match (&record.vcek, kds_vcek) {
        (Some(v), _) => (v.as_slice(), "host certificate table"),
        (None, Some(v)) => (v, "AMD KDS"),
        (None, None) => bail!("the genesis record carries no VCEK and none came from AMD KDS"),
    };
    let hash = record.hash()?;
    let genesis = match pin {
        Some(p) if *p == hash => record
            .verify_origin(vcek, roots)
            .context("verify the pinned genesis record")?,
        Some(p) => bail!(other_identity(&hex::encode(hash), p)),
        None => {
            let v = record
                .verify_with_vcek(vcek, &expect, roots)
                .context("verify the genesis record")?;
            policy.check(&v).context("verify the genesis record")?;
            Origin {
                product: v.product,
                measurement: v.measurement,
                tcb: v.tcb,
                chip_id: v.chip_id,
            }
        }
    };
    if session.leaves.is_empty() {
        bail!("the KBS presented no TLS certificate");
    }
    let mut live = Vec::new();
    for leaf in &session.leaves {
        let (v, _) = verify_leaf_for_genesis(leaf, &record.doc, &expect, roots)
            .context("verify the live RA-TLS certificate against the genesis identity")?;
        policy
            .check(&v)
            .context("verify the live RA-TLS certificate")?;
        live.push(Live {
            release: v.release,
            measurement: hex::encode(v.measurement),
            tcb: v.tcb.to_string(),
        });
    }
    let (evidence, generation) = check_evidence(session, &record.doc, policy, roots)
        .context("verify the evidence answer to a fresh nonce")?;
    let ca_certificate = find_ca(&session.chain, &session.leaves, &record.doc.ca_pub)?;
    Ok(Checked {
        url: String::new(),
        genesis: hex::encode(hash),
        genesis_id: record.doc.genesis_id.clone(),
        genesis_release: record.doc.release.clone(),
        genesis_measurement: hex::encode(genesis.measurement),
        genesis_tcb: genesis.tcb.to_string(),
        product: genesis.product.to_string(),
        chip_id: hex::encode(genesis.chip_id),
        vcek_source: vcek_source.into(),
        live,
        nonce: hex::encode(session.nonce),
        evidence_release: evidence.release,
        evidence_tcb: evidence.tcb.to_string(),
        generation,
        ca_certificate,
        pin: String::new(),
        leaves: session.leaves.clone(),
    })
}

/// The generation a binding doc states. Binding doc v1 states none.
fn generation(_binding: &BindingDoc) -> Option<u64> {
    None
}

/// Verifies the evidence answer: REPORT_DATA commits to the nonce and to the binding doc of one
/// leaf of this session, and the binding doc names the genesis keys. It also returns the
/// generation of that binding doc.
fn check_evidence(
    session: &Session,
    doc: &GenesisDoc,
    policy: &Policy<'_>,
    roots: &Roots,
) -> anyhow::Result<(Verified, Option<u64>)> {
    let answer: EvidenceResponse =
        serde_json::from_slice(&session.evidence).context("parse the evidence answer")?;
    let report = STANDARD
        .decode(&answer.report)
        .context("the evidence report is not base64")?;
    let vcek = Certificate::from_pem(answer.vcek_pem.as_bytes())
        .context("the evidence VCEK")?
        .to_der()?;
    let expect = policy.expectations();
    let mut last = None;
    for leaf in &session.leaves {
        match verify_evidence(
            &report,
            &vcek,
            answer.binding.as_bytes(),
            &session.nonce,
            leaf,
            &expect,
            roots,
        ) {
            Ok((v, binding)) => {
                check_binding_keys(&binding, doc)?;
                policy.check(&v)?;
                return Ok((v, generation(&binding)));
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last.map_or_else(
        || anyhow::anyhow!("the session has no leaf"),
        anyhow::Error::new,
    ))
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
        Some(p) => bail!(other_identity(genesis, p)),
        None if tofu => Ok(PinAction::Trust),
        None => bail!(
            "no genesis pin. The verified KBS genesis is {genesis}. Compare it with the published \
             value, then pass --genesis {genesis} or put kbs_genesis = \"{genesis}\" in {}. \
             --tofu trusts it on first use, which a network attacker can exploit",
            config.display()
        ),
    }
}

fn other_identity(genesis: &str, pin: &[u8; 64]) -> String {
    format!(
        "the KBS genesis {genesis} is not the pinned genesis {}: this KBS has another identity",
        hex::encode(pin)
    )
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
    out.push_str(&format!(
        "evidence     {} tcb {}: fresh for nonce {}\n",
        c.evidence_release, c.evidence_tcb, c.nonce
    ));
    if let Some(g) = c.generation {
        out.push_str(&format!("generation   {g}\n"));
    }
    out.push_str(&format!("pin          {}\n", c.pin));
    out
}

/// Fetches the VCEK for a report from AMD KDS. It tries each product that fits the report and
/// retries transient errors. The caller checks the VCEK against the pinned roots.
async fn fetch_kds_vcek(report: &[u8]) -> anyhow::Result<Vec<u8>> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .timeout(TIMEOUT)
        .build()?;
    for url in kds_vcek_urls(report)? {
        let response = http::send_retry(&client, &url).await?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            continue;
        }
        if !status.is_success() {
            bail!("GET {url}: {status}");
        }
        let body = http::read_bounded(response, MAX_VCEK_LEN)
            .await
            .with_context(|| format!("GET {url}"))?;
        ensure!(!body.is_empty(), "GET {url}: an empty VCEK");
        return Ok(body);
    }
    bail!("AMD KDS has no VCEK for this report's chip and TCB")
}

/// Fetches the genesis record and an evidence answer for a fresh random nonce, and returns them
/// with every certificate the server presented.
async fn fetch(url: &str) -> anyhow::Result<Session> {
    let url = check_url(url)?;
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
    let genesis = http::get_bounded(&client, &format!("{url}{GENESIS_PATH}"), MAX_RECORD_LEN)
        .await
        .context("fetch the genesis record")?;
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|e| anyhow::anyhow!("random nonce: {e}"))?;
    let target = format!("{url}{EVIDENCE_PATH}?nonce={}", hex::encode(nonce));
    let evidence = http::get_bounded(&client, &target, MAX_EVIDENCE_LEN)
        .await
        .context("fetch the evidence")?;
    let (leaves, chain) = capture.take();
    Ok(Session {
        genesis,
        evidence,
        nonce,
        leaves,
        chain,
    })
}

/// The leaves and the other certificates of every handshake.
type Seen = (Vec<Vec<u8>>, Vec<Vec<u8>>);

/// Accepts any server certificate for the handshake and records it. The caller then verifies
/// each recorded leaf against the attested genesis identity before it trusts the answer.
/// Handshake signatures are still checked against the presented key.
#[derive(Debug)]
struct CaptureLeaves {
    seen: Mutex<Seen>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl CaptureLeaves {
    fn new() -> Self {
        Self {
            seen: Mutex::new((Vec::new(), Vec::new())),
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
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

    /// A record, a leaf and the CA from one TMK, and a leaf from another TMK, from the test AMD
    /// chain. `write_cli_fixtures` in triton-kbs-init writes them.
    pub(crate) const GENESIS: &[u8] = include_bytes!("testdata/genesis.json");
    pub(crate) const LEAF: &[u8] = include_bytes!("testdata/leaf.der");
    pub(crate) const CA: &[u8] = include_bytes!("testdata/ca.der");
    const OTHER_LEAF: &[u8] = include_bytes!("testdata/other-leaf.der");
    const RELEASE: &str = "kbs-v0.1.0";
    const NONCE: [u8; 32] = [0x5a; 32];

    fn releases(entries: &[([u8; 48], Product)]) -> Releases {
        Releases {
            allowlist: triton_attest::Allowlist {
                version: 1,
                releases: entries
                    .iter()
                    .map(|(m, _)| AllowlistEntry {
                        release: RELEASE.into(),
                        measurement: *m,
                        policy: triton_attest::GuestPolicy(0x30000),
                    })
                    .collect(),
            },
            measured: entries
                .iter()
                .map(|(m, p)| release::Measured {
                    release: RELEASE.into(),
                    product: *p,
                    measurement: *m,
                })
                .collect(),
        }
    }

    pub(crate) fn good_releases() -> Releases {
        releases(&[(testing::ReportFields::default().measurement, Product::Milan)])
    }

    /// An evidence answer for `nonce` from the instance that holds `leaf`.
    fn evidence(leaf: &[u8], nonce: [u8; 32]) -> Vec<u8> {
        let binding = RaTlsEvidence::from_certificate(leaf).unwrap().binding;
        let doc = BindingDoc::from_canonical_json(&binding).unwrap();
        let report = testing::signed_report(&testing::ReportFields {
            report_data: evidence_report_data(&nonce, &doc.report_data().unwrap()),
            ..Default::default()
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

    pub(crate) fn session(record: &[u8], leaves: &[&[u8]]) -> Session {
        Session {
            genesis: record.to_vec(),
            evidence: evidence(LEAF, NONCE),
            nonce: NONCE,
            leaves: leaves.iter().map(|l| l.to_vec()).collect(),
            chain: vec![CA.to_vec()],
        }
    }

    fn test_floor(_: Product) -> Tcb {
        testing::TCB
    }

    fn run_with(s: &Session, r: &Releases, floor: fn(Product) -> Tcb) -> anyhow::Result<Checked> {
        let none = Revocations::default();
        let policy = Policy {
            releases: r,
            revocations: &none,
            floor,
            raise: TcbRaise::default(),
        };
        check(s, None, None, &policy, &testing::roots())
    }

    fn run_check(record: &[u8], leaves: &[&[u8]], r: &Releases) -> anyhow::Result<Checked> {
        run_with(&session(record, leaves), r, test_floor)
    }

    /// The fixture record with one JSON field changed by `f`.
    fn edited(f: impl Fn(&mut serde_json::Map<String, serde_json::Value>)) -> Vec<u8> {
        let mut v: serde_json::Value = serde_json::from_slice(GENESIS).unwrap();
        f(v.as_object_mut().unwrap());
        serde_json::to_vec(&v).unwrap()
    }

    #[test]
    fn a_good_record_leaf_and_evidence_verify() {
        let c = run_check(GENESIS, &[LEAF], &good_releases()).unwrap();
        let record = GenesisRecord::from_json(GENESIS).unwrap();
        assert_eq!(c.genesis, hex::encode(record.hash().unwrap()));
        assert_eq!(c.genesis_release, RELEASE);
        assert_eq!(c.live.len(), 1);
        assert_eq!(c.live[0].release, RELEASE);
        assert_eq!(c.evidence_release, RELEASE);
        assert_eq!(c.nonce, hex::encode(NONCE));
        let text = render(&c);
        assert!(text.contains(&format!("genesis      {}\n", c.genesis)));
        assert!(text.contains("fresh for nonce"));
    }

    #[test]
    fn the_ca_certificate_is_the_genesis_ca() {
        let c = run_check(GENESIS, &[LEAF], &good_releases()).unwrap();
        let pem = Certificate::from_pem(c.ca_certificate.as_bytes()).unwrap();
        assert_eq!(pem.to_der().unwrap(), CA);
        let record = GenesisRecord::from_json(GENESIS).unwrap();
        // No CA, a CA with another key, or the leaf itself as the CA all fail.
        for chain in [vec![], vec![OTHER_LEAF.to_vec()], vec![LEAF.to_vec()]] {
            let err = find_ca(&chain, &[LEAF.to_vec()], &record.doc.ca_pub).unwrap_err();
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
    fn the_measurement_must_match_the_vcek_product() {
        let m = testing::ReportFields::default().measurement;
        let turin = releases(&[(m, Product::Turin)]);
        let err = run_check(GENESIS, &[LEAF], &turin).unwrap_err();
        assert!(format!("{err:#}").contains("for Milan"), "{err:#}");
    }

    #[test]
    fn each_product_has_its_tcb_minimum() {
        // The test chain's Milan TCB is below the shared Milan floor.
        let s = session(GENESIS, &[LEAF]);
        let err = run_with(&s, &good_releases(), triton_attest::tcb::floor).unwrap_err();
        assert!(format!("{err:#}").contains("below the minimum"), "{err:#}");
        let r = good_releases();
        let none = Revocations::default();
        let mut policy = Policy {
            releases: &r,
            revocations: &none,
            floor: test_floor,
            raise: TcbRaise::default(),
        };
        check(&s, None, None, &policy, &testing::roots()).unwrap();
        policy.raise = parse_tcb_raise(&format!("ucode={}", testing::TCB.microcode + 1)).unwrap();
        assert!(check(&s, None, None, &policy, &testing::roots()).is_err());
        policy.floor = triton_attest::tcb::floor;
        policy.raise = TcbRaise::default();
        for p in Product::ALL {
            assert_eq!(policy.min_for(p), triton_attest::tcb::floor(p), "{p}");
        }
    }

    #[test]
    fn min_tcb_only_raises_the_floor_and_keeps_fmc() {
        let turin = triton_attest::tcb::floor(Product::Turin);
        let milan = triton_attest::tcb::floor(Product::Milan);
        // Raising one component keeps the rest of the floor, FMC included.
        let r = parse_tcb_raise("ucode=99").unwrap();
        let t = r.apply(turin, Product::Turin);
        assert_eq!((t.microcode, t.fmc, t.snp), (99, turin.fmc, turin.snp));
        // A value below the floor keeps the floor.
        let r = parse_tcb_raise("bl=0 snp=0 ucode=0 fmc=0").unwrap();
        assert_eq!(r.apply(turin, Product::Turin), turin);
        assert_eq!(r.apply(milan, Product::Milan), milan);
        // FMC raises Turin and leaves products without FMC alone.
        let r = parse_tcb_raise("fmc=3").unwrap();
        assert_eq!(r.apply(turin, Product::Turin).fmc, Some(3));
        assert_eq!(r.apply(milan, Product::Milan), milan);
        for bad in ["", "ucode", "ucode=256", "x=1", "snp=1,snp=2"] {
            assert!(parse_tcb_raise(bad).is_err(), "{bad}");
        }
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            trust: TrustArgs,
        }
        let cli = Cli::try_parse_from(["t", "--min-tcb", "fmc=2,ucode=100"]).unwrap();
        assert_eq!(cli.trust.min_tcb.unwrap().fmc, Some(2));
    }

    #[test]
    fn the_leaf_must_name_the_host_of_the_url() {
        let leaves = [LEAF.to_vec()];
        check_host("https://kbs.ontriton.io", &leaves).unwrap();
        check_host("https://KBS.ontriton.io:443/", &leaves).unwrap();
        check_host("https://192.0.2.51:8443", &leaves).unwrap();
        for url in [
            "https://other.ontriton.io",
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
        assert_eq!(check_url("https://kbs.ontriton.io/").unwrap(), DEFAULT_URL);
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
        let r = good_releases();
        let none = Revocations::default();
        let policy = Policy {
            releases: &r,
            revocations: &none,
            floor: test_floor,
            raise: TcbRaise::default(),
        };
        let err = check(
            &session(GENESIS, &[LEAF]),
            None,
            None,
            &policy,
            &Roots::pinned().unwrap(),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("VCEK"), "{err:#}");
    }

    #[test]
    fn a_wrong_measurement_fails() {
        let r = releases(&[([0x22; 48], Product::Milan)]);
        let err = run_check(GENESIS, &[LEAF], &r).unwrap_err();
        assert!(
            format!("{err:#}").contains("not in the allowlist"),
            "{err:#}"
        );
    }

    #[test]
    fn a_revoked_release_fails() {
        let r = good_releases();
        let revoked = Revocations {
            version: 1,
            revoked: vec![RELEASE.into()],
        };
        let policy = Policy {
            releases: &r,
            revocations: &revoked,
            floor: test_floor,
            raise: TcbRaise::default(),
        };
        let s = session(GENESIS, &[LEAF]);
        let err = check(&s, None, None, &policy, &testing::roots()).unwrap_err();
        assert!(format!("{err:#}").contains("revoked"), "{err:#}");
    }

    const OLD_RELEASE: &str = "kbs-v0.0.9";
    const OLD_MEASUREMENT: [u8; 48] = [0x33; 48];

    /// The fixture identity with a genesis report from [`OLD_RELEASE`], and its hash.
    fn old_genesis() -> (Vec<u8>, [u8; 64]) {
        let mut record = GenesisRecord::from_json(GENESIS).unwrap();
        record.doc.release = OLD_RELEASE.into();
        let hash = record.hash().unwrap();
        record.report = testing::signed_report(&testing::ReportFields {
            report_data: hash,
            measurement: OLD_MEASUREMENT,
            ..Default::default()
        });
        (record.to_json().unwrap(), hash)
    }

    /// The live release, and [`OLD_RELEASE`] when `with_old` is set.
    fn releases_since_genesis(with_old: bool) -> Releases {
        let mut r = good_releases();
        if with_old {
            r.allowlist.releases.push(AllowlistEntry {
                release: OLD_RELEASE.into(),
                measurement: OLD_MEASUREMENT,
                policy: triton_attest::GuestPolicy(0x30000),
            });
            r.measured.push(release::Measured {
                release: OLD_RELEASE.into(),
                product: Product::Milan,
                measurement: OLD_MEASUREMENT,
            });
        }
        r
    }

    fn run_pinned(
        record: &[u8],
        pin: Option<&[u8; 64]>,
        r: &Releases,
        revoked: &[&str],
    ) -> anyhow::Result<Checked> {
        let revocations = Revocations {
            version: 1,
            revoked: revoked.iter().map(|t| (*t).into()).collect(),
        };
        let policy = Policy {
            releases: r,
            revocations: &revocations,
            floor: test_floor,
            raise: TcbRaise::default(),
        };
        let s = session(record, &[LEAF]);
        check(&s, None, pin, &policy, &testing::roots())
    }

    #[test]
    fn a_pinned_genesis_outlives_its_release() {
        let (record, hash) = old_genesis();
        // The genesis release is revoked, or no longer listed: the live KBS still verifies.
        for (r, revoked) in [
            (releases_since_genesis(true), &[OLD_RELEASE][..]),
            (releases_since_genesis(false), &[]),
        ] {
            let c = run_pinned(&record, Some(&hash), &r, revoked).unwrap();
            assert_eq!(c.genesis, hex::encode(hash));
            assert_eq!(c.genesis_release, OLD_RELEASE);
            assert_eq!(c.genesis_measurement, hex::encode(OLD_MEASUREMENT));
            assert_eq!(c.live[0].release, RELEASE);
            assert_eq!(c.evidence_release, RELEASE);
        }
        // With no pin the genesis record meets the full policy.
        let r = releases_since_genesis(true);
        run_pinned(&record, None, &r, &[]).unwrap();
        let err = run_pinned(&record, None, &r, &[OLD_RELEASE]).unwrap_err();
        assert!(format!("{err:#}").contains("revoked"), "{err:#}");
        let err = run_pinned(&record, None, &releases_since_genesis(false), &[]).unwrap_err();
        assert!(
            format!("{err:#}").contains("not in the allowlist"),
            "{err:#}"
        );
    }

    #[test]
    fn a_pin_never_relaxes_the_live_checks() {
        let (record, hash) = old_genesis();
        let pin = Some(&hash);
        let r = releases_since_genesis(true);
        // A revoked live release.
        let err = run_pinned(&record, pin, &r, &[RELEASE]).unwrap_err();
        assert!(format!("{err:#}").contains("live RA-TLS"), "{err:#}");
        assert!(format!("{err:#}").contains("revoked"), "{err:#}");
        // A live MEASUREMENT that no accepted release holds.
        let mut only_old = releases_since_genesis(true);
        only_old.allowlist.releases.remove(0);
        only_old.measured.remove(0);
        let err = run_pinned(&record, pin, &only_old, &[]).unwrap_err();
        assert!(
            format!("{err:#}").contains("not in the allowlist"),
            "{err:#}"
        );
        // The live TCB minimum and the live product.
        let none = Revocations::default();
        let mut policy = Policy {
            releases: &r,
            revocations: &none,
            floor: triton_attest::tcb::floor,
            raise: TcbRaise::default(),
        };
        let s = session(&record, &[LEAF]);
        let err = check(&s, None, pin, &policy, &testing::roots()).unwrap_err();
        assert!(format!("{err:#}").contains("below the minimum"), "{err:#}");
        policy.floor = test_floor;
        check(&s, None, pin, &policy, &testing::roots()).unwrap();
        let mut turin = releases_since_genesis(true);
        turin.measured[0].product = Product::Turin;
        let err = run_pinned(&record, pin, &turin, &[]).unwrap_err();
        assert!(format!("{err:#}").contains("for Milan"), "{err:#}");
        // Stale evidence and a leaf from another identity.
        let mut s = session(&record, &[LEAF]);
        s.nonce = [0x5b; 32];
        policy.releases = &r;
        let err = check(&s, None, pin, &policy, &testing::roots()).unwrap_err();
        assert!(format!("{err:#}").contains("fresh nonce"), "{err:#}");
        let s = session(&record, &[OTHER_LEAF]);
        let err = check(&s, None, pin, &policy, &testing::roots()).unwrap_err();
        assert!(format!("{err:#}").contains("genesis CA"), "{err:#}");
    }

    #[test]
    fn a_pinned_record_still_needs_its_hash_chain_and_report() {
        let (record, hash) = old_genesis();
        let r = releases_since_genesis(true);
        // Another pin, and a record whose doc changed under the pin.
        let err = run_pinned(&record, Some(&[7; 64]), &r, &[]).unwrap_err();
        assert!(err.to_string().contains("another identity"), "{err}");
        let pin = parse_pin(&run_check(GENESIS, &[LEAF], &r).unwrap().genesis).unwrap();
        let err = run_pinned(&record, Some(&pin), &r, &[]).unwrap_err();
        assert!(err.to_string().contains("another identity"), "{err}");
        // A report that does not bind the pinned doc, and a report with a bad signature.
        let edit = |f: &dyn Fn(&mut GenesisRecord)| {
            let mut rec = GenesisRecord::from_json(&record).unwrap();
            f(&mut rec);
            rec.to_json().unwrap()
        };
        let unbound = edit(&|rec| {
            rec.report = testing::signed_report(&testing::ReportFields {
                measurement: OLD_MEASUREMENT,
                ..Default::default()
            });
        });
        let err = run_pinned(&unbound, Some(&hash), &r, &[]).unwrap_err();
        assert!(format!("{err:#}").contains("REPORT_DATA"), "{err:#}");
        let forged = edit(&|rec| rec.report[0x90] ^= 1);
        let err = run_pinned(&forged, Some(&hash), &r, &[]).unwrap_err();
        assert!(format!("{err:#}").contains("signature"), "{err:#}");
        // The pinned AMD roots reject the test chain.
        let none = Revocations::default();
        let policy = Policy {
            releases: &r,
            revocations: &none,
            floor: test_floor,
            raise: TcbRaise::default(),
        };
        let s = session(&record, &[LEAF]);
        let err = check(&s, None, Some(&hash), &policy, &Roots::pinned().unwrap()).unwrap_err();
        assert!(format!("{err:#}").contains("pinned genesis"), "{err:#}");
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
        let err = run_check(&record, &[LEAF], &good_releases()).unwrap_err();
        assert!(format!("{err:#}").contains("signature"), "{err:#}");
    }

    #[test]
    fn a_doc_that_the_report_does_not_bind_fails() {
        let record = edited(|m| {
            let doc = m["doc"].as_str().unwrap();
            let id = &doc[doc.find("genesis_id\":\"").unwrap() + 13..][..32];
            m.insert("doc".into(), doc.replace(id, &"0".repeat(32)).into());
        });
        let err = run_check(&record, &[LEAF], &good_releases()).unwrap_err();
        assert!(format!("{err:#}").contains("REPORT_DATA"), "{err:#}");
    }

    #[test]
    fn a_leaf_from_another_ca_fails() {
        let err = run_check(GENESIS, &[OTHER_LEAF], &good_releases()).unwrap_err();
        assert!(format!("{err:#}").contains("genesis CA"), "{err:#}");
        let err = run_check(GENESIS, &[LEAF, OTHER_LEAF], &good_releases()).unwrap_err();
        assert!(format!("{err:#}").contains("genesis CA"), "{err:#}");
        assert!(run_check(GENESIS, &[], &good_releases()).is_err());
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
            assert!(run_check(&bad, &[LEAF], &good_releases()).is_err());
        }
    }

    #[test]
    fn the_pin_must_match_unless_tofu_is_explicit() {
        let c = run_check(GENESIS, &[LEAF], &good_releases()).unwrap();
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
    fn the_pin_comes_from_the_flag_then_the_file() {
        let p = Path::new("/x");
        let (a, b) = (hex::encode([0xaa; 64]), hex::encode([0xbb; 64]));
        let got = resolve_pin(Some(&a), Some(&b), p, DEFAULT_URL).unwrap();
        assert_eq!(got, Some([0xaa; 64]));
        let got = resolve_pin(Some(""), Some(&b), p, DEFAULT_URL).unwrap();
        assert_eq!(got, Some([0xbb; 64]));
        assert!(resolve_pin(Some("short"), None, p, DEFAULT_URL).is_err());
        // The compiled-in pin is empty until production genesis exists.
        assert_eq!(
            resolve_pin(None, None, p, DEFAULT_URL).unwrap().is_some(),
            !DEFAULT_GENESIS.is_empty()
        );
        let other = resolve_pin(None, None, p, "https://kbs.example.org").unwrap();
        assert_eq!(other, None);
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
    fn a_record_without_a_vcek_uses_the_kds_vcek() {
        let record = edited(|m| {
            m.remove("vcek");
        });
        let r = good_releases();
        let none = Revocations::default();
        let policy = Policy {
            releases: &r,
            revocations: &none,
            floor: test_floor,
            raise: TcbRaise::default(),
        };
        let roots = testing::roots();
        let s = session(&record, &[LEAF]);
        let err = check(&s, None, None, &policy, &roots).unwrap_err();
        assert!(format!("{err:#}").contains("KDS"), "{err:#}");
        let c = check(&s, Some(testing::VCEK_DER), None, &policy, &roots).unwrap();
        assert_eq!(c.vcek_source, "AMD KDS");
        // A VCEK for another chip fails the report checks.
        let other = include_bytes!("../../../triton-attest/tests/data/vcek_milan.der");
        assert!(check(&s, Some(other), None, &policy, &roots).is_err());
    }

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

    #[tokio::test]
    async fn revocations_are_required_or_waived_explicitly() {
        let args = TrustArgs {
            url: DEFAULT_URL.into(),
            releases: vec![RELEASE.into()],
            measurements: None,
            revocations: None,
            no_revocations: false,
            min_tcb: None,
            genesis: None,
            tofu: false,
        };
        let err = establish(&args).await.unwrap_err();
        assert!(err.to_string().contains("--no-revocations"), "{err}");
        let http = TrustArgs {
            url: "http://kbs.ontriton.io".into(),
            ..args
        };
        let err = establish(&http).await.unwrap_err();
        assert!(err.to_string().contains("https://"), "{err}");
    }
}
