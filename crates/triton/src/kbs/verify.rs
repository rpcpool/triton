//! `triton kbs verify`: fetches the genesis record and a fresh evidence answer over TLS, verifies
//! them and every RA-TLS leaf that the connection presented, then checks the genesis pin.
//! `triton machine` runs the same checks before it trusts the KBS. Crypto checks come from `triton-attest`.

use std::collections::BTreeMap;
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
use triton_attest::genesis::{MAX_RECORD_LEN, MAX_VCEK_LEN, check_issued_by, kds_vcek_urls};
use triton_attest::handoff::SuccessorEntry;
use triton_attest::handoff::chain::{Chain, End, Holder, MAX_CHAIN_LEN, SignedRelease, Walk};
use triton_attest::series::{HOST_TEMPLATE, check_host as check_series_host};
use triton_attest::{
    BindingDoc, Expectations, GenesisDoc, GenesisRecord, Product, Revocations, Roots, Tcb,
    Verified, check_server_name, verify_evidence, verify_leaf_for_genesis,
};
use x509_cert::Certificate;
use x509_cert::der::{Decode as _, DecodePem as _, Encode as _, EncodePem as _, pem::LineEnding};

use super::release::{self, Releases};
use super::{floor, http, series};
use crate::machine::config;

/// The path where the KBS serves its genesis record.
pub const GENESIS_PATH: &str = "/.well-known/triton-kbs/genesis";
/// The path where the KBS answers a nonce with a fresh report.
pub const EVIDENCE_PATH: &str = "/.well-known/triton-kbs/evidence";
/// The path where the KBS serves its handoff chain from genesis.
pub const CHAIN_PATH: &str = "/.well-known/triton-kbs/chain";
const MAX_EVIDENCE_LEN: usize = 64 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);

/// How to reach and trust the KBS. `triton kbs verify` and `triton machine` share these flags.
#[derive(clap::Args, Debug, Clone)]
pub struct TrustArgs {
    /// KBS series label, such as a. The KBS of a series is at https://kbs-<series>.ontriton.io.
    /// Without it: `kbs_series` in the config file, then the label that https://kbs.ontriton.io
    /// points to. The label only selects a host. The genesis pin decides the trust.
    #[arg(
        long = "kbs-series",
        visible_alias = "series",
        env = "TRITON_KBS_SERIES",
        verbatim_doc_comment
    )]
    pub series: Option<String>,
    /// KBS base URL instead of the URL of the series. It must be https://, and its host must
    /// be the host of the series in the verified genesis record.
    #[arg(
        long = "kbs-url",
        visible_alias = "url",
        env = "TRITON_KBS_URL",
        verbatim_doc_comment
    )]
    pub url: Option<String>,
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
    /// The pinned genesis hash of the series, 128 hex characters. It overrides the pin of the
    /// series under `[kbs_genesis]` in the config file.
    #[arg(long, env = "TRITON_KBS_GENESIS")]
    pub genesis: Option<String>,
    /// DANGEROUS. With no pin for the series, trust this KBS genesis on first use and save its hash with mode 0600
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

impl Policy<'_> {
    /// Checks one VM that held the identity before the live one: its release is not revoked
    /// and its TCB at the handoff meets the product's minimum.
    fn check_holder(&self, holder: &Holder<'_>) -> triton_attest::Result<()> {
        if self.revocations.revoked.iter().any(|r| r == holder.release) {
            return Err(triton_attest::Error::Revoked(holder.release.to_owned()));
        }
        let min = self.min_for(holder.product);
        if !holder.tcb.meets(&min) {
            return Err(triton_attest::Error::Handoff(format!(
                "the {} TCB {} of {} is below the minimum {min}",
                holder.product, holder.tcb, holder.release
            )));
        }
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
    /// The handoff chain JSON, and the signed files of each release that an entry in it names.
    pub handoffs: Vec<u8>,
    pub signed: BTreeMap<String, SignedRelease>,
}

/// The evidence endpoint's answer. `report` is standard base64 of the raw report.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceResponse {
    report: String,
    vcek_pem: String,
    binding: String,
}

/// One verified step of the handoff chain.
#[derive(Debug, Serialize)]
pub struct Handoff {
    pub generation: u64,
    pub release: String,
    pub measurement: String,
    pub chip_id: String,
    /// Whether the step moved the identity to another build under an approved successor entry.
    pub upgrade: bool,
}

/// One verified RA-TLS leaf of the live endpoint.
#[derive(Debug, Serialize)]
pub struct Live {
    pub release: String,
    pub measurement: String,
    pub tcb: String,
    /// The handoff count, the chain head and the grant count that this instance reports.
    pub generation: u64,
    pub chain_head: String,
    pub grants: u64,
    /// The hash of the handoff authority descriptor of the build that serves.
    pub handoff_authority: String,
    /// Whether that hash is the descriptor of this CLI build.
    pub handoff_authority_known: bool,
    /// Whether it differs from the genesis authority. Only a handoff changes it.
    pub handoff_authority_rotated: bool,
}

/// The result of a successful verification.
#[derive(Debug, Serialize)]
pub struct Checked {
    pub url: String,
    /// The series label in the verified genesis record, and the generation of the live VM.
    pub series: String,
    pub generation: u64,
    /// The genesis hash: `triton-attest` hashes the doc with the genesis domain prefix.
    pub genesis: String,
    pub genesis_id: String,
    pub genesis_release: String,
    pub genesis_measurement: String,
    pub genesis_tcb: String,
    /// The hash of the handoff authority descriptor in the genesis doc: the authority at
    /// generation 0. Each live leaf names the authority of the build that serves now.
    pub handoff_authority: String,
    /// Whether that hash is the descriptor of this CLI build: the release workflow alone.
    pub handoff_authority_known: bool,
    pub product: String,
    pub chip_id: String,
    /// Every handoff from genesis to the live instance, each verified under its sender's authority.
    pub handoffs: Vec<Handoff>,
    /// Where the VCEK came from: the record (the host's certificate table) or AMD KDS.
    pub vcek_source: String,
    pub live: Vec<Live>,
    /// The fresh nonce that the evidence report answered.
    pub nonce: String,
    pub evidence_release: String,
    pub evidence_tcb: String,
    /// The genesis CA certificate, PEM. Its key is the genesis `ca_pub`.
    pub ca_certificate: String,
    pub pin: String,
    /// The DER of every leaf this run verified. The writer connects only to one of them.
    #[serde(skip)]
    pub leaves: Vec<Vec<u8>>,
}

/// Resolves the series once, runs every check against its KBS and handles the pin of that
/// series. The result holds the genesis CA that `triton machine` hands to the guest.
pub async fn establish(args: &TrustArgs) -> anyhow::Result<Checked> {
    establish_at(args, &Target::Resolved).await
}

/// Which KBS a command talks to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// The KBS of the series that the flags, the config file or the pointer name.
    Resolved,
    /// The one KBS that a machine reads: its URL and its genesis CA certificate, PEM.
    Recorded { url: String, ca: String },
}

impl Target {
    /// The trust flags that reach this target. A URL or series flag that names another KBS
    /// than the recorded one is refused, so a write never lands where the machine does not read.
    fn flags(&self, flags: &TrustArgs) -> anyhow::Result<TrustArgs> {
        let mut out = flags.clone();
        let Self::Recorded { url: recorded, .. } = self else {
            return Ok(out);
        };
        if let Some(url) = flags.url.as_deref().filter(|u| !u.is_empty()) {
            ensure!(
                check_url(url)? == *recorded,
                "the KBS URL {url} is not {recorded}, the KBS that the machine reads"
            );
        }
        out.url = Some(check_url(recorded)?);
        if let Some(label) = flags.series.as_deref().filter(|s| !s.is_empty()) {
            let host = reqwest::Url::parse(recorded)?;
            check_series_host(HOST_TEMPLATE, label, host.host_str().unwrap_or_default())
                .with_context(|| {
                    format!(
                        "KBS series {label} is not the series of {recorded}, the KBS that the \
                         machine reads"
                    )
                })?;
        }
        Ok(out)
    }

    /// Requires that the verified KBS is this target: for a record, the same URL and genesis CA.
    fn check(&self, checked: &Checked) -> anyhow::Result<()> {
        let Self::Recorded { url, ca } = self else {
            return Ok(());
        };
        ensure!(
            checked.url == *url,
            "the verified KBS is {}, and the machine reads {url}",
            checked.url
        );
        ensure!(
            checked.ca_certificate.trim() == ca.trim(),
            "the KBS at {url} has another genesis CA than the one in the machine's init-data: \
             the machine does not trust this KBS identity"
        );
        Ok(())
    }
}

/// `establish` for the KBS in `wanted`. A KBS that is not the target leaves no pin and no generation floor.
pub async fn establish_at(args: &TrustArgs, wanted: &Target) -> anyhow::Result<Checked> {
    let args = &wanted.flags(args)?;
    if let Some(url) = &args.url {
        check_url(url)?;
    }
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
    let local = series::local(
        args.series.as_deref(),
        args.url.as_deref(),
        file.kbs_series.as_deref(),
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

    let target = match local {
        Some(target) => target,
        None => series::from_pointer().await?,
    };
    let url = target.url.clone();
    let mut session = fetch(&url).await?;
    check_host(&url, &session.leaves)?;
    // An upgrade in the chain counts only for a release whose workflow signed its files.
    let root = triton_release::sigstore::trusted_root()?;
    for tag in entry_releases(&session.handoffs)? {
        if !release::complete(&dir.join(&tag)) {
            eprintln!("triton: fetching KBS release {tag} into {}", dir.display());
            release::fetch(&dir, &tag).await?;
        }
        let signed = release::signed(&dir, &tag, &root)?;
        session.signed.insert(tag, signed);
    }
    let record = GenesisRecord::from_json(&session.genesis).context("parse the genesis record")?;
    let kds = match record.vcek {
        Some(_) => None,
        None => Some(fetch_kds_vcek(&record.report).await?),
    };
    let mut checked = check(&session, kds.as_deref(), &policy, &Roots::pinned()?)?;
    checked.url = url;
    series::check_target(&target, &checked.series)?;
    let pin = series::resolve_pin(
        args.genesis.as_deref(),
        file.kbs_genesis.as_ref(),
        &path,
        &checked.series,
    )?;
    let action = check_pin(
        &checked.series,
        &checked.genesis,
        pin.as_ref(),
        args.tofu,
        &path,
    )?;
    commit(&mut checked, action, &path, &floor::root()?, wanted)?;
    Ok(checked)
}

/// Checks the target, then stores what this run trusts: a first-use pin and the generation floor.
fn commit(
    checked: &mut Checked,
    action: PinAction,
    config: &Path,
    floor_root: &Path,
    target: &Target,
) -> anyhow::Result<()> {
    target.check(checked)?;
    checked.pin = match action {
        PinAction::Matched => "matched".into(),
        PinAction::Trust => {
            eprintln!(
                "triton: WARNING: --tofu trusts genesis {} of KBS series {} on first use. A \
                 network attacker can serve an honest public KBS image under a genesis it \
                 controls. Compare this hash with the published value.",
                checked.genesis, checked.series
            );
            series::save_pin(config, &checked.series, &checked.genesis)?;
            format!("trusted on first use and saved to {}", config.display())
        }
    };
    floor::advance(floor_root, &checked.genesis, checked.generation)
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

/// Verifies the genesis record, every leaf and the evidence answer against the genesis identity,
/// and finds the genesis CA certificate. `kds_vcek` is the AMD KDS VCEK for a record without one.
pub fn check(
    session: &Session,
    kds_vcek: Option<&[u8]>,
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
    let genesis = record
        .verify_with_vcek(vcek, &expect, roots)
        .context("verify the genesis record")?;
    policy
        .check(&genesis)
        .context("verify the genesis record")?;
    let own = triton_attest::authority::descriptor();
    let own_authority = hex::encode(own.hash()?);
    let end = walk(session, &record.doc, &genesis, &own, policy, roots)
        .context("verify the handoff chain from genesis")?;
    if session.leaves.is_empty() {
        bail!("the KBS presented no TLS certificate");
    }
    let mut live = Vec::new();
    for leaf in &session.leaves {
        let (v, binding) = verify_leaf_for_genesis(leaf, &record.doc, &expect, roots)
            .context("verify the live RA-TLS certificate against the genesis identity")?;
        policy
            .check(&v)
            .context("verify the live RA-TLS certificate")?;
        check_chain_end(&end, &v, &binding).context("the live RA-TLS certificate")?;
        live.push(live_leaf(v, binding, &record.doc, &own_authority));
    }
    let evidence = check_evidence(session, &record.doc, policy, roots, &end)
        .context("verify the evidence answer to a fresh nonce")?;
    let ca_certificate = find_ca(&session.chain, &session.leaves, &record.doc.ca_pub)?;
    Ok(Checked {
        url: String::new(),
        series: record.doc.series.clone(),
        generation: end.generation,
        genesis: hex::encode(record.hash()?),
        genesis_id: record.doc.genesis_id.clone(),
        genesis_release: genesis.release,
        genesis_measurement: hex::encode(genesis.measurement),
        genesis_tcb: genesis.tcb.to_string(),
        handoff_authority_known: record.doc.handoff_authority == own_authority,
        handoff_authority: record.doc.handoff_authority.clone(),
        product: genesis.product.to_string(),
        chip_id: hex::encode(&genesis.chip_id),
        handoffs: end
            .steps
            .iter()
            .map(|s| Handoff {
                generation: s.record.generation,
                release: s.record.to.release.clone(),
                measurement: s.record.to.measurement.clone(),
                chip_id: s.record.to.chip_id.clone(),
                upgrade: s.upgrade,
            })
            .collect(),
        vcek_source: vcek_source.into(),
        live,
        nonce: hex::encode(session.nonce),
        evidence_release: evidence.release,
        evidence_tcb: evidence.tcb.to_string(),
        ca_certificate,
        pin: String::new(),
        leaves: session.leaves.clone(),
    })
}

/// Verifies the evidence answer: REPORT_DATA commits to the nonce and to the binding doc of one
/// leaf of this session, and the binding doc names the genesis keys.
fn check_evidence(
    session: &Session,
    doc: &GenesisDoc,
    policy: &Policy<'_>,
    roots: &Roots,
    end: &End,
) -> anyhow::Result<Verified> {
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
                check_chain_end(end, &v, &binding)?;
                return Ok(v);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last.map_or_else(
        || anyhow::anyhow!("the session has no leaf"),
        anyhow::Error::new,
    ))
}

/// The release tags of the successor entries in a chain.
fn entry_releases(json: &[u8]) -> anyhow::Result<Vec<String>> {
    let chain = Chain::from_json(json).context("parse the handoff chain")?;
    let mut tags = Vec::new();
    for link in &chain.records {
        if !link.entry.is_empty() {
            let entry = SuccessorEntry::from_canonical_json(&link.entry)?;
            tags.push(entry.release.as_str().to_owned());
        }
    }
    tags.sort();
    tags.dedup();
    Ok(tags)
}

/// The fetched chain. A KBS without the chain route gets the empty chain of its genesis
/// record, and the live binding must then name generation 0.
fn chain_or_empty(fetched: Option<Vec<u8>>, genesis: &[u8]) -> anyhow::Result<Vec<u8>> {
    if let Some(chain) = fetched {
        return Ok(chain);
    }
    let record = GenesisRecord::from_json(genesis).context("parse the genesis record")?;
    let empty = Chain {
        genesis: record.hash()?,
        records: Vec::new(),
    };
    Ok(empty.to_json()?)
}

/// Walks the chain from the verified genesis. This build knows its own authority descriptor.
fn walk(
    session: &Session,
    doc: &GenesisDoc,
    genesis: &Verified,
    own: &triton_attest::authority::Descriptor,
    policy: &Policy<'_>,
    roots: &Roots,
) -> anyhow::Result<End> {
    let chain = Chain::from_json(&session.handoffs).context("parse the handoff chain")?;
    let genesis_chip: [u8; 64] = genesis
        .chip_id
        .as_slice()
        .try_into()
        .context("the genesis chip ID")?;
    let release = |tag: &str| session.signed.get(tag).cloned();
    let holder = |holder: &Holder<'_>| policy.check_holder(holder);
    let end = Walk {
        genesis: doc,
        genesis_measurement: genesis.measurement,
        genesis_chip,
        roots,
        authorities: std::slice::from_ref(own),
        release: &release,
        holder: &holder,
    }
    .verify(&chain)?;
    Ok(end)
}

/// A live report and its binding doc must be the instance at the end of the chain.
fn check_chain_end(end: &End, v: &Verified, binding: &BindingDoc) -> anyhow::Result<()> {
    ensure!(
        binding.generation == end.generation && binding.chain_head == hex::encode(end.head),
        "it names generation {} and chain head {}, and the chain ends at generation {} with \
         head {}",
        binding.generation,
        binding.chain_head,
        end.generation,
        hex::encode(end.head)
    );
    ensure!(
        binding.handoff_authority == end.handoff_authority,
        "it names handoff authority {}, and the chain gives {}",
        binding.handoff_authority,
        end.handoff_authority
    );
    ensure!(
        v.release == end.release
            && hex::encode(v.measurement) == end.measurement
            && hex::encode(&v.chip_id) == end.chip_id,
        "its release, MEASUREMENT or chip is not the receiver of the last handoff"
    );
    Ok(())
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
    binding.check_chain_start(&doc.hash()?)?;
    binding.check_authority_start(&doc.handoff_authority)?;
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

/// Compares the verified genesis hash with the pin of `series`. With no pin it fails unless
/// `tofu` is set.
pub fn check_pin(
    series: &str,
    genesis: &str,
    pin: Option<&[u8; 64]>,
    tofu: bool,
    config: &Path,
) -> anyhow::Result<PinAction> {
    match pin {
        Some(p) if hex::encode(p) == genesis => Ok(PinAction::Matched),
        Some(p) => bail!(
            "the KBS genesis {genesis} is not the pinned genesis {} of series {series}: this KBS \
             is another series",
            hex::encode(p)
        ),
        None if tofu => Ok(PinAction::Trust),
        None => bail!(
            "no genesis pin for KBS series {series}. The verified KBS genesis is {genesis}. \
             Compare it with the published value, then pass --genesis {genesis} or put these \
             lines in {}:\n{}\n--tofu trusts it on first use, which a network attacker can exploit",
            config.display(),
            series::pin_lines(series, genesis)
        ),
    }
}

/// The display form of a leaf that `verify_leaf_for_genesis` accepted for `doc`.
fn live_leaf(
    v: triton_attest::Verified,
    binding: BindingDoc,
    doc: &triton_attest::GenesisDoc,
    own_authority: &str,
) -> Live {
    Live {
        release: v.release,
        measurement: hex::encode(v.measurement),
        tcb: v.tcb.to_string(),
        generation: binding.generation,
        chain_head: binding.chain_head,
        grants: binding.grants,
        handoff_authority_known: binding.handoff_authority == own_authority,
        handoff_authority_rotated: binding.handoff_authority != doc.handoff_authority,
        handoff_authority: binding.handoff_authority,
    }
}

fn authority_label(known: bool) -> &'static str {
    if known {
        "the release workflow"
    } else {
        "unknown to this triton build"
    }
}

pub fn render(c: &Checked) -> String {
    let mut out = format!(
        "url          {}\nseries       {}\ngeneration   {}\ngenesis      {}\ngenesis id   {}\nrelease      {} at genesis\nmeasurement  {}\ntcb          {}\nauthority    {} at genesis ({})\nchip         {} {}\nvcek         from the {}\n",
        c.url,
        c.series,
        c.generation,
        c.genesis,
        c.genesis_id,
        c.genesis_release,
        c.genesis_measurement,
        c.genesis_tcb,
        c.handoff_authority,
        authority_label(c.handoff_authority_known),
        c.product,
        c.chip_id,
        c.vcek_source
    );
    for h in &c.handoffs {
        out.push_str(&format!(
            "handoff      generation {} to {} measurement {} chip {}: {}\n",
            h.generation,
            h.release,
            h.measurement,
            h.chip_id,
            if h.upgrade {
                "an approved successor release"
            } else {
                "the same build"
            }
        ));
    }
    for l in &c.live {
        out.push_str(&format!(
            "live         {} measurement {} tcb {} generation {} chain head {} grants {}: signed by the genesis CA\n",
            l.release, l.measurement, l.tcb, l.generation, l.chain_head, l.grants
        ));
        out.push_str(&format!(
            "authority    {} live ({}): {}\n",
            l.handoff_authority,
            authority_label(l.handoff_authority_known),
            if l.handoff_authority_rotated {
                "rotated since genesis, verified through the handoff chain"
            } else {
                "the genesis authority, verified through the handoff chain"
            }
        ));
    }
    out.push_str(&format!(
        "evidence     {} tcb {}: fresh for nonce {}\n",
        c.evidence_release, c.evidence_tcb, c.nonce
    ));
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
    let tls = rustls::ClientConfig::builder_with_provider(provider())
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
    let target = format!("{url}{CHAIN_PATH}");
    let handoffs = http::get_bounded_if_found(&client, &target, MAX_CHAIN_LEN)
        .await
        .context("fetch the handoff chain")?;
    let handoffs = chain_or_empty(handoffs, &genesis)?;
    let (leaves, chain) = capture.take();
    Ok(Session {
        genesis,
        evidence,
        nonce,
        leaves,
        chain,
        handoffs,
        signed: BTreeMap::new(),
    })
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
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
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
struct CaptureLeaves {
    seen: Mutex<Seen>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl CaptureLeaves {
    fn new() -> Self {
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
    use triton_attest::genesis::parse_pin;
    use triton_attest::{AllowlistEntry, RaTlsEvidence, evidence_report_data, testing};

    /// A record, a leaf and the CA from one TMK, and a leaf from another TMK, from the test AMD
    /// chain. `write_cli_fixtures` in triton-kbs-keyd writes them.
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
        evidence_with(leaf, nonce, |_| {})
    }

    /// [`evidence`] with the leaf's binding doc changed by `edit` before the report binds it.
    fn evidence_with(leaf: &[u8], nonce: [u8; 32], edit: impl Fn(&mut BindingDoc)) -> Vec<u8> {
        let binding = RaTlsEvidence::from_certificate(leaf).unwrap().binding;
        let mut doc = BindingDoc::from_canonical_json(&binding).unwrap();
        edit(&mut doc);
        let binding = doc.canonical_json().unwrap();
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
            handoffs: empty_chain(record),
            signed: BTreeMap::new(),
        }
    }

    /// The chain of an instance at generation 0: no record.
    fn empty_chain(record: &[u8]) -> Vec<u8> {
        let genesis = GenesisRecord::from_json(record)
            .and_then(|r| r.hash())
            .unwrap_or([0; 64]);
        Chain {
            genesis,
            records: Vec::new(),
        }
        .to_json()
        .unwrap()
    }

    #[test]
    fn a_kbs_without_the_chain_route_has_the_empty_chain() {
        // A fetched chain stays as it came.
        assert_eq!(chain_or_empty(Some(b"x".to_vec()), GENESIS).unwrap(), b"x");
        // A missing route gives the chain that a generation 0 binding must name.
        let chain = chain_or_empty(None, GENESIS).unwrap();
        assert_eq!(chain, empty_chain(GENESIS));
        let mut s = session(GENESIS, &[LEAF]);
        s.handoffs = chain;
        run_with(&s, &good_releases(), test_floor).unwrap();
        assert!(chain_or_empty(None, b"{}").is_err());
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
        check(s, None, &policy, &testing::roots())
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
        // The instance never took a handoff: its chain head is the genesis hash.
        assert_eq!(c.live[0].generation, 0);
        assert_eq!(c.live[0].chain_head, c.genesis);
        assert_eq!(c.live[0].grants, 0);
        // The genesis doc names the handoff authority of the build that ran genesis.
        assert_eq!(c.handoff_authority, record.doc.handoff_authority);
        assert!(c.handoff_authority_known);
        assert_eq!(c.evidence_release, RELEASE);
        assert_eq!(c.nonce, hex::encode(NONCE));
        let text = render(&c);
        assert!(text.contains(&format!("genesis      {}\n", c.genesis)));
        assert!(text.contains("fresh for nonce"));
        assert!(text.contains(&format!(
            "authority    {} at genesis (the release workflow)\n",
            c.handoff_authority
        )));
        // At generation 0 the live authority is the genesis authority.
        assert_eq!(c.live[0].handoff_authority, c.handoff_authority);
        assert!(c.live[0].handoff_authority_known);
        assert!(!c.live[0].handoff_authority_rotated);
        assert!(text.contains(&format!(
            "authority    {} live (the release workflow): the genesis authority, verified through the handoff chain\n",
            c.handoff_authority
        )));
        assert!(text.contains(&format!(
            "generation 0 chain head {} grants 0: signed",
            c.genesis
        )));
    }

    #[test]
    fn a_later_generation_may_name_a_rotated_authority() {
        let record = GenesisRecord::from_json(GENESIS).unwrap();
        let own = record.doc.handoff_authority.clone();
        let binding = RaTlsEvidence::from_certificate(LEAF).unwrap().binding;
        let genesis_binding = BindingDoc::from_canonical_json(&binding).unwrap();
        let other = "b8".repeat(64);
        // Generation 0 with another authority is refused.
        let forged = BindingDoc {
            handoff_authority: other.clone(),
            ..genesis_binding.clone()
        };
        assert!(
            forged
                .check_authority_start(&record.doc.handoff_authority)
                .is_err()
        );
        // After a handoff the successor build may compile another authority list.
        let rotated = BindingDoc {
            generation: 1,
            chain_head: "ef".repeat(64),
            ..forged
        };
        rotated
            .check_authority_start(&record.doc.handoff_authority)
            .unwrap();
        let mut c = run_check(GENESIS, &[LEAF], &good_releases()).unwrap();
        let verified = |c: &Checked| triton_attest::Verified {
            product: Product::Milan,
            release: c.live[0].release.clone(),
            measurement: testing::ReportFields::default().measurement,
            policy: triton_attest::GuestPolicy(0x30000),
            tcb: testing::TCB,
            chip_id: Vec::new(),
        };
        let live = live_leaf(verified(&c), rotated, &record.doc, &own);
        assert_eq!(live.generation, 1);
        assert_eq!(live.handoff_authority, other);
        assert!(live.handoff_authority_rotated);
        assert!(!live.handoff_authority_known);
        c.live = vec![live];
        let text = render(&c);
        assert!(text.contains(&format!(
            "authority    {own} at genesis (the release workflow)\n"
        )));
        assert!(text.contains(&format!(
            "authority    {other} live (unknown to this triton build): rotated since genesis, verified through the handoff chain\n"
        )));
        // A later generation with the genesis authority is not a rotation.
        let same = BindingDoc {
            generation: 1,
            ..genesis_binding
        };
        let live = live_leaf(verified(&c), same, &record.doc, &own);
        assert!(!live.handoff_authority_rotated && live.handoff_authority_known);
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
    fn generation_0_evidence_must_name_the_genesis_authority_and_chain_head() {
        // A signed answer for this nonce and TLS key, with another authority at generation 0.
        let mut s = session(GENESIS, &[LEAF]);
        s.evidence = evidence_with(LEAF, NONCE, |b| b.handoff_authority = "b8".repeat(64));
        let err = run_with(&s, &good_releases(), test_floor).unwrap_err();
        assert!(format!("{err:#}").contains("handoff_authority"), "{err:#}");
        s.evidence = evidence_with(LEAF, NONCE, |b| b.chain_head = "ef".repeat(64));
        let err = run_with(&s, &good_releases(), test_floor).unwrap_err();
        assert!(format!("{err:#}").contains("chain_head"), "{err:#}");
        // A later generation must be the end of the chain that the KBS served.
        s.evidence = evidence_with(LEAF, NONCE, |b| {
            b.generation = 1;
            b.chain_head = "ef".repeat(64);
            b.handoff_authority = "b8".repeat(64);
        });
        let err = run_with(&s, &good_releases(), test_floor).unwrap_err();
        assert!(
            format!("{err:#}").contains("the chain ends at generation 0"),
            "{err:#}"
        );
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
        check(&s, None, &policy, &testing::roots()).unwrap();
        policy.raise = parse_tcb_raise(&format!("ucode={}", testing::TCB.microcode + 1)).unwrap();
        assert!(check(&s, None, &policy, &testing::roots()).is_err());
        policy.floor = triton_attest::tcb::floor;
        policy.raise = TcbRaise::default();
        for p in Product::ALL {
            assert_eq!(policy.min_for(p), triton_attest::tcb::floor(p), "{p}");
        }
    }

    #[test]
    fn a_holder_in_the_chain_meets_the_revocations_and_the_tcb_minimum() {
        let r = good_releases();
        let none = Revocations::default();
        let measurement = hex::encode(testing::ReportFields::default().measurement);
        let holder = Holder {
            release: "kbs-v0.1.0",
            measurement: &measurement,
            product: Product::Milan,
            tcb: testing::TCB,
        };
        let mut policy = Policy {
            releases: &r,
            revocations: &none,
            floor: test_floor,
            raise: TcbRaise::default(),
        };
        policy.check_holder(&holder).unwrap();
        // A release that was revoked after it held the identity.
        let revoked = Revocations::from_json(br#"{"version":1,"revoked":["kbs-v0.1.0"]}"#).unwrap();
        policy.revocations = &revoked;
        let err = policy.check_holder(&holder).unwrap_err();
        assert!(err.to_string().contains("kbs-v0.1.0 is revoked"), "{err}");
        // A holder below the product's minimum.
        policy.revocations = &none;
        policy.floor = triton_attest::tcb::floor;
        let err = policy.check_holder(&holder).unwrap_err();
        assert!(err.to_string().contains("below the minimum"), "{err}");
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

    /// The record of the fixtures names series a. Its KBS is trusted at the host of series a
    /// alone, and only as series a.
    #[test]
    fn the_record_series_must_be_the_series_of_the_connected_host() {
        use series::{Source, Target, check_target};
        let c = run_check(GENESIS, &[LEAF], &good_releases()).unwrap();
        assert_eq!((c.series.as_str(), c.generation), ("a", 0));
        let text = render(&c);
        assert!(
            text.contains("\nseries       a\ngeneration   0\n"),
            "{text}"
        );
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
        let err = check(&s, None, &policy, &testing::roots()).unwrap_err();
        assert!(format!("{err:#}").contains("revoked"), "{err:#}");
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
            check_pin("a", &c.genesis, Some(&pin), false, path).unwrap(),
            PinAction::Matched
        );
        assert_eq!(
            check_pin("a", &c.genesis, Some(&pin), true, path).unwrap(),
            PinAction::Matched
        );
        let err = check_pin("a", &c.genesis, Some(&[7; 64]), true, path).unwrap_err();
        assert!(err.to_string().contains("another series"), "{err}");
        let err = check_pin("a", &c.genesis, None, false, path).unwrap_err();
        let lines = format!("[kbs_genesis]\na = \"{}\"", c.genesis);
        assert!(err.to_string().contains(&lines), "{err}");
        assert!(err.to_string().contains("for KBS series a"), "{err}");
        assert_eq!(
            check_pin("a", &c.genesis, None, true, path).unwrap(),
            PinAction::Trust
        );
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
        let err = check(&s, None, &policy, &roots).unwrap_err();
        assert!(format!("{err:#}").contains("KDS"), "{err:#}");
        let c = check(&s, Some(testing::VCEK_DER), &policy, &roots).unwrap();
        assert_eq!(c.vcek_source, "AMD KDS");
        // A VCEK for another chip fails the report checks.
        let other = include_bytes!("../../../triton-attest/tests/data/vcek_milan.der");
        assert!(check(&s, Some(other), &policy, &roots).is_err());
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
        trust
    }

    const KBS_A: &str = "https://kbs-a.ontriton.io";

    fn recorded(ca: &str) -> Target {
        Target::Recorded {
            url: KBS_A.into(),
            ca: ca.into(),
        }
    }

    #[test]
    fn a_recorded_target_takes_only_flags_that_name_it() {
        let target = recorded("ca");
        // No flag: the recorded URL, so the config series and the pointer are never asked.
        let t = target.flags(&trust(&[])).unwrap();
        assert_eq!((t.url.as_deref(), t.series), (Some(KBS_A), None));
        // Flags that name the same KBS pass. The series flag stays for the record check.
        let same = trust(&["--kbs-url", "https://kbs-a.ontriton.io/", "--series", "a"]);
        let t = target.flags(&same).unwrap();
        assert_eq!(
            (t.url.as_deref(), t.series.as_deref()),
            (Some(KBS_A), Some("a"))
        );
        // Another series or URL is refused before any request.
        let err = target.flags(&trust(&["--series", "b"])).unwrap_err();
        assert!(
            format!("{err:#}").contains("KBS series b is not"),
            "{err:#}"
        );
        let other = trust(&["--kbs-url", "https://kbs-b.ontriton.io"]);
        let err = target.flags(&other).unwrap_err().to_string();
        assert!(err.contains("the KBS that the machine reads"), "{err}");
        let http = trust(&["--kbs-url", "http://kbs-a.ontriton.io"]);
        assert!(target.flags(&http).is_err());
        // A resolved target keeps every flag.
        let b = trust(&["--series", "b"]);
        let t = Target::Resolved.flags(&b).unwrap();
        assert_eq!((t.url, t.series.as_deref()), (None, Some("b")));
    }

    #[test]
    fn a_kbs_that_is_not_the_target_leaves_no_pin_and_no_floor() {
        let dir = tempfile::tempdir().unwrap();
        let (config, floors) = (dir.path().join("config.toml"), dir.path().join("floors"));
        let mut c = run_check(GENESIS, &[LEAF], &good_releases()).unwrap();
        c.url = KBS_A.into();
        let ca = c.ca_certificate.clone();
        // The same URL under another genesis CA is another identity. So is another URL.
        let other_ca = recorded(&ca.replacen("MII", "MIJ", 1));
        let other_url = Target::Recorded {
            url: "https://kbs-b.ontriton.io".into(),
            ca: ca.clone(),
        };
        for (target, want) in [
            (&other_ca, "another genesis CA"),
            (&other_url, "the machine reads"),
        ] {
            for action in [PinAction::Trust, PinAction::Matched] {
                let err = commit(&mut c, action, &config, &floors, target).unwrap_err();
                assert!(err.to_string().contains(want), "{err}");
                assert!(!config.exists() && !floors.exists());
            }
        }
        // The recorded KBS gets both, and so does a resolved one.
        let own = recorded(&format!("{ca}\n"));
        commit(&mut c, PinAction::Trust, &config, &floors, &own).unwrap();
        let saved = std::fs::read_to_string(&config).unwrap();
        assert!(saved.contains(&c.genesis), "{saved}");
        assert!(floors.join(&c.genesis).exists());
        assert!(c.pin.starts_with("trusted on first use"), "{}", c.pin);
        commit(
            &mut c,
            PinAction::Matched,
            &config,
            &floors,
            &Target::Resolved,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn revocations_are_required_or_waived_explicitly() {
        let args = TrustArgs {
            series: None,
            url: Some("https://kbs-a.ontriton.io".into()),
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
            url: Some("http://kbs-a.ontriton.io".into()),
            ..args
        };
        let err = establish(&http).await.unwrap_err();
        assert!(err.to_string().contains("https://"), "{err}");
    }
}
