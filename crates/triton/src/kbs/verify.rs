//! `triton kbs verify`: fetches the genesis record and a fresh evidence answer over TLS, verifies
//! them and every RA-TLS leaf that the connection presented, then checks the genesis pin.
//! `triton machine` runs the same checks before it trusts the KBS. Crypto checks come from `triton-attest`.

use std::collections::BTreeMap;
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
use triton_attest::authority::Descriptor;
use triton_attest::genesis::{MAX_RECORD_LEN, MAX_VCEK_LEN, check_issued_by, kds_vcek_urls};
use triton_attest::handoff::chain::{Chain, End, Holder, MAX_CHAIN_LEN, Walk};
use triton_attest::release::Measurements;
use triton_attest::{
    Allowlist, BindingDoc, Cpu, Expectations, GenesisDoc, GenesisRecord, Product,
    Report as SnpReport, Roots, Tcb, Vcek, Verified, check_server_name, verify_evidence,
    verify_leaf_for_genesis,
};
use x509_cert::Certificate;
use x509_cert::der::{Decode as _, DecodePem as _, Encode as _, EncodePem as _, pem::LineEnding};

use super::trust::Checkpoint;
use super::{http, release};

/// The path where the KBS serves its genesis record.
pub const GENESIS_PATH: &str = "/.well-known/triton-kbs/genesis";
/// The path where the KBS answers a nonce with a fresh report.
pub const EVIDENCE_PATH: &str = "/.well-known/triton-kbs/evidence";
/// The path where the KBS serves its handoff chain from genesis.
pub const CHAIN_PATH: &str = "/.well-known/triton-kbs/chain";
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
    /// be the host of the series in the verified genesis record.
    #[arg(
        long = "kbs-url",
        visible_alias = "url",
        env = "TRITON_KBS_URL",
        hide = true,
        verbatim_doc_comment
    )]
    pub url: Option<String>,
    /// Accept only these KBS release tags, such as kbs-v0.1.0. Repeat it or separate tags with
    /// commas. Without it the CLI accepts the releases that the KBS of the pinned series names:
    /// its genesis release and each approved successor, each with signed files.
    #[arg(
        long = "release",
        env = "TRITON_KBS_RELEASES",
        value_delimiter = ',',
        hide = true,
        verbatim_doc_comment
    )]
    pub releases: Vec<String>,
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
    ReleaseNames,
    ReleaseAssets,
    AmdVcek,
    Genesis,
    HandoffChain,
    LiveRaTls,
    FreshEvidence,
    GenesisCa,
    SignedPolicy,
}

impl Stage {
    fn label(self) -> &'static str {
        match self {
            Self::Configuration => "Local configuration",
            Self::TrustDocument => "Signed trust document",
            Self::KbsTarget => "KBS target selection",
            Self::KbsSession => "KBS session fetch",
            Self::TlsHostname => "TLS hostname check",
            Self::ReleaseNames => "Genesis and handoff release names",
            Self::ReleaseAssets => "Signed release assets",
            Self::AmdVcek => "AMD VCEK fetch",
            Self::Genesis => "Genesis attestation",
            Self::HandoffChain => "Handoff chain",
            Self::LiveRaTls => "Live RA-TLS attestation",
            Self::FreshEvidence => "Fresh nonce evidence",
            Self::GenesisCa => "Genesis CA match",
            Self::SignedPolicy => "Signed policy and genesis pin",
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
    Verified {
        series: &'a str,
        generation: u64,
        release: &'a str,
        /// The covered reports below the TCB minimum.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        excused: Vec<&'a Past>,
    },
    Failed {
        stage: Stage,
        error: String,
    },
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
                generation: checked.generation,
                release: &checked.evidence_release,
                excused: checked.excused().collect(),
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
        Outcome::Verified {
            series,
            generation,
            release,
            excused,
        } => {
            for past in excused {
                println!("Excused   {past}");
            }
            println!("Verified KBS series {series}, generation {generation}, release {release}");
            Ok(())
        }
        Outcome::Failed { stage, .. } => result
            .map(drop)
            .with_context(|| format!("{} failed", stage.label())),
    }
}

/// `floor` with each component of `signed` that is above it.
fn raised(floor: Tcb, signed: Tcb, product: Product) -> Tcb {
    let fmc = if product.has_fmc() {
        Some(floor.fmc.max(signed.fmc).unwrap_or(0))
    } else {
        floor.fmc
    };
    Tcb {
        bootloader: floor.bootloader.max(signed.bootloader),
        tee: floor.tee.max(signed.tee),
        snp: floor.snp.max(signed.snp),
        microcode: floor.microcode.max(signed.microcode),
        fmc,
    }
}

/// What a report must meet beyond `triton-attest`'s checks.
pub struct Policy<'a> {
    pub releases: &'a Allowlist,
    /// The per-product floor: `triton_attest::tcb::floor` outside tests.
    pub floor: fn(Product) -> Tcb,
    /// The minimums of the signed trust document. They only raise the floor.
    pub signed: &'a [(Product, Tcb)],
    /// The signed checkpoint of the series. The minimum does not apply to the reports it covers.
    pub checkpoint: Option<&'a Checkpoint>,
}

/// A past report that the signed checkpoint covers, against the minimum that a live VM meets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Past {
    /// The generation that the VM of the report held.
    pub generation: u64,
    /// What the VM did when it made the report: `genesis`, `receiver` or `sender`.
    pub role: &'static str,
    pub release: String,
    pub product: String,
    /// The lower of the reported TCB and the launch TCB.
    pub tcb: String,
    pub minimum: String,
    pub below_minimum: bool,
}

impl std::fmt::Display for Past {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "generation {} as {}: {} on {} tcb {}, {} the minimum {}",
            self.generation,
            self.role,
            self.release,
            self.product,
            self.tcb,
            if self.below_minimum { "BELOW" } else { "meets" },
            self.minimum
        )
    }
}

/// Checks that `chain` holds the record of `checkpoint`: a chain that forked before it does not.
pub(super) fn check_contains(chain: &Chain, checkpoint: &Checkpoint) -> anyhow::Result<()> {
    let (n, want) = (checkpoint.generation, &checkpoint.chain_head);
    let end = chain.records.len();
    ensure!(
        usize::try_from(n).is_ok_and(|n| n <= end),
        "the checkpoint is at generation {n}, and the handoff chain of this KBS ends at \
         generation {end}"
    );
    let have = hex::encode(chain.prefix(n)?.head()?);
    ensure!(
        have == *want,
        "the checkpoint names the chain head {want} at generation {n}, and the handoff chain of \
         this KBS has {have} there: this KBS has another history"
    );
    Ok(())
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
            allowlist: self.releases,
            report_data: [0; 64],
            host_data: [0; 32],
            vmpl: 0,
        }
    }

    /// The TCB minimum for `product` on `cpu`: the shared floor, raised by the signed minimum of
    /// the product.
    pub(super) fn min_for(&self, product: Product, cpu: Option<Cpu>) -> Tcb {
        let mut min = (self.floor)(product).on_cpu(product, cpu);
        for (_, signed) in self.signed.iter().filter(|(p, _)| *p == product) {
            min = raised(min, *signed, product);
        }
        min
    }

    /// Checks the TCB minimum of the VM's CPU.
    fn check(&self, v: &Verified) -> anyhow::Result<()> {
        let min = self.min_for(v.product, v.cpu);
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
    /// Checks one VM that held the identity before the live one: its TCB at the handoff meets
    /// the product's minimum.
    fn check_holder(&self, holder: &Holder<'_>) -> triton_attest::Result<()> {
        let min = self.min_for(holder.product, holder.cpu);
        if !holder.tcb.meets(&min) {
            return Err(triton_attest::Error::Handoff(format!(
                "the {} TCB {} of {} is below the minimum {min}",
                holder.product, holder.tcb, holder.release
            )));
        }
        Ok(())
    }

    /// The report of `holder` against the current minimum, for a report that needs not meet it.
    fn past(&self, role: &'static str, holder: &Holder<'_>) -> Past {
        let min = self.min_for(holder.product, holder.cpu);
        Past {
            generation: holder.generation,
            role,
            release: holder.release.to_owned(),
            product: holder.product.to_string(),
            tcb: holder.tcb.to_string(),
            minimum: min.to_string(),
            below_minimum: !holder.tcb.meets(&min),
        }
    }
}

/// What the TLS connections to the KBS returned.
#[derive(Clone)]
pub struct Session {
    pub genesis: Vec<u8>,
    pub evidence: Vec<u8>,
    pub nonce: [u8; 32],
    /// Every leaf the server presented, and the other certificates it sent.
    pub leaves: Vec<Vec<u8>>,
    pub chain: Vec<Vec<u8>>,
    /// The handoff chain JSON, and what each release that it names published.
    pub handoffs: Vec<u8>,
    pub signed: BTreeMap<String, Measurements>,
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
    /// The grants of this instance that no chain record shows, from the fresh evidence when it
    /// answered through this leaf: handoffs granted and not complete, or under way.
    pub open_grants: u64,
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
    /// Whether that hash is the descriptor of this CLI build, which names its approval key.
    pub handoff_authority_known: bool,
    pub product: String,
    pub chip_id: String,
    /// Every handoff from genesis to the live instance, each verified under its sender's authority.
    pub handoffs: Vec<Handoff>,
    /// The signed checkpoint of the series, and every past report that it covers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<Checkpoint>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<Past>,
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
    /// The ID of the approval key of this triton build, which signs the trust document.
    pub approval_key: String,
    /// The DER of every leaf this run verified. The writer connects only to one of them.
    #[serde(skip)]
    pub leaves: Vec<Vec<u8>>,
}

impl Checked {
    /// The past reports below the TCB minimum that only the signed checkpoint lets pass.
    pub(super) fn excused(&self) -> impl Iterator<Item = &Past> {
        self.history.iter().filter(|past| past.below_minimum)
    }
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

/// Verifies the genesis record, every leaf and the evidence answer against the genesis identity,
/// and finds the genesis CA certificate. `kds_vcek` is the AMD KDS VCEK for a record without one.
pub(super) fn check(
    session: &Session,
    kds_vcek: Option<&[u8]>,
    policy: &Policy<'_>,
    roots: &Roots,
    own: &Descriptor,
    advance: &mut impl FnMut(Stage),
) -> anyhow::Result<Checked> {
    advance(Stage::Genesis);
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
    let mut history = Vec::new();
    match policy.checkpoint {
        // [`walk`] checks that the chain holds the checkpoint.
        Some(_) => history.push(policy.past(
            "genesis",
            &Holder {
                generation: 0,
                record: 0,
                release: &genesis.release,
                measurement: &hex::encode(genesis.measurement),
                product: genesis.product,
                cpu: genesis.cpu,
                tcb: genesis.tcb,
            },
        )),
        None => policy
            .check(&genesis)
            .context("verify the genesis record")?,
    }
    advance(Stage::HandoffChain);
    let own_authority = hex::encode(own.hash()?);
    let (end, covered) = walk(session, &record.doc, &genesis, own, policy, roots)
        .context("verify the handoff chain from genesis")?;
    history.extend(covered);
    let marks = Marks::of(&session.handoffs)?;
    advance(Stage::LiveRaTls);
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
        let open = check_live(&end, &marks, &v, &binding).context("the live RA-TLS certificate")?;
        live.push(live_leaf(v, binding, &record.doc, &own_authority, open));
    }
    advance(Stage::FreshEvidence);
    let fresh = check_evidence(session, &record.doc, policy, roots, &end, &marks)
        .and_then(|fresh| {
            fresh_grants(live[fresh.at].grants, fresh.grants)?;
            Ok(fresh)
        })
        .context("verify the evidence answer to a fresh nonce")?;
    // The evidence is the fresher attestation of its instance, so its count is the report.
    live[fresh.at].open_grants = fresh.open_grants;
    let evidence = fresh.verified;
    advance(Stage::GenesisCa);
    let ca_certificate = find_ca(&session.chain, &session.leaves, &record.doc.ca_pub)?;
    Ok(Checked {
        url: String::new(),
        series: record.doc.series.clone(),
        generation: end.generation,
        genesis: hex::encode(record.hash()?),
        genesis_id: record.doc.genesis_id.clone(),
        genesis_release: genesis.release.clone(),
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
        checkpoint: policy.checkpoint.cloned(),
        history,
        vcek_source: vcek_source.into(),
        live,
        nonce: hex::encode(session.nonce),
        evidence_release: evidence.release,
        evidence_tcb: evidence.tcb.to_string(),
        ca_certificate,
        pin: String::new(),
        approval_key: String::new(),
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
    marks: &Marks,
) -> anyhow::Result<Fresh> {
    let (answer, report, vcek) = session.answer()?;
    let expect = policy.expectations();
    let mut last = None;
    for (at, leaf) in session.leaves.iter().enumerate() {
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
                let open_grants = check_live(end, marks, &v, &binding)?;
                return Ok(Fresh {
                    verified: v,
                    at,
                    grants: binding.grants,
                    open_grants,
                });
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last.map_or_else(
        || anyhow::anyhow!("the session has no leaf"),
        anyhow::Error::new,
    ))
}

/// The live instance, as its report in the evidence answer shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Instance {
    pub product: Product,
    /// The CPU in the report. It selects the TCB floor within a product.
    pub cpu: Option<Cpu>,
    pub chip_id: [u8; 64],
    pub measurement: [u8; 48],
    /// The lower of the reported and the launch TCB, and the committed TCB.
    pub tcb: Tcb,
    pub committed: Tcb,
    pub policy: triton_attest::GuestPolicy,
}

impl Instance {
    /// The instance of a raw report and its DER VCEK. The caller verified both.
    pub(super) fn of(report: &[u8], vcek: &[u8], roots: &Roots) -> anyhow::Result<Self> {
        let report = SnpReport::from_bytes(report)?;
        Ok(Self {
            product: Vcek::from_der(vcek)?.chain_to(roots)?,
            cpu: report.cpu(),
            chip_id: *report.chip_id(),
            measurement: *report.measurement(),
            tcb: report.lowest_tcb()?,
            committed: report.committed_tcb()?,
            policy: report.policy(),
        })
    }
}

impl Session {
    /// The live instance of a session that [`check`] accepted.
    pub(super) fn instance(&self, roots: &Roots) -> anyhow::Result<Instance> {
        let (_, report, vcek) = self.answer()?;
        Instance::of(&report, &vcek, roots)
    }

    /// The evidence answer with its raw report and DER VCEK.
    fn answer(&self) -> anyhow::Result<(EvidenceResponse, Vec<u8>, Vec<u8>)> {
        let answer: EvidenceResponse =
            serde_json::from_slice(&self.evidence).context("parse the evidence answer")?;
        let report = STANDARD
            .decode(&answer.report)
            .context("the evidence report is not base64")?;
        let vcek = Certificate::from_pem(answer.vcek_pem.as_bytes())
            .context("the evidence VCEK")?
            .to_der()?;
        Ok((answer, report, vcek))
    }
}

/// A verified evidence answer: the leaf it answered through, and the grants it names.
struct Fresh {
    verified: Verified,
    at: usize,
    grants: u64,
    open_grants: u64,
}

/// The fresh evidence names at least the grants of the leaf it answered through. Fewer is
/// rolled-back state.
fn fresh_grants(leaf: u64, evidence: u64) -> anyhow::Result<()> {
    ensure!(
        evidence >= leaf,
        "the fresh evidence names {evidence} grants, below the {leaf} grants of the RA-TLS \
         certificate that it answered through: the instance runs rolled-back state"
    );
    Ok(())
}

/// What the linked chain fixes beside its end: the grant count.
pub(super) struct Marks {
    pub(super) grants: u64,
}

impl Marks {
    pub(super) fn of(chain: &[u8]) -> anyhow::Result<Self> {
        let chain = Chain::from_json(chain).context("parse the handoff chain")?;
        let records = chain.linked()?;
        let grants = records.last().map_or(0, |r| r.grants);
        Ok(Self { grants })
    }

    /// The grants of a live instance beyond the chain end: grants without a recorded handoff.
    /// A count below the chain end is refused.
    fn open_grants(&self, binding: &BindingDoc) -> anyhow::Result<u64> {
        binding.grants.checked_sub(self.grants).with_context(|| {
            format!(
                "it names {} grants, below the {} grants at the end of the chain: the instance \
                 runs rolled-back state or the state of another chain",
                binding.grants, self.grants
            )
        })
    }
}

/// A live report and its binding doc are the instance at the end of the chain. Returns its
/// grants without a recorded handoff.
fn check_live(end: &End, marks: &Marks, v: &Verified, binding: &BindingDoc) -> anyhow::Result<u64> {
    check_chain_end(end, v, binding)?;
    marks.open_grants(binding)
}

/// Walks the chain from the verified genesis. `authority` is the descriptor of this build:
/// an upgrade that another one approved fails. The chain must hold the checkpoint
/// of `policy`. Also returns the reports that it covers.
pub(super) fn walk(
    session: &Session,
    doc: &GenesisDoc,
    genesis: &Verified,
    authority: &Descriptor,
    policy: &Policy<'_>,
    roots: &Roots,
) -> anyhow::Result<(End, Vec<Past>)> {
    let chain = Chain::from_json(&session.handoffs).context("parse the handoff chain")?;
    if let Some(checkpoint) = policy.checkpoint {
        check_contains(&chain, checkpoint).context("the signed trust document")?;
    }
    // The last record whose reports the checkpoint covers. Without one it covers none.
    let covered = policy.checkpoint.map_or(0, |c| c.generation);
    let past = std::cell::RefCell::new(Vec::new());
    let genesis_chip: [u8; 64] = genesis
        .chip_id
        .as_slice()
        .try_into()
        .context("the genesis chip ID")?;
    let release = |tag: &str| session.signed.get(tag).cloned();
    let holder = |holder: &Holder<'_>| {
        if holder.record > covered {
            return policy.check_holder(holder);
        }
        let receives = holder.generation == holder.record;
        let role = if receives { "receiver" } else { "sender" };
        past.borrow_mut().push(policy.past(role, holder));
        Ok(())
    };
    let end = Walk {
        genesis: doc,
        genesis_measurement: genesis.measurement,
        genesis_chip,
        genesis_policy: genesis.policy,
        roots,
        authority,
        release: &release,
        holder: &holder,
    }
    .verify(&chain)?;
    Ok((end, past.into_inner()))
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

/// Compares the verified genesis hash with the signed pin of `series` from the trust document
/// at `trust_url`. Without a signed pin the KBS cannot be verified.
pub fn check_pin(
    series: &str,
    genesis: &str,
    pin: Option<&[u8; 64]>,
    trust_url: &str,
) -> anyhow::Result<()> {
    match pin {
        Some(p) if hex::encode(p) == genesis => Ok(()),
        Some(p) => bail!(
            "the KBS genesis {genesis} is not the pinned genesis {} of series {series}: this KBS \
             is another series",
            hex::encode(p)
        ),
        None => bail!(
            "the signed trust document {trust_url} pins no genesis for KBS series {series}, so \
             this triton build cannot verify that KBS: only the signed trust document pins a KBS \
             genesis. The verified genesis of the KBS is {genesis}"
        ),
    }
}

/// The display form of a leaf that `verify_leaf_for_genesis` accepted for `doc`.
fn live_leaf(
    v: triton_attest::Verified,
    binding: BindingDoc,
    doc: &triton_attest::GenesisDoc,
    own_authority: &str,
    open_grants: u64,
) -> Live {
    Live {
        release: v.release,
        measurement: hex::encode(v.measurement),
        tcb: v.tcb.to_string(),
        generation: binding.generation,
        chain_head: binding.chain_head,
        grants: binding.grants,
        open_grants,
        handoff_authority_known: binding.handoff_authority == own_authority,
        handoff_authority_rotated: binding.handoff_authority != doc.handoff_authority,
        handoff_authority: binding.handoff_authority,
    }
}

/// Who approves the successors of a build. `known` tells that it has the authority of this one.
fn authority_label(known: bool) -> String {
    match triton_attest::authority::APPROVAL_KEY {
        _ if !known => "unknown to this triton build".into(),
        Some((key_id, _)) => format!("the approval key {key_id}"),
        None => "no approval key".into(),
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
    if let Some(checkpoint) = &c.checkpoint {
        out.push_str(&format!(
            "checkpoint   generation {} chain head {}: signed, and the history up to it needs not meet the tcb minimum\n",
            checkpoint.generation, checkpoint.chain_head
        ));
        for past in c.excused() {
            out.push_str(&format!("excused      {past}\n"));
        }
    }
    for l in &c.live {
        out.push_str(&format!(
            "live         {} measurement {} tcb {} generation {} chain head {} grants {}: signed by the genesis CA\n",
            l.release, l.measurement, l.tcb, l.generation, l.chain_head, l.grants
        ));
        if l.open_grants > 0 {
            out.push_str(&format!(
                "grants       {} of this instance without a recorded handoff\n",
                l.open_grants
            ));
        }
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
    out.push_str(&format!(
        "trust        the signed trust document, under the approval key {}\n",
        c.approval_key
    ));
    out
}

/// Fetches the VCEK for a report from AMD KDS. It tries each product that fits the report and
/// retries transient errors. The caller checks the VCEK against the pinned roots.
pub(super) async fn fetch_kds_vcek(report: &[u8]) -> anyhow::Result<Vec<u8>> {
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

/// Fetches the genesis record and an evidence answer for a fresh random nonce, and returns them
/// with every certificate the server presented.
pub(super) async fn fetch(url: &str, at: Option<SocketAddr>) -> anyhow::Result<Session> {
    let url = check_url(url)?;
    let capture = Arc::new(CaptureLeaves::new());
    let client = client(&url, at, capture.clone(), TIMEOUT)?;
    let base = url_at(&url, at)?;
    let genesis = http::get_bounded(&client, &format!("{base}{GENESIS_PATH}"), MAX_RECORD_LEN)
        .await
        .context("fetch the genesis record")?;
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|e| anyhow::anyhow!("random nonce: {e}"))?;
    let target = format!("{base}{EVIDENCE_PATH}?nonce={}", hex::encode(nonce));
    let evidence = http::get_bounded(&client, &target, MAX_EVIDENCE_LEN)
        .await
        .context("fetch the evidence")?;
    let target = format!("{base}{CHAIN_PATH}");
    let handoffs = http::get_bounded(&client, &target, MAX_CHAIN_LEN)
        .await
        .context("fetch the handoff chain")?;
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
    use triton_attest::genesis::parse_pin;
    use triton_attest::{AllowlistEntry, RaTlsEvidence, evidence_report_data, testing};

    /// A record, a leaf and the CA from one TMK, and a leaf from another TMK, from the test AMD
    /// chain. `write_cli_fixtures` in triton-kbs-keyd writes them.
    pub(crate) const GENESIS: &[u8] = include_bytes!("testdata/genesis.json");
    pub(crate) const LEAF: &[u8] = include_bytes!("testdata/leaf.der");
    pub(crate) const CA: &[u8] = include_bytes!("testdata/ca.der");
    const OTHER_LEAF: &[u8] = include_bytes!("testdata/other-leaf.der");
    const RELEASE: &str = "kbs-v0.1.0";
    pub(crate) const NONCE: [u8; 32] = [0x5a; 32];

    /// [`super::check`] with the authority of this build.
    fn check(
        session: &Session,
        kds_vcek: Option<&[u8]>,
        policy: &Policy<'_>,
        roots: &Roots,
        advance: &mut impl FnMut(Stage),
    ) -> anyhow::Result<Checked> {
        let own = triton_attest::authority::descriptor();
        super::check(session, kds_vcek, policy, roots, &own, advance)
    }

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
        evidence_with(leaf, nonce, |_| {})
    }

    /// [`evidence`] with the leaf's binding doc changed by `edit` before the report binds it.
    fn evidence_with(leaf: &[u8], nonce: [u8; 32], edit: impl Fn(&mut BindingDoc)) -> Vec<u8> {
        let binding = RaTlsEvidence::from_certificate(leaf).unwrap().binding;
        let mut doc = BindingDoc::from_canonical_json(&binding).unwrap();
        edit(&mut doc);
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

    fn test_floor(_: Product) -> Tcb {
        testing::TCB
    }

    fn run_with(s: &Session, r: &Allowlist, floor: fn(Product) -> Tcb) -> anyhow::Result<Checked> {
        let policy = Policy {
            releases: r,
            floor,
            signed: &[],
            checkpoint: None,
        };
        check(s, None, &policy, &testing::roots(), &mut |_| {})
    }

    fn run_check(record: &[u8], leaves: &[&[u8]], r: &Allowlist) -> anyhow::Result<Checked> {
        run_with(&session(record, leaves), r, test_floor)
    }

    /// The fixture record with one JSON field changed by `f`.
    fn edited(f: impl Fn(&mut serde_json::Map<String, serde_json::Value>)) -> Vec<u8> {
        let mut v: serde_json::Value = serde_json::from_slice(GENESIS).unwrap();
        f(v.as_object_mut().unwrap());
        serde_json::to_vec(&v).unwrap()
    }

    /// What the output calls the authority of this build, which can lack a key in a local build.
    fn own_label() -> String {
        triton_attest::authority::APPROVAL_KEY.map_or("no approval key".into(), |(key_id, _)| {
            format!("the approval key {key_id}")
        })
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
        let key = own_label();
        assert!(text.contains(&format!("genesis      {}\n", c.genesis)));
        assert!(text.contains("fresh for nonce"));
        assert!(text.contains(&format!(
            "authority    {} at genesis ({key})\n",
            c.handoff_authority
        )));
        // At generation 0 the live authority is the genesis authority.
        assert_eq!(c.live[0].handoff_authority, c.handoff_authority);
        assert!(c.live[0].handoff_authority_known);
        assert!(!c.live[0].handoff_authority_rotated);
        assert!(text.contains(&format!(
            "authority    {} live ({key}): the genesis authority, verified through the handoff chain\n",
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
            cpu: None,
            release: c.live[0].release.clone(),
            measurement: testing::ReportFields::default().measurement,
            policy: triton_attest::GuestPolicy(0x30000),
            tcb: testing::TCB,
            chip_id: Vec::new(),
        };
        let live = live_leaf(verified(&c), rotated, &record.doc, &own, 0);
        assert_eq!(live.generation, 1);
        assert_eq!(live.handoff_authority, other);
        assert!(live.handoff_authority_rotated);
        assert!(!live.handoff_authority_known);
        c.live = vec![live];
        let text = render(&c);
        let key = own_label();
        assert!(text.contains(&format!("authority    {own} at genesis ({key})\n")));
        assert!(text.contains(&format!(
            "authority    {other} live (unknown to this triton build): rotated since genesis, verified through the handoff chain\n"
        )));
        // A later generation with the genesis authority is not a rotation.
        let same = BindingDoc {
            generation: 1,
            ..genesis_binding
        };
        let live = live_leaf(verified(&c), same, &record.doc, &own, 2);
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
    fn a_live_instance_names_at_least_the_grant_count_of_the_chain_end() {
        // At generation 0 the chain is empty and holds no grant.
        let s = session(GENESIS, &[LEAF]);
        let mut marks = Marks::of(&s.handoffs).unwrap();
        assert_eq!(marks.grants, 0);
        let binding = RaTlsEvidence::from_certificate(LEAF).unwrap().binding;
        let mut binding = BindingDoc::from_canonical_json(&binding).unwrap();
        assert_eq!(marks.open_grants(&binding).unwrap(), 0);
        // A leaf of an instance whose grants did not complete names a higher count.
        binding.grants = 3;
        assert_eq!(marks.open_grants(&binding).unwrap(), 3);
        // A leaf below the count of the record that made its instance is refused.
        marks.grants = 4;
        let err = marks.open_grants(&binding).unwrap_err().to_string();
        assert!(
            err.starts_with("it names 3 grants, below the 4 grants at the end of the chain"),
            "{err}"
        );
        // The leaf path and the evidence path run the same check on the binding doc.
        let c = run_check(GENESIS, &[LEAF], &good_releases()).unwrap();
        let end = End {
            generation: 0,
            head: GenesisRecord::from_json(GENESIS).unwrap().hash().unwrap(),
            release: c.live[0].release.clone(),
            measurement: c.live[0].measurement.clone(),
            chip_id: c.chip_id.clone(),
            handoff_authority: c.handoff_authority.clone(),
            steps: Vec::new(),
        };
        let v = triton_attest::Verified {
            product: Product::Milan,
            cpu: None,
            release: c.live[0].release.clone(),
            measurement: testing::ReportFields::default().measurement,
            policy: triton_attest::GuestPolicy(0x30000),
            tcb: testing::TCB,
            chip_id: hex::decode(&c.chip_id).unwrap(),
        };
        let err = check_live(&end, &marks, &v, &binding).unwrap_err();
        assert!(err.to_string().contains("below the 4 grants"), "{err}");
        marks.grants = 0;
        assert_eq!(check_live(&end, &marks, &v, &binding).unwrap(), 3);
        // A verified run carries the count, and the report shows it only above 0.
        let mut c = run_check(GENESIS, &[LEAF], &good_releases()).unwrap();
        assert_eq!(c.live[0].open_grants, 0);
        assert!(!render(&c).contains("\ngrants "));
        c.live[0].open_grants = 3;
        assert!(
            render(&c).contains("\ngrants       3 of this instance without a recorded handoff\n")
        );
        assert_eq!(
            serde_json::to_value(&c).unwrap()["live"][0]["open_grants"],
            3
        );
    }

    #[test]
    fn the_fresh_evidence_gives_the_open_grants_of_its_instance() {
        // The leaf names 0 grants. Evidence that names as many reports none open.
        let c = run_check(GENESIS, &[LEAF], &good_releases()).unwrap();
        assert_eq!((c.live[0].grants, c.live[0].open_grants), (0, 0));
        // Evidence with a grant after the leaf was made: the fresher count is the report.
        let mut open = session(GENESIS, &[LEAF]);
        open.evidence = evidence_with(LEAF, NONCE, |b| b.grants = 1);
        let c = run_with(&open, &good_releases(), test_floor).unwrap();
        assert_eq!(c.live[0].open_grants, 1);
        assert!(
            render(&c).contains("\ngrants       1 of this instance without a recorded handoff\n")
        );
        assert_eq!(
            serde_json::to_value(&c).unwrap()["live"][0]["open_grants"],
            1
        );
        // Without a verified evidence answer there is no report at all.
        let mut none = session(GENESIS, &[LEAF]);
        none.evidence = b"{}".to_vec();
        assert!(run_with(&none, &good_releases(), test_floor).is_err());
    }

    #[test]
    fn evidence_with_fewer_grants_than_its_leaf_is_rolled_back_state() {
        fresh_grants(2, 2).unwrap();
        fresh_grants(2, 3).unwrap();
        let err = fresh_grants(2, 1).unwrap_err().to_string();
        assert_eq!(
            err,
            "the fresh evidence names 1 grants, below the 2 grants of the RA-TLS certificate \
             that it answered through: the instance runs rolled-back state"
        );
    }

    #[test]
    fn the_report_names_the_approval_key_of_the_trust_document() {
        let mut c = run_check(GENESIS, &[LEAF], &good_releases()).unwrap();
        c.approval_key = "test-only:v1".into();
        assert!(render(&c).ends_with(
            "trust        the signed trust document, under the approval key test-only:v1\n"
        ));
        assert_eq!(
            serde_json::to_value(&c).unwrap()["approval_key"],
            "test-only:v1"
        );
    }

    #[test]
    fn each_product_has_its_tcb_minimum() {
        // The test chain's Milan TCB is below the shared Milan floor.
        let s = session(GENESIS, &[LEAF]);
        let err = run_with(&s, &good_releases(), triton_attest::tcb::floor).unwrap_err();
        assert!(format!("{err:#}").contains("below the minimum"), "{err:#}");
        let r = good_releases();
        let mut policy = Policy {
            releases: &r,
            floor: test_floor,
            signed: &[],
            checkpoint: None,
        };
        check(&s, None, &policy, &testing::roots(), &mut |_| {}).unwrap();
        let above = [(
            Product::Milan,
            Tcb {
                microcode: testing::TCB.microcode + 1,
                ..testing::TCB
            },
        )];
        policy.signed = &above;
        assert!(check(&s, None, &policy, &testing::roots(), &mut |_| {}).is_err());
        policy.floor = triton_attest::tcb::floor;
        policy.signed = &[];
        for p in Product::ALL {
            assert_eq!(policy.min_for(p, None), triton_attest::tcb::floor(p), "{p}");
        }
        // Zen 4c has its own microcode floor, and a signed minimum still raises it.
        let genoa = triton_attest::tcb::floor(Product::Genoa);
        let zen4c = Some(Cpu {
            family: 0x19,
            model: 0xa0,
        });
        let min = policy.min_for(Product::Genoa, zen4c);
        assert_eq!(
            min,
            Tcb {
                microcode: 28,
                ..genoa
            }
        );
        for (signed, want) in [(27, 28), (31, 31)] {
            let signed = [(
                Product::Genoa,
                Tcb {
                    microcode: signed,
                    ..genoa
                },
            )];
            let policy = Policy {
                signed: &signed,
                ..policy
            };
            assert_eq!(policy.min_for(Product::Genoa, zen4c).microcode, want);
        }
    }

    #[test]
    fn a_holder_in_the_chain_meets_the_tcb_minimum() {
        let r = good_releases();
        let measurement = hex::encode(testing::ReportFields::default().measurement);
        let holder = Holder {
            generation: 0,
            record: 1,
            release: "kbs-v0.1.0",
            measurement: &measurement,
            product: Product::Milan,
            cpu: None,
            tcb: testing::TCB,
        };
        let mut policy = Policy {
            releases: &r,
            floor: test_floor,
            signed: &[],
            checkpoint: None,
        };
        policy.check_holder(&holder).unwrap();
        // A holder below the product's minimum.
        policy.floor = triton_attest::tcb::floor;
        let err = policy.check_holder(&holder).unwrap_err();
        assert!(err.to_string().contains("below the minimum"), "{err}");
    }

    #[test]
    fn a_signed_minimum_only_raises_the_floor() {
        let r = good_releases();
        let floor = triton_attest::tcb::floor;
        let min_for = |product, signed: Tcb| {
            let signed = [(product, signed)];
            let policy = Policy {
                releases: &r,
                floor,
                signed: &signed,
                checkpoint: None,
            };
            // A minimum of one product leaves the others alone.
            for other in Product::ALL.into_iter().filter(|p| *p != product) {
                assert_eq!(policy.min_for(other, None), floor(other));
            }
            policy.min_for(product, None)
        };
        let zero = Tcb {
            bootloader: 0,
            tee: 0,
            snp: 0,
            microcode: 0,
            fmc: None,
        };
        let (turin, milan) = (floor(Product::Turin), floor(Product::Milan));
        // A value below the floor keeps the floor.
        assert_eq!(min_for(Product::Turin, zero), turin);
        assert_eq!(
            min_for(
                Product::Turin,
                Tcb {
                    fmc: Some(0),
                    ..zero
                }
            ),
            turin
        );
        assert_eq!(min_for(Product::Milan, zero), milan);
        // Raising one component keeps the rest of the floor, FMC included.
        let above = Tcb {
            bootloader: 250,
            tee: 251,
            snp: 252,
            microcode: 253,
            fmc: Some(254),
        };
        let one: [fn(&mut Tcb, Tcb); 5] = [
            |t, a| t.bootloader = a.bootloader,
            |t, a| t.tee = a.tee,
            |t, a| t.snp = a.snp,
            |t, a| t.microcode = a.microcode,
            |t, a| t.fmc = a.fmc,
        ];
        for raise in one {
            let (mut signed, mut want) = (zero, turin);
            raise(&mut signed, above);
            raise(&mut want, above);
            assert_eq!(min_for(Product::Turin, signed), want);
        }
        // Products without FMC take none.
        assert_eq!(min_for(Product::Milan, above), Tcb { fmc: None, ..above });
    }

    /// The record of the fixtures names series a. Its KBS is trusted at the host of series a
    /// alone, and only as series a.
    #[test]
    fn the_record_series_must_be_the_series_of_the_connected_host() {
        use crate::kbs::series::{Source, Target, check_target};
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
        let policy = Policy {
            releases: &r,
            floor: test_floor,
            signed: &[],
            checkpoint: None,
        };
        let err = check(
            &session(GENESIS, &[LEAF]),
            None,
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
        let err = run_check(GENESIS, &[LEAF], &r).unwrap_err();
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
    fn the_pin_must_match_and_a_series_without_a_signed_pin_cannot_be_verified() {
        let c = run_check(GENESIS, &[LEAF], &good_releases()).unwrap();
        let pin = parse_pin(&c.genesis).unwrap();
        let url = "https://kbs.ontriton.io/.well-known/triton-kbs/v1.json";
        check_pin("a", &c.genesis, Some(&pin), url).unwrap();
        let err = check_pin("a", &c.genesis, Some(&[7; 64]), url).unwrap_err();
        assert!(err.to_string().contains("another series"), "{err}");
        let err = check_pin("a", &c.genesis, None, url).unwrap_err();
        let g = &c.genesis;
        assert_eq!(
            err.to_string(),
            format!(
                "the signed trust document {url} pins no genesis for KBS series a, so this \
                 triton build cannot verify that KBS: only the signed trust document pins a KBS \
                 genesis. The verified genesis of the KBS is {g}"
            )
        );
    }

    #[test]
    fn a_record_without_a_vcek_uses_the_kds_vcek() {
        let record = edited(|m| {
            m.remove("vcek");
        });
        let r = good_releases();
        let policy = Policy {
            releases: &r,
            floor: test_floor,
            signed: &[],
            checkpoint: None,
        };
        let roots = testing::roots();
        let s = session(&record, &[LEAF]);
        let err = check(&s, None, &policy, &roots, &mut |_| {}).unwrap_err();
        assert!(format!("{err:#}").contains("KDS"), "{err:#}");
        let c = check(&s, Some(testing::VCEK_DER), &policy, &roots, &mut |_| {}).unwrap();
        assert_eq!(c.vcek_source, "AMD KDS");
        // A VCEK for another chip fails the report checks.
        let other = include_bytes!("../../../triton-attest/tests/data/vcek_milan.der");
        assert!(check(&s, Some(other), &policy, &roots, &mut |_| {}).is_err());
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
        if !args.contains(&"--release") {
            trust.releases.clear();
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
        for hidden in ["--release", "--kbs-url", "--url", "--measurements"] {
            assert!(!help.contains(hidden), "{hidden}: {help}");
        }
        // The hidden flags still parse.
        let t = trust(&["--release", "kbs-v0.1.0,kbs-v0.2.0", "--measurements", "/m"]);
        assert_eq!(t.releases, ["kbs-v0.1.0", "kbs-v0.2.0"]);
        assert_eq!(t.measurements.as_deref(), Some(std::path::Path::new("/m")));
        trust(&["--kbs-url", "https://kbs-a.ontriton.io"]);
        // `fetch-release` and `entry` keep their folder flag in the help.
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
        let entry = kbs.find_subcommand_mut("entry").unwrap();
        for name in ["approve", "verify"] {
            let help = entry.find_subcommand_mut(name).unwrap().render_long_help();
            assert!(help.to_string().contains("--measurements"), "{name}");
        }
    }

    #[test]
    fn the_removed_flags_are_rejected() {
        use clap::Parser as _;
        #[derive(clap::Parser, Debug)]
        struct Cli {
            #[command(flatten)]
            trust: TrustArgs,
        }
        for removed in [
            "--no-revocations",
            "--tofu",
            "--revocations",
            "--genesis",
            "--min-tcb",
        ] {
            let err = Cli::try_parse_from(["t", removed, "r.json"]).unwrap_err();
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::UnknownArgument,
                "{removed}"
            );
        }
        // No argument reads a revocation list or a genesis pin from the environment.
        use clap::CommandFactory as _;
        let envs: Vec<String> = Cli::command()
            .get_arguments()
            .filter_map(|a| a.get_env().map(|e| e.to_string_lossy().into_owned()))
            .collect();
        assert!(envs.contains(&"TRITON_KBS_SERIES".to_owned()), "{envs:?}");
        for word in ["REVOCATION", "GENESIS", "PIN"] {
            assert!(!envs.iter().any(|e| e.contains(word)), "{word}: {envs:?}");
        }
    }
}
