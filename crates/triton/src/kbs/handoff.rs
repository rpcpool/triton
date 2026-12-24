//! `triton kbs handoff`: moves a KBS identity from the VM that serves it to a VM in receive
//! mode. It relays the four messages, checks every answer, and writes the adoption file. The
//! grant is the one step that no run can take back, so it needs `--grant`.

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use triton_attest::handoff::adopt::Adopt;
use triton_attest::handoff::chain::{Chain, Link, MAX_RECORDS};
use triton_attest::handoff::{Offer, Record, ReleaseTag, SuccessorEntry, check_succession};
use triton_attest::predecessors::Predecessors;
use triton_attest::{GenesisRecord, Report, Roots, Tcb, Vcek};

use super::establish::{self, Established, Ground, Net};
use super::http;
use super::release::{self, Loaded};
use super::verify::{self, CaptureLeaves, Checked, Instance, Policy, Session, TrustArgs};

const NONCE_PATH: &str = "/.well-known/triton-kbs/handoff/nonce";
const GRANT_PATH: &str = "/.well-known/triton-kbs/handoff/grant";
const OFFER_PATH: &str = "/.well-known/triton-kbs/handoff/offer";
const ACCEPT_PATH: &str = "/.well-known/triton-kbs/handoff/accept";
/// The longest answer of any handoff route.
const MAX_ANSWER: usize = 64 * 1024;
/// A grant and an acceptance run firmware calls.
const STEP_TIMEOUT: Duration = Duration::from_secs(180);

/// The grant that a run saved before it asked the receiver to accept.
const GRANT_FILE: &str = "grant.json";
/// The adoption file, the result of a handoff.
const ADOPT_FILE: &str = "adopt.bin";

const LONG_ABOUT: &str = "\
Move a KBS identity to a VM in receive mode.

Without --grant the command runs every check, prints the plan and changes nothing. With --grant \
it asks the sender for the grant. A grant cannot be taken back: the sender counts it for good and \
gives no other for 120 seconds. A refused grant changes nothing.

The receiver accepts one grant and then stops. A run that finds a saved grant in --out needs \
--grant too before it asks the receiver to accept.

Run the same command again after a failure. It continues from the files in --out.";

#[derive(clap::Args)]
#[command(long_about = LONG_ABOUT)]
pub struct Args {
    #[command(flatten)]
    trust: TrustArgs,
    /// The handoff listener of the VM that serves the series. Its host opens it on 127.0.0.1
    /// alone, so give the local end of a tunnel to that host.
    #[arg(long, value_name = "ADDR:PORT")]
    sender: SocketAddr,
    /// The handoff listener of the VM in receive mode, which `triton-kbs-launch run --receive`
    /// started. Its host opens it on 127.0.0.1 alone too.
    #[arg(long, value_name = "ADDR:PORT")]
    receiver: SocketAddr,
    /// Verify the sender at this public address in place of the DNS address of the series.
    #[arg(long, value_name = "ADDR:PORT")]
    public: Option<SocketAddr>,
    /// The approved successor entry. A move to another release needs it.
    #[arg(long, value_name = "FILE", requires = "approval")]
    entry: Option<PathBuf>,
    /// The approval of --entry, as `triton kbs entry approve` wrote it.
    #[arg(long, value_name = "FILE", requires = "entry")]
    approval: Option<PathBuf>,
    /// The folder of this one handoff. It gets the grant and the adoption file.
    #[arg(long, value_name = "DIR")]
    out: PathBuf,
    /// Ask the sender for the grant, or take the saved one, and ask the receiver to accept it.
    /// This step cannot be taken back.
    #[arg(long)]
    grant: bool,
}

/// Bytes as unpadded base64url, the form of every handoff route.
pub(super) mod b64 {
    use super::*;

    pub fn serialize<S: serde::Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        URL_SAFE_NO_PAD
            .decode(text)
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NonceAnswer {
    nonce: String,
}

/// The receiver's offer: the canonical doc, and the report and VCEK that bind it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Offered {
    #[serde(with = "b64")]
    pub offer: Vec<u8>,
    #[serde(with = "b64")]
    pub report: Vec<u8>,
    #[serde(with = "b64")]
    pub vcek: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct GrantRequest {
    #[serde(flatten)]
    pub offered: Offered,
    #[serde(with = "b64")]
    pub entry: Vec<u8>,
    #[serde(with = "b64")]
    pub approval: Vec<u8>,
}

/// The sender's grant: the record, the report and VCEK that bind it, and the sealed state.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Granted {
    #[serde(with = "b64")]
    pub record: Vec<u8>,
    #[serde(with = "b64")]
    pub report: Vec<u8>,
    #[serde(with = "b64")]
    pub vcek: Vec<u8>,
    #[serde(with = "b64")]
    pub sealed: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct AcceptRequest {
    #[serde(flatten)]
    pub granted: Granted,
    #[serde(with = "b64")]
    pub genesis: Vec<u8>,
    #[serde(with = "b64")]
    pub entry: Vec<u8>,
}

/// The acceptance: the transfer seal, and the report and VCEK that bind the record.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Accepted {
    #[serde(with = "b64")]
    pub seal: Vec<u8>,
    #[serde(with = "b64")]
    pub report: Vec<u8>,
    #[serde(with = "b64")]
    pub vcek: Vec<u8>,
}

/// The saved grant, with the entry that it was granted under and the answers of the sender that
/// the run before the grant verified. A later run needs no sender.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    session: Session,
    granted: Granted,
    #[serde(with = "b64")]
    entry: Vec<u8>,
    #[serde(with = "b64")]
    approval: Vec<u8>,
}

/// Why a peer gave no answer.
#[derive(Debug)]
pub(super) enum Failure {
    /// The peer refused with this HTTP status, before it changed anything.
    Refused(u16),
    /// The request never reached the peer.
    Unreachable(anyhow::Error),
    /// The peer may have acted.
    Unknown(anyhow::Error),
}

/// The handoff routes of the sender and the receiver.
pub(super) trait Peers {
    async fn nonce(&self) -> anyhow::Result<[u8; 32]>;
    async fn offer(&self, genesis_id: &str, nonce: &[u8; 32]) -> Result<Offered, Failure>;
    async fn grant(&self, request: &GrantRequest) -> Result<Granted, Failure>;
    async fn accept(&self, request: &AcceptRequest) -> Result<Accepted, Failure>;
}

/// The routes over HTTPS. The certificates prove nothing here: a report binds every answer.
struct Https {
    sender_url: String,
    sender: reqwest::Client,
    receiver_url: String,
    receiver: reqwest::Client,
}

impl Https {
    fn new(sender_url: &str, sender: SocketAddr, receiver: SocketAddr) -> anyhow::Result<Self> {
        let sender_url = verify::check_url(sender_url)?;
        let template = triton_attest::series::HOST_TEMPLATE;
        let receiver_url = format!("https://{}", triton_attest::series::receive_name(template)?);
        let capture = || Arc::new(CaptureLeaves::new());
        Ok(Self {
            sender: verify::client(&sender_url, Some(sender), capture(), STEP_TIMEOUT)?,
            receiver: verify::client(&receiver_url, Some(receiver), capture(), STEP_TIMEOUT)?,
            sender_url: verify::url_at(&sender_url, Some(sender))?,
            receiver_url: verify::url_at(&receiver_url, Some(receiver))?,
        })
    }
}

/// Sends one request, once. Only an answer with status 200 is a result.
async fn once<T: serde::de::DeserializeOwned>(
    request: reqwest::RequestBuilder,
    what: &str,
) -> Result<T, Failure> {
    let response = match request.send().await {
        Ok(response) => response,
        Err(e) if e.is_connect() || e.is_builder() => {
            return Err(Failure::Unreachable(
                anyhow::Error::new(e).context(what.to_owned()),
            ));
        }
        Err(e) => {
            return Err(Failure::Unknown(
                anyhow::Error::new(e).context(what.to_owned()),
            ));
        }
    };
    let status = response.status();
    if status.is_client_error() {
        return Err(Failure::Refused(status.as_u16()));
    }
    if status != reqwest::StatusCode::OK {
        return Err(Failure::Unknown(anyhow::anyhow!("{what}: {status}")));
    }
    let answer = async {
        let body = http::read_bounded(response, MAX_ANSWER).await?;
        serde_json::from_slice(&body).context("the answer has another form")
    };
    answer
        .await
        .map_err(|e: anyhow::Error| Failure::Unknown(e.context(what.to_owned())))
}

impl Peers for Https {
    async fn nonce(&self) -> anyhow::Result<[u8; 32]> {
        let url = format!("{}{NONCE_PATH}", self.sender_url);
        let body = http::get_bounded(&self.sender, &url, MAX_ANSWER).await?;
        let answer: NonceAnswer = serde_json::from_slice(&body).context("the sender's nonce")?;
        let mut nonce = [0u8; 32];
        hex::decode_to_slice(&answer.nonce, &mut nonce).context("the sender's nonce")?;
        Ok(nonce)
    }

    async fn offer(&self, genesis_id: &str, nonce: &[u8; 32]) -> Result<Offered, Failure> {
        let nonce = hex::encode(nonce);
        let url = format!(
            "{}{OFFER_PATH}?genesis_id={genesis_id}&nonce={nonce}",
            self.receiver_url
        );
        once(self.receiver.get(url), "ask the receiver for its offer").await
    }

    async fn grant(&self, request: &GrantRequest) -> Result<Granted, Failure> {
        let url = format!("{}{GRANT_PATH}", self.sender_url);
        once(
            self.sender.post(url).json(request),
            "ask the sender for the grant",
        )
        .await
    }

    async fn accept(&self, request: &AcceptRequest) -> Result<Accepted, Failure> {
        let url = format!("{}{ACCEPT_PATH}", self.receiver_url);
        let request = self.receiver.post(url).json(request);
        once(request, "ask the receiver to accept the grant").await
    }
}

/// The sender: the verified live KBS, as its fresh evidence and its leaf show it.
struct Sender<'a> {
    checked: &'a Checked,
    genesis: GenesisRecord,
    release: ReleaseTag,
    /// The hash of the handoff authority of its build.
    authority: String,
    /// The head of its chain, the parent of the next record.
    head: String,
    instance: Instance,
}

impl<'a> Sender<'a> {
    fn of(kbs: &'a Established, roots: &Roots) -> anyhow::Result<Self> {
        let live = kbs
            .checked
            .live
            .last()
            .context("the KBS has no live leaf")?;
        Ok(Self {
            genesis: GenesisRecord::from_json(&kbs.session.genesis)?,
            release: ReleaseTag::parse(&kbs.checked.evidence_release)?,
            authority: live.handoff_authority.clone(),
            head: live.chain_head.clone(),
            instance: kbs.session.instance(roots)?,
            checked: &kbs.checked,
        })
    }
}

/// The receiver, as its report over the offer shows it.
#[derive(Debug)]
struct Receiver {
    offer: Offer,
    release: ReleaseTag,
    instance: Instance,
}

/// A raw report whose VCEK chains to `roots` and signs it, from a VMPL 0 guest without
/// HOST_DATA, that binds `report_data`.
fn attested(
    report: &[u8],
    vcek: &[u8],
    report_data: &[u8; 64],
    roots: &Roots,
) -> anyhow::Result<Instance> {
    let parsed = Report::from_bytes(report)?;
    let key = Vcek::from_der(vcek)?;
    let product = key.chain_to(roots)?;
    parsed.verify_signature(&key)?;
    parsed.check_matches_vcek(&key, product)?;
    parsed.policy().check_confidential()?;
    ensure!(
        parsed.vmpl() == 0 && parsed.host_data() == &[0; 32],
        "the report is not a VMPL 0 report with zero HOST_DATA"
    );
    ensure!(
        parsed.report_data() == report_data,
        "the report does not bind this message"
    );
    Instance::of(report, vcek, roots)
}

fn check_offer(
    offered: &Offered,
    sender: &Sender<'_>,
    nonce: &[u8; 32],
    roots: &Roots,
) -> anyhow::Result<Receiver> {
    let offer = Offer::from_canonical_json(&offered.offer)?;
    ensure!(
        offer.genesis_id == sender.checked.genesis_id && offer.nonce()? == *nonce,
        "the offer answers another request"
    );
    let instance = attested(&offered.report, &offered.vcek, &offer.report_data()?, roots)?;
    Ok(Receiver {
        release: ReleaseTag::parse(&offer.release)?,
        instance,
        offer,
    })
}

/// The approved entry and the verified files of its release.
struct Approved {
    approval: Vec<u8>,
    entry: SuccessorEntry,
    release: Loaded,
}

/// What the handoff does, after every check that a client can run.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    /// To another VM of the same build.
    SameBuild,
    /// To another release under an approved entry.
    Upgrade,
}

/// Checks that the sender will grant to this receiver and that the receiver will accept it.
fn check_route(
    sender: &Sender<'_>,
    receiver: &Receiver,
    approved: Option<&Approved>,
    ground: &Ground,
    floor: &dyn Fn(&Instance) -> Tcb,
) -> anyhow::Result<Route> {
    let (from, to) = (&sender.instance, &receiver.instance);
    ensure!(
        sender.checked.generation < MAX_RECORDS as u64,
        "the KBS is at generation {}, and a series takes no more handoffs after {MAX_RECORDS}",
        sender.checked.generation
    );
    let meets = |who: &str, vm: &Instance, min: &Tcb| {
        ensure!(
            vm.tcb.meets(min) && vm.committed.meets(min),
            "the {who} runs at TCB {}, committed {}, below the minimum {min}",
            vm.tcb,
            vm.committed
        );
        Ok(())
    };
    let Some(approved) = approved else {
        ensure!(
            receiver.release == sender.release
                && to.measurement == from.measurement
                && to.policy == from.policy,
            "the receiver runs {} with MEASUREMENT {} and the sender {} with {}: a move to \
             another build needs --entry and --approval",
            receiver.release,
            hex::encode(to.measurement),
            sender.release,
            hex::encode(from.measurement)
        );
        ensure!(
            receiver.offer.handoff_authority == sender.authority,
            "the receiver names another handoff authority than the sender"
        );
        meets("sender", from, &floor(from))?;
        meets("receiver", to, &floor(to))?;
        return Ok(Route::SameBuild);
    };
    let entry = &approved.entry;
    ensure!(
        entry.genesis_id == sender.checked.genesis_id,
        "the entry is for the identity {}, and this KBS is {}",
        entry.genesis_id,
        sender.checked.genesis_id
    );
    // The sender's build decides who approves its successor.
    let mut authority = None;
    for descriptor in &ground.authorities {
        if hex::encode(descriptor.hash()?) == sender.authority {
            authority = Some(descriptor);
        }
    }
    let key = authority
        .context("this triton build does not know the handoff authority of the sender")?
        .approval_key()?
        .context("the sender's build has no approval key, so it approves no successor")?;
    entry
        .verify_approval(&key.key()?, &approved.approval)
        .context("the approval of the entry")?;
    entry.check_measurements(&approved.release.measurements)?;
    check_succession(&sender.release, &entry.release, &sender.release)?;
    meets("sender", from, &floor(from))?;
    meets("receiver", to, &floor(to))?;
    ensure!(
        receiver.release == entry.release
            && to.measurement == entry.measurement
            && to.policy == entry.policy,
        "the receiver runs {} with MEASUREMENT {} and policy {}, and the entry names {} with {} \
         and {}",
        receiver.release,
        hex::encode(to.measurement),
        to.policy,
        entry.release,
        hex::encode(entry.measurement),
        entry.policy
    );
    let listed = Predecessors::listed(&approved.release.json)?.measurements();
    ensure!(
        listed.contains(&from.measurement),
        "{} does not list the MEASUREMENT of the sender's {} as a predecessor, so the receiver \
         refuses this sender",
        entry.release,
        sender.release
    );
    Ok(Route::Upgrade)
}

/// Checks the sender's grant: its report binds the record, and the record continues the chain
/// of the sender and names both VMs, the entry and the offer.
fn check_granted(
    granted: &Granted,
    entry: &[u8],
    sender: &Sender<'_>,
    receiver: &Receiver,
    roots: &Roots,
) -> anyhow::Result<Record> {
    let record = Record::from_canonical_json(&granted.record)?;
    let data = record.grant_report_data()?;
    let from = attested(&granted.report, &granted.vcek, &data, roots)?;
    let entry = match entry {
        [] => String::new(),
        json => hex::encode(SuccessorEntry::from_canonical_json(json)?.hash()?),
    };
    let to = &receiver.instance;
    ensure!(
        (from.chip_id, from.measurement) == (sender.instance.chip_id, sender.instance.measurement)
            && record.from.chip_id == hex::encode(from.chip_id)
            && record.from.measurement == hex::encode(from.measurement)
            && record.from.release == sender.release.as_str()
            && record.genesis == sender.checked.genesis
            && record.parent == sender.head
            && Some(record.generation) == sender.checked.generation.checked_add(1)
            && record.entry == entry,
        "the grant is not the next step of this KBS"
    );
    ensure!(
        record.to.chip_id == hex::encode(to.chip_id)
            && record.to.measurement == hex::encode(to.measurement)
            && record.to.release == receiver.release.as_str()
            && record.to.handoff_authority == receiver.offer.handoff_authority
            && record.to.hpke_pub == receiver.offer.hpke_pub,
        "the grant names another receiver than the one that answers now"
    );
    Ok(record)
}

/// The adoption file for a checked acceptance: the chain of the sender with the new record,
/// walked from the pinned genesis as every client of the new VM walks it.
fn adoption(
    kbs: &mut Established,
    saved: &Saved,
    accepted: &Accepted,
    release: Option<(String, Loaded)>,
    ground: &Ground,
) -> anyhow::Result<Vec<u8>> {
    let mut chain = Chain::from_json(&kbs.session.handoffs)?;
    chain.records.push(Link {
        accept_report: accepted.report.clone(),
        accept_vcek: accepted.vcek.clone(),
        approval: saved.approval.clone(),
        entry: saved.entry.clone(),
        record: saved.granted.record.clone(),
        report: saved.granted.report.clone(),
        vcek: saved.granted.vcek.clone(),
    });
    if let Some((tag, loaded)) = release {
        kbs.session.signed.insert(tag, loaded.measurements);
    }
    let session = verify::Session {
        handoffs: chain.to_json()?,
        ..kbs.session.clone()
    };
    let record = GenesisRecord::from_json(&session.genesis)?;
    let policy = Policy {
        releases: &kbs.releases,
        floor: ground.floor,
        signed: &kbs.minimums,
        checkpoint: kbs.checkpoint.as_ref(),
    };
    verify::walk(
        &session,
        &record.doc,
        &kbs.checked.root,
        &ground.authorities,
        &policy,
        &ground.roots,
    )
    .context("verify the chain with the new record")?;
    Ok(Adopt::encode(&accepted.seal, &chain)?)
}

/// Makes the names in `dir` survive a power loss. Windows opens no folder as a file.
fn sync_folder(dir: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    std::fs::File::open(dir)
        .and_then(|dir| dir.sync_all())
        .with_context(|| format!("sync {}", dir.display()))?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Writes a file that only this user reads. It exists whole or not at all, and it is on disk
/// when this returns.
fn save(dir: &Path, name: &str, data: &[u8]) -> anyhow::Result<PathBuf> {
    let path = dir.join(name);
    let fail = || format!("write {}", path.display());
    let mut file = tempfile::NamedTempFile::new_in(dir).with_context(fail)?;
    file.write_all(data).with_context(fail)?;
    file.as_file().sync_all().with_context(fail)?;
    file.persist(&path).with_context(fail)?;
    sync_folder(dir)?;
    Ok(path)
}

/// Makes the folder of one handoff, for this user alone, and syncs the name of each new folder.
fn folder(path: &Path) -> anyhow::Result<()> {
    let path = &std::path::absolute(path).with_context(|| path.display().to_string())?;
    let new: Vec<&Path> = path.ancestors().take_while(|p| !p.exists()).collect();
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .with_context(|| format!("create {}", path.display()))?;
    for parent in new.iter().filter_map(|folder| folder.parent()) {
        sync_folder(parent)?;
    }
    Ok(())
}

fn read_if_there(path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

impl Failure {
    /// A failure before the sender could count a grant.
    fn nothing_changed(self, who: &str, what: &str) -> anyhow::Error {
        match self {
            Self::Refused(429) => anyhow::anyhow!("{who} is busy. Nothing changed; try again"),
            Self::Refused(status) => anyhow::anyhow!(
                "{who} refused the {what} with HTTP {status}. Nothing changed. Its console names \
                 the reason"
            ),
            Self::Unreachable(e) | Self::Unknown(e) => e.context("nothing changed"),
        }
    }

    /// The sender gave no grant.
    fn no_grant(self) -> anyhow::Error {
        match self {
            Self::Refused(429) => anyhow::anyhow!(
                "the sender is busy or gave a grant less than 120 seconds ago. This request \
                 changed nothing; try again later"
            ),
            Self::Unknown(e) => e.context(
                "the sender may have counted a grant that never arrived. `triton kbs verify` \
                 shows its grants. Run the command again after 120 seconds",
            ),
            other => other.nothing_changed("the sender", "grant"),
        }
    }

    /// The receiver sent no acceptance for the grant in `out`.
    fn no_acceptance(self, out: &Path) -> anyhow::Error {
        let again = format!(
            "The grant is in {}. If the receiver still runs, run the command again. If it does \
             not, that grant is spent: move the folder away and start again with a new receiver",
            out.join(GRANT_FILE).display()
        );
        match self {
            Self::Refused(status) => anyhow::anyhow!(
                "the receiver refused the grant with HTTP {status}. Its console names the \
                 reason. {again}"
            ),
            Self::Unreachable(e) | Self::Unknown(e) => e.context(again),
        }
    }
}

/// What the handoff does, for the operator to check.
fn plan(sender: &Sender<'_>, receiver: &Receiver, route: &Route) -> String {
    let vm = |vm: &Instance, release: &ReleaseTag| {
        format!(
            "{release} on {} chip {}\n             MEASUREMENT {}\n             TCB {}\n",
            vm.product,
            hex::encode(vm.chip_id),
            hex::encode(vm.measurement),
            vm.tcb
        )
    };
    let c = sender.checked;
    format!(
        "series       {}, genesis {}\ngeneration   {} to {}\nsender       {}receiver     {}move         {}\n",
        c.series,
        c.genesis,
        c.generation,
        c.generation.saturating_add(1),
        vm(&sender.instance, &sender.release),
        vm(&receiver.instance, &receiver.release),
        match route {
            Route::SameBuild => "to the same build",
            Route::Upgrade => "to another release under the approved entry",
        }
    )
}

/// What is left to do by hand once the receiver holds the identity.
fn next_steps(chain: &Chain, adopt: &Path) -> anyhow::Result<String> {
    let last = chain.records.last().context("the chain has no record")?;
    let record = last.record()?;
    let (n, file) = (record.generation, adopt.display());
    Ok(format!(
        "\nThe receiver accepted the identity at generation {n}. No VM serves that generation yet.\n\
         \n\
         1. Stop the sender: {} on chip {}.\n\
         \x20  Until step 3 is done you can start it again on its own disk.\n\
         2. Copy its whole data disk, byte for byte, to the host of the receiver.\n\
         \x20  A secret that the sender stores after the copy is lost.\n\
         3. Copy {file} to that host. There, on chip {},\n\
         \x20  start {} on the copy:\n\
         \x20    triton-kbs-launch run --image <image> --disk <copy> --adopt <{ADOPT_FILE}>\n\
         4. Point the host name of the series at the new VM and run `triton kbs verify`.\n\
         \x20  It must show generation {n}.\n\
         5. Never start the old disk again: it still holds the generation before. Set the minimum\n\
         \x20  generation of the series to {n} in the trust document.\n",
        record.from.release, record.from.chip_id, record.to.chip_id, record.to.release
    ))
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let dir = release::dir_or_default(args.trust.measurements.as_deref())?;
    let net = establish::Live::new(dir, args.public)?;
    let peers = |url: &str| Https::new(url, args.sender, args.receiver);
    let text = drive(&args, &net, &Ground::compiled()?, peers).await?;
    print!("{text}");
    Ok(())
}

/// The network of a run that continues: the saved answers of the sender in place of new ones.
struct Resumed<'a, N> {
    net: &'a N,
    session: Option<&'a Session>,
}

impl<N: Net> Net for Resumed<'_, N> {
    async fn trust_document(&self, url: &str) -> anyhow::Result<Vec<u8>> {
        self.net.trust_document(url).await
    }

    async fn session(&self, url: &str) -> anyhow::Result<Session> {
        match self.session {
            Some(saved) => Ok(saved.clone()),
            None => self.net.session(url).await,
        }
    }

    async fn release(&self, tag: &str) -> anyhow::Result<Loaded> {
        self.net.release(tag).await
    }

    async fn kds_vcek(&self, report: &[u8]) -> anyhow::Result<Vec<u8>> {
        self.net.kds_vcek(report).await
    }
}

/// Runs one handoff as far as the flags allow. Returns what the operator reads.
async fn drive<P: Peers>(
    args: &Args,
    net: &impl Net,
    ground: &Ground,
    peers: impl FnOnce(&str) -> anyhow::Result<P>,
) -> anyhow::Result<String> {
    let (grant_path, adopt_path) = (args.out.join(GRANT_FILE), args.out.join(ADOPT_FILE));
    if let Some(raw) = read_if_there(&adopt_path)? {
        let adopt = Adopt::parse(&raw).with_context(|| adopt_path.display().to_string())?;
        return next_steps(&adopt.chain, &adopt_path);
    }
    let saved = read_if_there(&grant_path)?
        .map(|raw| serde_json::from_slice::<Saved>(&raw))
        .transpose()
        .with_context(|| grant_path.display().to_string())?;
    let resumed = saved.is_some();
    let net = Resumed {
        net,
        session: saved.as_ref().map(|s| &s.session),
    };
    let mut kbs = establish::run_session(&args.trust, &net, ground, &mut |_| {})
        .await
        .context("verify the sender")?;
    let peers = peers(&kbs.checked.url)?;

    let sender = Sender::of(&kbs, &ground.roots)?;
    // The sender takes only its own nonce. A saved grant asks the receiver alone.
    let nonce = if resumed {
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).map_err(|e| anyhow::anyhow!("random nonce: {e}"))?;
        nonce
    } else {
        peers.nonce().await.context("ask the sender for a nonce")?
    };
    let offered = match peers.offer(&sender.checked.genesis_id, &nonce).await {
        Ok(offered) => offered,
        Err(Failure::Refused(403)) if resumed => bail!(
            "the receiver accepted a grant and gives no other answer. If this folder has no \
             {ADOPT_FILE}, its transfer seal is lost: move {} away, start a new receiver and run \
             the command again",
            args.out.display()
        ),
        Err(why) => return Err(why.nothing_changed("the receiver", "offer")),
    };
    let receiver =
        check_offer(&offered, &sender, &nonce, &ground.roots).context("the receiver's offer")?;

    let (entry, approval) = match (&saved, &args.entry, &args.approval) {
        (Some(saved), _, _) => (saved.entry.clone(), saved.approval.clone()),
        (None, Some(entry), Some(approval)) => {
            let read = |p: &Path| std::fs::read(p).with_context(|| format!("read {}", p.display()));
            (read(entry)?, read(approval)?)
        }
        _ => Default::default(),
    };
    let approved = if entry.is_empty() {
        None
    } else {
        let parsed = SuccessorEntry::from_canonical_json(&entry).context("the entry")?;
        let only: Vec<&str> = args.trust.releases.iter().map(String::as_str).collect();
        ensure!(
            only.iter().all(|tag| tag.is_empty()) || only.contains(&parsed.release.as_str()),
            "the entry names the release {}, and --release accepts only {}",
            parsed.release,
            only.join(", ")
        );
        let release = net.release(parsed.release.as_str()).await?;
        Some(Approved {
            approval: approval.clone(),
            entry: parsed,
            release,
        })
    };
    let policy = Policy {
        releases: &kbs.releases,
        floor: ground.floor,
        signed: &kbs.minimums,
        checkpoint: kbs.checkpoint.as_ref(),
    };
    let floor = |vm: &Instance| policy.min_for(vm.product, vm.cpu);
    let route = check_route(&sender, &receiver, approved.as_ref(), ground, &floor)?;

    let mut out = plan(&sender, &receiver, &route);
    let saved = match saved {
        Some(saved) => {
            check_granted(
                &saved.granted,
                &saved.entry,
                &sender,
                &receiver,
                &ground.roots,
            )
            .with_context(|| {
                format!(
                    "{} holds a grant that this receiver cannot use. The grant is spent: move \
                         {} away and run the command again",
                    grant_path.display(),
                    args.out.display()
                )
            })?;
            out.push_str("grant        from the earlier run of this handoff\n");
            if !args.grant {
                out.push_str(
                    "\nEvery check passed and nothing changed. To give the saved grant to the \
                     receiver, run the command again with --grant.\n",
                );
                return Ok(out);
            }
            saved
        }
        None if !args.grant => {
            out.push_str(
                "\nEvery check passed and nothing changed. To hand the identity over, run the \
                 command again with --grant.\nThe grant cannot be taken back: the sender counts \
                 it for good.\n",
            );
            return Ok(out);
        }
        None => {
            // The folder must take the grant before the sender counts one.
            folder(&args.out)?;
            tempfile::NamedTempFile::new_in(&args.out)
                .with_context(|| format!("write in {}", args.out.display()))?;
            let request = GrantRequest {
                offered,
                entry: entry.clone(),
                approval: approval.clone(),
            };
            let granted = peers.grant(&request).await.map_err(Failure::no_grant)?;
            let saved = Saved {
                session: kbs.session.clone(),
                granted,
                entry,
                approval,
            };
            save(&args.out, GRANT_FILE, &serde_json::to_vec(&saved)?)?;
            check_granted(
                &saved.granted,
                &saved.entry,
                &sender,
                &receiver,
                &ground.roots,
            )
            .context("the sender's grant")?;
            saved
        }
    };

    let request = AcceptRequest {
        granted: saved.granted.clone(),
        genesis: sender.genesis.to_json()?,
        entry: saved.entry.clone(),
    };
    let accepted = peers
        .accept(&request)
        .await
        .map_err(|why| why.no_acceptance(&args.out))?;
    let release = approved.map(|a| (a.entry.release.to_string(), a.release));
    let adopt = adoption(&mut kbs, &saved, &accepted, release, ground)?;
    let path = save(&args.out, ADOPT_FILE, &adopt)?;
    out.push_str(&next_steps(&Adopt::parse(&adopt)?.chain, &path)?);
    Ok(out)
}

#[cfg(all(test, target_os = "linux"))]
mod live;

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use p384::ecdsa::signature::Signer as _;
    use triton_attest::handoff::{RecordFrom, RecordTo};
    use triton_attest::release::Measurements;
    use triton_attest::{GuestPolicy, Product, testing};

    use super::*;
    use crate::kbs::establish::tests::{
        At, Fake, LOW, LiveKbs, approval, ground, live_ground, series_a,
    };

    const SENDER: [u8; 48] = [0x11; 48];
    const NEXT: [u8; 48] = [0x22; 48];
    const V1: &str = "kbs-v0.1.0";
    const V2: &str = "kbs-v0.2.0";

    fn report(report_data: [u8; 64], measurement: [u8; 48]) -> Vec<u8> {
        testing::signed_report(&testing::ReportFields {
            report_data,
            measurement,
            ..Default::default()
        })
    }

    /// A sender and a receiver of the same build that answer as the two VMs do.
    struct Pair {
        genesis: String,
        release: String,
        measurement: [u8; 48],
        /// The chain head and the generation of the sender.
        head: String,
        generation: u64,
        authority: String,
        hpke: Cell<u8>,
        nonces: Cell<u8>,
        grants: Cell<u64>,
        /// The sender answers no more.
        down: Cell<bool>,
        /// Answers in place of the next grant or acceptance.
        fail_grant: Cell<Option<Failure>>,
        fail_accept: Cell<Option<Failure>>,
        /// Changes the record before the sender binds it.
        edit: Cell<fn(&mut Record)>,
        accepted: Cell<bool>,
        calls: RefCell<Vec<&'static str>>,
    }

    impl Pair {
        fn of(kbs: &Established) -> Self {
            let live = &kbs.checked.live[0];
            Self {
                genesis: kbs.checked.genesis.clone(),
                release: live.release.clone(),
                measurement: hex::decode(&live.measurement).unwrap().try_into().unwrap(),
                head: live.chain_head.clone(),
                generation: live.generation,
                authority: kbs.checked.live[0].handoff_authority.clone(),
                hpke: Cell::new(1),
                nonces: Cell::new(0),
                grants: Cell::new(live.grants),
                down: Cell::new(false),
                fail_grant: Cell::new(None),
                fail_accept: Cell::new(None),
                edit: Cell::new(|_| {}),
                accepted: Cell::new(false),
                calls: RefCell::default(),
            }
        }
    }

    impl Peers for &Pair {
        async fn nonce(&self) -> anyhow::Result<[u8; 32]> {
            anyhow::ensure!(!self.down.get(), "connection refused");
            self.nonces.set(self.nonces.get() + 1);
            Ok([self.nonces.get(); 32])
        }

        async fn offer(&self, genesis_id: &str, nonce: &[u8; 32]) -> Result<Offered, Failure> {
            if self.accepted.get() {
                return Err(Failure::Refused(403));
            }
            let offer = Offer {
                genesis_id: genesis_id.to_owned(),
                handoff_authority: self.authority.clone(),
                hpke_pub: URL_SAFE_NO_PAD.encode([self.hpke.get(); 6]),
                nonce: hex::encode(nonce),
                release: self.release.clone(),
                v: 1,
            };
            Ok(Offered {
                offer: offer.canonical_json().unwrap(),
                report: report(offer.report_data().unwrap(), self.measurement),
                vcek: testing::VCEK_DER.to_vec(),
            })
        }

        async fn grant(&self, request: &GrantRequest) -> Result<Granted, Failure> {
            self.calls.borrow_mut().push("grant");
            if let Some(why) = self.fail_grant.take() {
                return Err(why);
            }
            self.grants.set(self.grants.get() + 1);
            let offer = Offer::from_canonical_json(&request.offered.offer).unwrap();
            let chip = hex::encode(testing::chip_id());
            let mut record = Record {
                ca_epoch: 0,
                entry: String::new(),
                from: RecordFrom {
                    chip_id: chip.clone(),
                    measurement: hex::encode(self.measurement),
                    release: self.release.clone(),
                },
                generation: self.generation + 1,
                genesis: self.genesis.clone(),
                grants: self.grants.get(),
                parent: self.head.clone(),
                to: RecordTo {
                    chip_id: chip,
                    handoff_authority: offer.handoff_authority,
                    hpke_pub: offer.hpke_pub,
                    measurement: hex::encode(self.measurement),
                    release: self.release.clone(),
                },
                v: 1,
            };
            self.edit.get()(&mut record);
            Ok(Granted {
                record: record.canonical_json().unwrap(),
                report: report(record.grant_report_data().unwrap(), self.measurement),
                vcek: testing::VCEK_DER.to_vec(),
                sealed: vec![9; 40],
            })
        }

        async fn accept(&self, request: &AcceptRequest) -> Result<Accepted, Failure> {
            self.calls.borrow_mut().push("accept");
            if let Some(why) = self.fail_accept.take() {
                return Err(why);
            }
            self.accepted.set(true);
            let record = Record::from_canonical_json(&request.granted.record).unwrap();
            Ok(Accepted {
                seal: vec![7; 100],
                report: report(record.accept_report_data().unwrap(), self.measurement),
                vcek: testing::VCEK_DER.to_vec(),
            })
        }
    }

    struct Bench {
        dir: tempfile::TempDir,
        ground: Ground,
        net: Fake,
        pair: Pair,
    }

    impl Bench {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let ground = ground(dir.path());
            Self::of(dir, ground, Fake::fixture()).await
        }

        async fn of(dir: tempfile::TempDir, ground: Ground, net: Fake) -> Self {
            let kbs = establish::run_session(&series_a(), &net, &ground, &mut |_| {})
                .await
                .unwrap();
            let pair = Pair::of(&kbs);
            Self {
                dir,
                ground,
                net,
                pair,
            }
        }

        fn out(&self) -> PathBuf {
            self.dir.path().join("handoff")
        }

        async fn run(&self, grant: bool) -> anyhow::Result<String> {
            let args = Args {
                trust: series_a(),
                sender: "127.0.0.1:1".parse().unwrap(),
                receiver: "127.0.0.1:1".parse().unwrap(),
                public: None,
                entry: None,
                approval: None,
                out: self.out(),
                grant,
            };
            drive(&args, &self.net, &self.ground, |_| Ok(&self.pair)).await
        }

        async fn fails(&self, grant: bool, want: &str) {
            let e = format!("{:#}", self.run(grant).await.unwrap_err());
            assert!(e.contains(want), "{want}: {e}");
        }
    }

    #[tokio::test]
    async fn without_the_grant_flag_nothing_changes() {
        let bench = Bench::new().await;
        let text = bench.run(false).await.unwrap();
        assert!(text.contains("generation   0 to 1"), "{text}");
        assert!(text.contains("nothing changed"), "{text}");
        assert!(bench.pair.calls.borrow().is_empty() && !bench.out().exists());
    }

    #[tokio::test]
    async fn a_grant_ends_in_the_adoption_file_and_a_second_run_only_repeats_the_steps() {
        let bench = Bench::new().await;
        let text = bench.run(true).await.unwrap();
        for want in ["Stop the sender", "--adopt", "generation 1"] {
            assert!(text.contains(want), "{want}: {text}");
        }
        let adopt = Adopt::parse(&std::fs::read(bench.out().join(ADOPT_FILE)).unwrap()).unwrap();
        assert_eq!(adopt.seal, [7; 100]);
        assert_eq!(adopt.chain.records.len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&bench.out()), 0o700);
            for file in [GRANT_FILE, ADOPT_FILE] {
                assert_eq!(mode(&bench.out().join(file)), 0o600, "{file}");
            }
        }
        // The second run talks to nobody, so it cannot spend another grant.
        assert!(text.ends_with(&bench.run(true).await.unwrap()));
        assert_eq!(*bench.pair.calls.borrow(), ["grant", "accept"]);
    }

    #[tokio::test]
    async fn a_series_with_old_history_moves_under_its_checkpoint() {
        // The adoption walks the chain again after the grant, which cannot be taken back.
        let dir = tempfile::tempdir().unwrap();
        let old = [At::Genesis, At::Sender(1), At::Receiver(1)];
        let kbs = LiveKbs::new(1, |at| old.contains(&at).then_some(LOW));
        kbs.net.serve(&kbs.signed(Some(1)));
        let ground = live_ground(dir.path());
        let bench = Bench::of(dir, ground, kbs.net).await;
        let text = bench.run(true).await.unwrap();
        assert!(text.contains("generation   1 to 2"), "{text}");
        let adopt = Adopt::parse(&std::fs::read(bench.out().join(ADOPT_FILE)).unwrap()).unwrap();
        assert_eq!(adopt.chain.records.len(), 2);
    }

    #[tokio::test]
    async fn a_lost_acceptance_continues_with_the_saved_grant() {
        let bench = Bench::new().await;
        let lost = Failure::Unknown(anyhow::anyhow!("timeout"));
        bench.pair.fail_accept.set(Some(lost));
        bench.fails(true, "run the command again").await;
        assert!(!bench.out().join(ADOPT_FILE).exists());
        // The sender gives no second grant.
        bench.run(true).await.unwrap();
        assert_eq!(*bench.pair.calls.borrow(), ["grant", "accept", "accept"]);
    }

    #[tokio::test]
    async fn a_saved_grant_without_the_flag_is_only_shown() {
        let bench = Bench::new().await;
        let lost = Failure::Unknown(anyhow::anyhow!("timeout"));
        bench.pair.fail_accept.set(Some(lost));
        bench.fails(true, "run the command again").await;
        let text = bench.run(false).await.unwrap();
        for want in ["generation   0 to 1", "earlier run", "nothing changed"] {
            assert!(text.contains(want), "{want}: {text}");
        }
        assert_eq!(*bench.pair.calls.borrow(), ["grant", "accept"]);
        assert!(!bench.pair.accepted.get() && !bench.out().join(ADOPT_FILE).exists());
        // A grant that this receiver cannot use is an error here too.
        bench.pair.hpke.set(2);
        bench.fails(false, "The grant is spent").await;
    }

    #[tokio::test]
    async fn a_saved_grant_continues_without_the_sender() {
        let bench = Bench::new().await;
        let lost = Failure::Unknown(anyhow::anyhow!("timeout"));
        bench.pair.fail_accept.set(Some(lost));
        bench.fails(true, "run the command again").await;
        bench.net.down.set(true);
        bench.pair.down.set(true);
        let text = bench.run(true).await.unwrap();
        assert!(text.contains("accepted the identity"), "{text}");
        let adopt = Adopt::parse(&std::fs::read(bench.out().join(ADOPT_FILE)).unwrap()).unwrap();
        assert_eq!(adopt.chain.records.len(), 1);
        // Without a saved grant, the sender must answer.
        std::fs::remove_dir_all(bench.out()).unwrap();
        bench.fails(false, "verify the sender").await;
    }

    #[tokio::test]
    async fn a_saved_grant_is_spent_when_the_receiver_is_another_one() {
        let bench = Bench::new().await;
        bench.pair.fail_accept.set(Some(Failure::Refused(500)));
        bench.fails(true, "The grant is in").await;
        bench.pair.hpke.set(2);
        bench.fails(true, "The grant is spent").await;
        bench.pair.accepted.set(true);
        bench.fails(true, "its transfer seal is lost").await;
        assert_eq!(*bench.pair.calls.borrow(), ["grant", "accept"]);
    }

    #[tokio::test]
    async fn the_release_list_also_holds_the_release_of_the_entry() {
        let bench = Bench::new().await;
        let (entry, approval) = (
            bench.dir.path().join("entry"),
            bench.dir.path().join("approval"),
        );
        let to_v2 = approved(SENDER, |e| e.genesis_id = "ab".repeat(16));
        std::fs::write(&entry, to_v2.entry.canonical_json().unwrap()).unwrap();
        std::fs::write(&approval, &to_v2.approval).unwrap();
        let mut args = Args {
            trust: series_a(),
            sender: "127.0.0.1:1".parse().unwrap(),
            receiver: "127.0.0.1:1".parse().unwrap(),
            public: None,
            entry: Some(entry),
            approval: Some(approval),
            out: bench.out(),
            grant: true,
        };
        // The list decides before the signed files of the release are read.
        for (only, refused) in [(vec![V1], true), (vec![V1, V2], false), (vec![""], false)] {
            args.trust.releases = only.iter().map(|t| (*t).to_owned()).collect();
            let e = drive(&args, &bench.net, &bench.ground, |_| Ok(&bench.pair))
                .await
                .unwrap_err();
            let listed = format!("{e:#}").contains("--release accepts only");
            assert_eq!(listed, refused, "{only:?}: {e:#}");
        }
        assert!(bench.pair.calls.borrow().is_empty());
    }

    #[tokio::test]
    async fn a_refused_grant_leaves_no_file() {
        let bench = Bench::new().await;
        for (why, want) in [
            (Failure::Refused(403), "Nothing changed"),
            (Failure::Refused(429), "120 seconds"),
            (
                Failure::Unreachable(anyhow::anyhow!("x")),
                "nothing changed",
            ),
            (Failure::Unknown(anyhow::anyhow!("x")), "may have counted"),
        ] {
            bench.pair.fail_grant.set(Some(why));
            bench.fails(true, want).await;
            assert!(!bench.out().join(GRANT_FILE).exists(), "{want}");
        }
        assert!(!bench.pair.calls.borrow().contains(&"accept"));
    }

    #[tokio::test]
    async fn a_grant_for_another_step_never_reaches_the_receiver() {
        let edits: [fn(&mut Record); 6] = [
            |r| r.parent = "ab".repeat(64),
            |r| r.generation = 2,
            |r| r.genesis = "ab".repeat(64),
            |r| r.entry = "ab".repeat(64),
            |r| r.to.hpke_pub = "AAAA".into(),
            |r| r.to.measurement = "ab".repeat(48),
        ];
        for edit in edits {
            let bench = Bench::new().await;
            bench.pair.edit.set(edit);
            bench.fails(true, "the sender's grant").await;
            assert_eq!(*bench.pair.calls.borrow(), ["grant"]);
        }
    }

    /// The release kbs-v0.2.0 with the predecessor `listed`, an entry for it and its approval.
    fn approved(listed: [u8; 48], edit: impl Fn(&mut SuccessorEntry)) -> Approved {
        let release = Loaded {
            measurements: Measurements {
                measurements: vec![NEXT],
                policy: GuestPolicy(0x30000),
            },
            sums_sha256: [0; 32],
            json: format!(
                r#"{{"predecessors":{{"{V1}":["{}"]}}}}"#,
                hex::encode(listed)
            )
            .into(),
        };
        let mut entry = SuccessorEntry {
            genesis_id: String::new(),
            release: ReleaseTag::parse(V2).unwrap(),
            measurement: NEXT,
            policy: GuestPolicy(0x30000),
        };
        edit(&mut entry);
        let signature: p384::ecdsa::Signature =
            approval().0.sign(&entry.approval_message().unwrap());
        Approved {
            approval: signature.normalize_s().to_bytes().to_vec(),
            entry,
            release,
        }
    }

    #[tokio::test]
    async fn an_upgrade_needs_every_part_of_the_approved_entry() {
        let mut bench = Bench::new().await;
        let (_, descriptor) = approval();
        let authority = hex::encode(descriptor.hash().unwrap());
        bench.ground.authorities.push(descriptor);
        let kbs = establish::run_session(&series_a(), &bench.net, &bench.ground, &mut |_| {})
            .await
            .unwrap();
        let mut sender = Sender::of(&kbs, &bench.ground.roots).unwrap();
        sender.authority = authority.clone();
        let id = kbs.checked.genesis_id.clone();
        let receiver = |measurement, release: &str| Receiver {
            offer: Offer {
                genesis_id: id.clone(),
                handoff_authority: authority.clone(),
                hpke_pub: "AAAA".into(),
                nonce: "00".repeat(32),
                release: release.into(),
                v: 1,
            },
            release: ReleaseTag::parse(release).unwrap(),
            instance: Instance {
                measurement,
                ..sender.instance.clone()
            },
        };
        let route = |receiver: &Receiver, approved: Option<&Approved>| {
            let floor = |_: &Instance| testing::TCB;
            check_route(&sender, receiver, approved, &bench.ground, &floor)
                .map_err(|e| format!("{e:#}"))
        };
        let good = |entry: &mut SuccessorEntry| entry.genesis_id = id.clone();
        let next = receiver(NEXT, V2);
        // The chain holds MAX_RECORDS moves, whatever the route.
        let mut full = establish::run_session(&series_a(), &bench.net, &bench.ground, &mut |_| {})
            .await
            .unwrap();
        for (generation, ok) in [(MAX_RECORDS - 1, true), (MAX_RECORDS, false)] {
            full.checked.generation = generation as u64;
            let mut sender = Sender::of(&full, &bench.ground.roots).unwrap();
            sender.authority = authority.clone();
            let floor = |_: &Instance| testing::TCB;
            let entry = approved(SENDER, good);
            for (receiver, entry) in [(&next, Some(&entry)), (&receiver(SENDER, V1), None)] {
                let got = check_route(&sender, receiver, entry, &bench.ground, &floor);
                assert_eq!(got.is_ok(), ok, "generation {generation}: {got:?}");
                if let Err(e) = got {
                    assert!(e.to_string().contains("no more handoffs"), "{e}");
                }
            }
        }
        assert_eq!(
            route(&next, Some(&approved(SENDER, good))),
            Ok(Route::Upgrade)
        );
        let same = receiver(SENDER, V1);
        assert_eq!(route(&same, None), Ok(Route::SameBuild));
        // The same build moves to a chip of another generation, which must meet its own floor.
        let mut turin = receiver(SENDER, V1);
        turin.instance.product = Product::Turin;
        turin.instance.chip_id = [9; 64];
        assert_eq!(route(&turin, None), Ok(Route::SameBuild));
        turin.instance.tcb.microcode -= 1;
        let e = route(&turin, None).unwrap_err();
        assert!(e.contains("the receiver runs at TCB"), "{e}");
        // Another MEASUREMENT under the same tag is another build.
        let e = route(&receiver([5; 48], V1), None).unwrap_err();
        assert!(e.contains("needs --entry"), "{e}");

        type Edit = fn(&mut SuccessorEntry);
        let edits: [(Edit, &str); 4] = [
            (|e| e.genesis_id = "ab".repeat(16), "is for the identity"),
            (
                |e| e.measurement = [3; 48],
                "the MEASUREMENT of the release",
            ),
            (|e| e.policy = GuestPolicy(0x20000), "policy of the release"),
            (
                |e| e.release = ReleaseTag::parse(V1).unwrap(),
                "is not newer",
            ),
        ];
        for (edit, want) in edits {
            let changed = approved(SENDER, |e| {
                good(e);
                edit(e);
            });
            let e = route(&next, Some(&changed)).unwrap_err();
            assert!(
                e.to_lowercase().contains(&want.to_lowercase()),
                "{want}: {e}"
            );
        }
        let mut unsigned = approved(SENDER, good);
        unsigned.approval[95] ^= 1;
        let unlisted = approved([4; 48], good);
        for (receiver, approved, want) in [
            (&next, None, "needs --entry"),
            (&next, Some(&unsigned), "the approval of the entry"),
            (&next, Some(&unlisted), "as a predecessor"),
            (
                &receiver([5; 48], V2),
                Some(&approved(SENDER, good)),
                "and the entry names",
            ),
            (
                &receiver(NEXT, "kbs-v0.3.0"),
                Some(&approved(SENDER, good)),
                "and the entry names",
            ),
        ] {
            let e = route(receiver, approved).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        }
        // The key that approves is the one of the sender's build.
        sender.authority = "ab".repeat(64);
        let floor = |_: &Instance| testing::TCB;
        let good = approved(SENDER, good);
        let e = check_route(&sender, &next, Some(&good), &bench.ground, &floor).unwrap_err();
        assert!(
            e.to_string()
                .contains("does not know the handoff authority")
        );
    }
}
