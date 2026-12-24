//! The handoff sender: it moves the identity and its data to another attested KBS VM. It freezes
//! the writes, streams the encrypted data, and checks the receiver's evidence and, for another
//! release, the successor entry and its approval. It seals the grant before the grant leaves.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use p384::pkcs8::DecodePublicKey as _;
use triton_attest::authority::Descriptor;
use triton_attest::handoff::{
    Offer, Record, RecordFrom, RecordTo, ReleaseTag, SEAL_INFO, SuccessorEntry, Void,
    check_succession,
};
use triton_attest::predecessors::Predecessors;
use triton_attest::{
    Allowlist, AllowlistEntry, Cpu, Expectations, GuestPolicy, Product, Report, Roots, Tcb, Vcek,
    verify_with_roots,
};
use triton_kbs_ipc::{Grant, NONCE_LEN, Phase, Status};
use triton_kbs_sandbox::console;

use crate::boot::NoChange;
use crate::front::Bucket;
use crate::seal::{Contents, Identity, Role, State};
use crate::snp::ReportSource;
use crate::{Error, Result};

pub mod chain;
pub mod hpke;
pub mod receive;
pub mod stream;

use stream::Snapshot;

/// The format version of the sealed payload: this byte, the key of the data, [`State::encode`].
pub const PAYLOAD_VERSION: u8 = 1;
/// The grant of this disk on the data area. The sender repeats these bytes to its receiver.
pub const GRANT_FILE: &str = "grant.json";
/// The nonces that wait for an offer. A new nonce beyond this count drops the oldest.
pub const MAX_NONCES: usize = 64;

/// The releases that may send the identity to this build, as [`Predecessors`] reads them.
const PREDECESSORS_JSON: &str = include_str!("../../handoff/predecessors.json");

/// What the build compiles into its sender and its receiver: its tag, its authority, its TCB
/// floors and its predecessors.
#[derive(Debug, Clone)]
pub struct Build {
    pub release: String,
    pub descriptor: Descriptor,
    /// The authorities whose approvals this build checks in a chain.
    pub known: Vec<Descriptor>,
    pub floors: Vec<(Product, Tcb)>,
    pub predecessors: Vec<[u8; 48]>,
}

impl Build {
    /// The compiled values of this build under the tag `release`.
    pub fn compiled(release: &str) -> Result<Self> {
        let descriptor = triton_attest::authority::descriptor();
        descriptor.validate()?;
        Ok(Self {
            release: release.to_owned(),
            descriptor,
            known: triton_attest::authority::known()?,
            floors: triton_attest::tcb::FLOORS.to_vec(),
            predecessors: Predecessors::parse(PREDECESSORS_JSON)?.measurements(),
        })
    }

    /// The compiled floor for `product` on `cpu`, the CPU in the report that must meet it.
    pub(crate) fn floor(
        &self,
        product: Product,
        cpu: Option<Cpu>,
    ) -> std::result::Result<Tcb, Refused> {
        self.floors
            .iter()
            .find(|(p, _)| *p == product)
            .map(|(_, tcb)| tcb.on_cpu(product, cpu))
            .ok_or_else(|| deny(format!("this build has no TCB floor for {product}")))
    }
}

/// What this instance is: its own measured identity, chip and genesis.
#[derive(Debug, Clone)]
pub struct Me {
    pub identity: Identity,
    pub chip_id: [u8; 64],
    pub genesis_id: String,
    pub genesis_hash: [u8; 64],
    pub series: String,
    /// The lowest release that may hold this identity, from the sealed state.
    pub min_release: String,
}

impl Me {
    /// Reads the identity and the chip from a fresh report of this VM.
    pub fn from_report(
        reports: &dyn ReportSource,
        roots: &Roots,
        genesis: &triton_attest::GenesisRecord,
        min_release: &str,
    ) -> Result<Self> {
        let evidence = reports.report(&[0; 64])?;
        let report = Report::from_bytes(&evidence.report)?;
        let vcek = Vcek::from_der(&evidence.vcek)?;
        let product = vcek.chain_to(roots)?;
        report.verify_signature(&vcek)?;
        report.check_matches_vcek(&vcek, product)?;
        Ok(Self {
            identity: Identity::from_report(&evidence.report)?,
            chip_id: *report.chip_id(),
            genesis_id: genesis.doc.genesis_id.clone(),
            genesis_hash: genesis.hash()?,
            series: genesis.doc.series.clone(),
            min_release: min_release.to_owned(),
        })
    }
}

/// The sealed content of this instance on its data disk.
pub trait Sealed: Send + Sync {
    /// Seals the role that `apply` makes of the sealed content. It returns once the new content
    /// is durable. See [`crate::boot::change`].
    fn change(
        &self,
        apply: &mut dyn FnMut(&Contents) -> Result<Role>,
    ) -> std::result::Result<Contents, NoChange>;
    /// The open data area.
    fn dir(&self) -> &Path;
}

/// The header slots of `disk`, under the keys of `psp`.
pub struct OnDisk<D, P> {
    pub disk: Arc<D>,
    pub psp: Arc<P>,
    pub me: Identity,
    pub min_tcb: Tcb,
    /// Runs when a write failed and the sealed content is unknown. The key holder powers off.
    pub on_unknown: fn(&Error),
}

impl<D, P> Sealed for OnDisk<D, P>
where
    D: crate::disk::Storage + Send + Sync,
    P: crate::snp::DerivedKeySource + Send + Sync,
{
    fn change(
        &self,
        apply: &mut dyn FnMut(&Contents) -> Result<Role>,
    ) -> std::result::Result<Contents, NoChange> {
        let changed = crate::boot::change(&*self.disk, &*self.psp, &self.me, &self.min_tcb, apply);
        if let Err(NoChange::Unknown(e)) = &changed {
            (self.on_unknown)(e);
        }
        changed
    }

    fn dir(&self) -> &Path {
        self.disk.state_dir()
    }
}

/// The services that write the data of the identity.
pub trait Services: Send + Sync {
    /// Stops every write. It returns once no write can reach the data. Reads go on.
    fn freeze(&self) -> Result<()>;
    /// Lets the writes go on.
    fn thaw(&self);
}

/// The chain position that the binding doc publishes. The sender raises the two counts.
#[derive(Debug)]
pub struct Chain {
    pub generation: u64,
    /// It rises at every sealed change. A leaf that names an older version is spent.
    pub version: AtomicU64,
    pub grants: AtomicU64,
    /// The genesis hash at generation 0, then the hash of the last handoff record.
    pub head: [u8; 64],
}

impl Chain {
    /// The chain position of `state` for an identity with this genesis hash.
    pub fn of(state: &State, genesis_hash: &[u8; 64]) -> Self {
        Self {
            generation: state.generation,
            version: AtomicU64::new(state.state_version),
            grants: AtomicU64::new(state.grants),
            head: if state.generation == 0 {
                *genesis_hash
            } else {
                state.chain_head
            },
        }
    }
}

/// Why the sender gives no grant.
#[derive(Debug)]
pub enum Refused {
    /// Over a rate limit, or another grant runs. The state is unchanged.
    Busy,
    /// A check refuses the request. The state is unchanged.
    Denied(String),
    /// The sender failed after its checks passed.
    Failed(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => f.write_str("busy"),
            Self::Denied(why) => write!(f, "denied: {why}"),
            Self::Failed(why) => write!(f, "failed: {why}"),
        }
    }
}

pub(crate) fn denied<T>(why: impl std::fmt::Display) -> std::result::Result<T, Refused> {
    Err(Refused::Denied(why.to_string()))
}

pub(crate) fn deny(e: impl std::fmt::Display) -> Refused {
    Refused::Denied(e.to_string())
}

pub(crate) fn failed(e: impl std::fmt::Display) -> Refused {
    Refused::Failed(e.to_string())
}

/// A grant: the public record, the sender's report over it, and the sealed state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Granted {
    /// The canonical record doc.
    pub record: Vec<u8>,
    /// The sender's report with `REPORT_DATA` = the grant hash of the record, and its VCEK.
    pub report: Vec<u8>,
    pub vcek: Vec<u8>,
    /// The HPKE encapsulated key, then the ciphertext of the payload.
    pub sealed: Vec<u8>,
}

/// [`Granted`] as the data area keeps it: each field in hex.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    record: String,
    report: String,
    sealed: String,
    vcek: String,
}

impl Granted {
    fn store(&self, dir: &Path) -> Result<()> {
        let stored = Stored {
            record: hex::encode(&self.record),
            report: hex::encode(&self.report),
            sealed: hex::encode(&self.sealed),
            vcek: hex::encode(&self.vcek),
        };
        let json = serde_json::to_vec(&stored).map_err(|e| Error::Handoff(e.to_string()))?;
        crate::boot::write_atomic(&dir.join(GRANT_FILE), &json, true)
    }

    fn load(dir: &Path) -> Result<Self> {
        let path = dir.join(GRANT_FILE);
        let raw = std::fs::read(&path).map_err(|e| Error::Io(path.display().to_string(), e))?;
        let bad = |e: String| Error::Handoff(format!("the stored grant: {e}"));
        let stored: Stored = serde_json::from_slice(&raw).map_err(|e| bad(e.to_string()))?;
        let bytes = |text: &str| hex::decode(text).map_err(|e| bad(e.to_string()));
        Ok(Self {
            record: bytes(&stored.record)?,
            report: bytes(&stored.report)?,
            vcek: bytes(&stored.vcek)?,
            sealed: bytes(&stored.sealed)?,
        })
    }
}

/// Where the sender is in a handoff.
enum Stage {
    /// Writes go on.
    Serving,
    /// Writes are frozen and the data moves. A reboot of the VM ends this stage.
    Frozen(Box<Snapshot>),
    /// The disk is sealed as granted. Writes stay frozen, also after a reboot.
    Granted {
        granted: Granted,
        record: Box<Record>,
        accepted: bool,
    },
}

struct Nonces {
    waiting: VecDeque<[u8; NONCE_LEN]>,
    budget: Bucket,
}

/// The sender of one instance.
pub struct Sender {
    build: Build,
    me: Me,
    sealed: Arc<dyn Sealed>,
    reports: Arc<dyn ReportSource>,
    services: Arc<dyn Services>,
    roots: Roots,
    chain: Arc<Chain>,
    nonces: Mutex<Nonces>,
    /// Held for the length of one call.
    stage: Mutex<Stage>,
    /// A write failed, so the sealed content is unknown. This boot does nothing more.
    unknown: AtomicBool,
}

type Answer<T> = std::result::Result<T, Refused>;

/// What the receiver's evidence must show.
struct Accept {
    release: String,
    measurement: [u8; 48],
    policy: GuestPolicy,
    min_tcb: Tcb,
    /// The successor entry hash, or empty for the sender's own build.
    entry: String,
}

/// Checks a report: a genuine chip, its signature, a confidential VMPL 0 guest and zero
/// HOST_DATA, and that it binds `report_data`.
pub(crate) fn checked_report(
    raw: &[u8],
    vcek: &[u8],
    report_data: &[u8; 64],
    roots: &Roots,
) -> Result<Report> {
    let bad = |m: &str| Err(Error::Handoff(m.into()));
    let report = Report::from_bytes(raw)?;
    let vcek = Vcek::from_der(vcek)?;
    let product = vcek.chain_to(roots)?;
    report.verify_signature(&vcek)?;
    report.check_matches_vcek(&vcek, product)?;
    report.policy().check_confidential()?;
    if report.vmpl() != 0 || report.host_data() != &[0; 32] {
        return bad("the report is not a VMPL 0 report with zero HOST_DATA");
    }
    if report.report_data() != report_data {
        return bad("the report does not bind its document");
    }
    Ok(report)
}

/// This VM's own report over `report_data`, checked before it leaves.
pub(crate) fn own_report(
    reports: &dyn ReportSource,
    report_data: &[u8; 64],
    roots: &Roots,
) -> Result<crate::snp::Evidence> {
    let evidence = reports.report(report_data)?;
    checked_report(&evidence.report, &evidence.vcek, report_data, roots)?;
    Ok(evidence)
}

impl Sender {
    /// The sender of an instance that booted with `role` and the genesis `record`, and its
    /// chain position for the binding doc. A granted disk takes no write: the caller starts the
    /// services frozen.
    pub fn start(
        build: Build,
        role: &Role,
        record: &triton_attest::GenesisRecord,
        sealed: Arc<dyn Sealed>,
        reports: Arc<dyn ReportSource>,
        services: Arc<dyn Services>,
        roots: Roots,
    ) -> Result<(Arc<Self>, Arc<Chain>)> {
        let (state, stage) = match role {
            Role::Receiving(_) => {
                return Err(Error::Handoff("a receiver holds no identity".into()));
            }
            Role::Holding(state) => {
                // A grant whose seal never landed, or one that a void statement ended.
                stream::remove(&sealed.dir().join(GRANT_FILE))?;
                (state, Stage::Serving)
            }
            Role::Granted {
                state,
                record,
                accepted,
            } => {
                let granted = Granted::load(sealed.dir())?;
                let doc = Record::from_canonical_json(&granted.record)?;
                if doc.hash()? != *record {
                    return Err(Error::Handoff(
                        "the stored grant is not the sealed grant".into(),
                    ));
                }
                let stage = Stage::Granted {
                    granted,
                    record: Box::new(doc),
                    accepted: *accepted,
                };
                (state, stage)
            }
        };
        let me = Me::from_report(reports.as_ref(), &roots, record, &state.min_release)?;
        let chain = Arc::new(Chain::of(state, &me.genesis_hash));
        let sender = Self {
            build,
            me,
            sealed,
            reports,
            services,
            roots,
            chain: chain.clone(),
            nonces: Mutex::new(Nonces {
                waiting: VecDeque::new(),
                budget: Bucket::new(8, 1, Instant::now()),
            }),
            stage: Mutex::new(stage),
            unknown: AtomicBool::new(false),
        };
        Ok((Arc::new(sender), chain))
    }

    fn stage(&self) -> Answer<std::sync::MutexGuard<'_, Stage>> {
        let stage = self.stage.try_lock().map_err(|_| Refused::Busy)?;
        if self.unknown.load(Ordering::SeqCst) {
            return Err(failed("a write failed; this VM must start again"));
        }
        Ok(stage)
    }

    fn dir(&self) -> PathBuf {
        self.sealed.dir().to_owned()
    }

    /// Where this sender is. The size of the data is that of a snapshot made now.
    pub fn status(&self) -> Answer<Status> {
        let stage = self.stage()?;
        let status = |phase| Status {
            phase,
            ..Status::default()
        };
        Ok(match &*stage {
            Stage::Serving => Status {
                bytes: stream::room(&self.dir()).map_err(failed)?,
                ..status(Phase::Serving)
            },
            Stage::Frozen(snapshot) => Status {
                snapshot: snapshot.id,
                pieces: snapshot.pieces(),
                bytes: snapshot.room,
                ..status(Phase::Frozen)
            },
            Stage::Granted {
                granted, accepted, ..
            } => Status {
                record: granted.record.clone(),
                ..status(if *accepted {
                    Phase::Accepted
                } else {
                    Phase::Granted
                })
            },
        })
    }

    /// Stops the writes and makes the snapshot. A sender that is frozen keeps its snapshot.
    pub fn freeze(&self) -> Answer<()> {
        let mut stage = self.stage()?;
        match *stage {
            Stage::Frozen(_) => return Ok(()),
            Stage::Serving => {}
            _ => return denied("this disk gave the identity away"),
        }
        let frozen = self
            .services
            .freeze()
            .and_then(|()| Snapshot::new(self.sealed.dir()));
        match frozen {
            Ok(snapshot) => {
                *stage = Stage::Frozen(Box::new(snapshot));
                Ok(())
            }
            Err(e) => {
                self.services.thaw();
                Err(failed(e))
            }
        }
    }

    /// Drops the snapshot and lets the writes go on. It needs that no grant left.
    pub fn abort(&self) -> Answer<()> {
        let mut stage = self.stage()?;
        match *stage {
            Stage::Serving => Ok(()),
            Stage::Frozen(_) => {
                *stage = Stage::Serving;
                self.services.thaw();
                Ok(())
            }
            _ => denied("this disk gave the identity away"),
        }
    }

    /// Piece `index` of the frozen data `snapshot`.
    pub fn piece(&self, snapshot: &[u8; 16], index: u64) -> Answer<Vec<u8>> {
        match &mut *self.stage()? {
            Stage::Frozen(data) if data.id == *snapshot => data.piece(index).map_err(deny),
            _ => denied("this sender has no such snapshot"),
        }
    }

    /// A new nonce for one offer. It lives in memory and one grant request uses it up.
    pub fn nonce(&self, now: Instant) -> Answer<[u8; NONCE_LEN]> {
        use rand_core::RngCore as _;
        let mut nonces = self.nonces.lock().map_err(failed)?;
        if !nonces.budget.take(now) {
            return Err(Refused::Busy);
        }
        let mut nonce = [0u8; NONCE_LEN];
        rand_core::OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(failed)?;
        if nonces.waiting.len() == MAX_NONCES {
            nonces.waiting.pop_front();
        }
        nonces.waiting.push_back(nonce);
        Ok(nonce)
    }

    /// Takes `nonce` out of the waiting set. False when the sender never gave it or it is used.
    fn take_nonce(&self, nonce: &[u8; NONCE_LEN]) -> bool {
        let Ok(mut nonces) = self.nonces.lock() else {
            return false;
        };
        match nonces.waiting.iter().position(|n| n == nonce) {
            Some(at) => nonces.waiting.remove(at).is_some(),
            None => false,
        }
    }

    /// Checks a grant request and, if every check passes, seals this disk as granted and gives
    /// the grant. A granted disk repeats its one grant to the same receiver.
    pub fn grant(&self, request: &Grant) -> Answer<Granted> {
        let mut stage = self.stage()?;
        // A chain holds one record per generation, up to its limit.
        if self.chain.generation >= triton_attest::handoff::chain::MAX_RECORDS as u64 {
            return denied("this identity is at the last generation of a chain");
        }
        // The offer names this identity and a nonce that this sender gave and nobody used.
        let offer = Offer::from_canonical_json(&request.offer).map_err(deny)?;
        if !self.take_nonce(&offer.nonce().map_err(deny)?) {
            return denied("the offer names no unused nonce of this sender");
        }
        if offer.genesis_id != self.me.genesis_id {
            return denied("the offer names another identity");
        }
        let receiver_key = p384::PublicKey::from_public_key_der(&offer.hpke_spki().map_err(deny)?)
            .map_err(|_| deny("the offer key is not a P-384 public key"))?;

        let vcek = Vcek::from_der(&request.vcek).map_err(deny)?;
        let product = vcek.chain_to(&self.roots).map_err(deny)?;
        // `check_evidence` verifies the signature of this report before it uses the floor.
        let cpu = Report::from_bytes(&request.report).map_err(deny)?.cpu();
        let min_tcb = self.build.floor(product, cpu)?;
        let accept = if request.is_upgrade() {
            self.accept_successor(request, min_tcb)?
        } else {
            self.accept_own_build(&offer, min_tcb)?
        };
        if offer.release != accept.release {
            return denied(format!(
                "the offer names {}, and this handoff goes to {}",
                offer.release, accept.release
            ));
        }
        let to = self.check_evidence(request, &offer, &accept)?;
        let snapshot = match &*stage {
            Stage::Granted {
                granted, record, ..
            } => {
                if record.to != to || record.data != offer.data || record.entry != accept.entry {
                    return denied("this disk gave the identity to another receiver");
                }
                return Ok(granted.clone());
            }
            Stage::Frozen(snapshot) => snapshot,
            _ => return denied("no data was sent"),
        };
        // The receiver has all of the frozen data, as this sender read it.
        if snapshot.digest().as_ref() != Some(&offer.data) {
            return denied("the receiver does not hold the data of this sender");
        }
        let mut made = None;
        self.change(&mut |contents| {
            let Role::Holding(state) = &contents.role else {
                return Err(Error::Handoff("the disk does not hold the identity".into()));
            };
            let state = State {
                grants: next(state.grants)?,
                state_version: next(state.state_version)?,
                ..state.clone()
            };
            let to = to.clone();
            let (record, granted) = self.make_grant(
                &state,
                to,
                &offer.data,
                &accept,
                &receiver_key,
                snapshot.key(),
            )?;
            granted.store(self.sealed.dir())?;
            let hash = record.hash()?;
            made = Some((record, granted));
            Ok(Role::Granted {
                state,
                record: hash,
                accepted: false,
            })
        })?;
        let Some((record, granted)) = made else {
            return Err(failed("no grant"));
        };
        *stage = Stage::Granted {
            granted: granted.clone(),
            record: Box::new(record),
            accepted: false,
        };
        Ok(granted)
    }

    /// Seals a new role over the position that this instance publishes, and publishes the new one.
    /// The sealed content must be at that position: a header that moved gets no change.
    fn change(&self, apply: &mut dyn FnMut(&Contents) -> Result<Role>) -> Answer<()> {
        let changed = self.sealed.change(&mut |contents| {
            self.check_position(contents)?;
            apply(contents)
        });
        match changed {
            Ok(contents) => {
                if let Some(state) = contents.state() {
                    self.chain.grants.store(state.grants, Ordering::SeqCst);
                    self.chain
                        .version
                        .store(state.state_version, Ordering::SeqCst);
                }
                Ok(())
            }
            Err(NoChange::Refused(e)) => Err(failed(e)),
            Err(NoChange::Unknown(e)) => {
                self.unknown.store(true, Ordering::SeqCst);
                Err(failed(e))
            }
        }
    }

    fn check_position(&self, contents: &Contents) -> Result<()> {
        let bad = |m: String| Err(Error::Handoff(m));
        let Some(state) = contents.state() else {
            return bad("the data disk header holds no identity".into());
        };
        if crate::keys::genesis_id(&state.tmk) != self.me.genesis_id {
            return bad("the data disk header holds another identity than this instance".into());
        }
        let version = self.version();
        if state.generation != self.chain.generation
            || state.state_version != version
            || Chain::of(state, &self.me.genesis_hash).head != self.chain.head
        {
            return bad(format!(
                "the data disk header holds generation {} version {}, and this instance holds \
                 generation {} version {version}",
                state.generation, state.state_version, self.chain.generation
            ));
        }
        Ok(())
    }

    /// The state version that the binding doc of a new leaf names.
    pub fn version(&self) -> u64 {
        self.chain.version.load(Ordering::SeqCst)
    }

    /// Takes the receiver's acceptance report. After it no void statement ends the grant.
    pub fn settle(&self, report: &[u8], vcek: &[u8]) -> Answer<()> {
        let mut stage = self.stage()?;
        let Stage::Granted {
            record, accepted, ..
        } = &*stage
        else {
            return denied("this disk holds the identity");
        };
        if *accepted {
            return Ok(());
        }
        let data = record.accept_report_data().map_err(failed)?;
        let report = checked_report(report, vcek, &data, &self.roots).map_err(deny)?;
        if hex::encode(report.measurement()) != record.to.measurement
            || hex::encode(report.chip_id()) != record.to.chip_id
        {
            return denied("the report is of another VM than the receiver");
        }
        self.change(&mut |contents| match &contents.role {
            Role::Granted { state, record, .. } => Ok(Role::Granted {
                state: raised(state)?,
                record: *record,
                accepted: true,
            }),
            _ => Err(Error::Handoff("the disk is not sealed as granted".into())),
        })?;
        if let Stage::Granted { accepted, .. } = &mut *stage {
            *accepted = true;
        }
        console!("triton-kbs-keyd: handoff: the receiver holds the identity");
        Ok(())
    }

    /// Ends a grant whose receiver is lost for good. The approval key signs a statement that
    /// names this grant. The grant count stays, so the statement fits no other grant.
    pub fn void(&self, statement: &[u8], signature: &[u8]) -> Answer<()> {
        let mut stage = self.stage()?;
        let Stage::Granted {
            record, accepted, ..
        } = &*stage
        else {
            return denied("this disk holds the identity");
        };
        if *accepted {
            return denied("the receiver holds the identity");
        }
        let Some(key) = self.build.descriptor.approval_key().map_err(deny)? else {
            return denied("this build has no approval key");
        };
        let void = Void::from_canonical_json(statement).map_err(deny)?;
        if void != Void::of(record, &self.me.genesis_id, &self.me.series).map_err(failed)? {
            return denied("the statement names another grant");
        }
        void.verify(&key.key().map_err(deny)?, signature)
            .map_err(deny)?;
        self.change(&mut |contents| match &contents.role {
            Role::Granted { state, .. } => Ok(Role::Holding(raised(state)?)),
            _ => Err(Error::Handoff("the disk is not sealed as granted".into())),
        })?;
        *stage = Stage::Serving;
        self.services.thaw();
        console!(
            "triton-kbs-keyd: handoff: void: {}",
            String::from_utf8_lossy(statement)
        );
        // The next boot removes the file when this fails. The seal alone decides.
        let _ = stream::remove(&self.sealed.dir().join(GRANT_FILE));
        Ok(())
    }

    /// What a receiver must show under the entry of `request`: the MEASUREMENT and the policy
    /// that the approval key signed for this identity, in a newer release.
    fn accept_successor(
        &self,
        request: &Grant,
        min_tcb: Tcb,
    ) -> std::result::Result<Accept, Refused> {
        // A build without an approval key authorises no successor at all.
        let Some(approval_key) = self.build.descriptor.approval_key().map_err(deny)? else {
            return denied("this build has no approval key and grants only to its own build");
        };
        let entry = SuccessorEntry::from_canonical_json(&request.entry).map_err(deny)?;
        if entry.genesis_id != self.me.genesis_id {
            return denied("the entry names another identity");
        }
        let key = approval_key.key().map_err(deny)?;
        entry
            .verify_approval(&key, &request.approval)
            .map_err(deny)?;
        let own = ReleaseTag::parse(&self.build.release).map_err(deny)?;
        let lowest = ReleaseTag::parse(&self.me.min_release).map_err(deny)?;
        check_succession(&own, &entry.release, &lowest).map_err(deny)?;
        Ok(Accept {
            release: entry.release.as_str().to_owned(),
            measurement: entry.measurement,
            policy: entry.policy,
            min_tcb,
            entry: hex::encode(entry.hash().map_err(deny)?),
        })
    }

    /// What a receiver of the sender's own build must show: this MEASUREMENT, this policy and
    /// this authority, on any chip at or above the compiled TCB floor of its CPU.
    fn accept_own_build(
        &self,
        offer: &Offer,
        min_tcb: Tcb,
    ) -> std::result::Result<Accept, Refused> {
        let authority = hex::encode(self.build.descriptor.hash().map_err(deny)?);
        if offer.handoff_authority != authority {
            return denied("the offer names another handoff authority than this build");
        }
        Ok(Accept {
            release: self.build.release.clone(),
            measurement: self.me.identity.measurement,
            policy: GuestPolicy(self.me.identity.policy),
            min_tcb,
            entry: String::new(),
        })
    }

    /// The receiver's report: the VCEK chain, the signature, `REPORT_DATA` over the offer, the
    /// MEASUREMENT, the policy, VMPL 0, zero HOST_DATA, and the reported, launch and committed TCB.
    fn check_evidence(
        &self,
        request: &Grant,
        offer: &Offer,
        accept: &Accept,
    ) -> std::result::Result<RecordTo, Refused> {
        let allowlist = Allowlist {
            version: 1,
            releases: vec![AllowlistEntry {
                release: accept.release.clone(),
                measurement: accept.measurement,
                policy: accept.policy,
            }],
        };
        let expect = Expectations {
            min_tcb: accept.min_tcb,
            allowlist: &allowlist,
            report_data: offer.report_data().map_err(deny)?,
            host_data: [0; 32],
            vmpl: 0,
        };
        let verified = verify_with_roots(&request.report, &request.vcek, &expect, &self.roots)
            .map_err(deny)?;
        let committed = Report::from_bytes(&request.report)
            .and_then(|r| r.committed_tcb())
            .map_err(deny)?;
        if !committed.meets(&accept.min_tcb) {
            return denied(format!(
                "committed TCB {committed} is below the minimum {}",
                accept.min_tcb
            ));
        }
        Ok(RecordTo {
            chip_id: hex::encode(&verified.chip_id),
            handoff_authority: offer.handoff_authority.clone(),
            hpke_pub: offer.hpke_pub.clone(),
            measurement: hex::encode(verified.measurement),
            release: accept.release.clone(),
        })
    }

    /// Builds the record for `state`, which counts this grant, gets the report over it and seals
    /// the payload.
    fn make_grant(
        &self,
        state: &State,
        to: RecordTo,
        data: &str,
        accept: &Accept,
        receiver: &p384::PublicKey,
        data_key: &[u8; 32],
    ) -> Result<(Record, Granted)> {
        let generation = next(state.generation)?;
        let record = Record {
            ca_epoch: state.ca_epoch,
            data: data.to_owned(),
            entry: accept.entry.clone(),
            from: RecordFrom {
                chip_id: hex::encode(self.me.chip_id),
                measurement: hex::encode(self.me.identity.measurement),
                release: self.build.release.clone(),
            },
            generation,
            genesis: hex::encode(self.me.genesis_hash),
            grants: state.grants,
            parent: hex::encode(self.chain.head),
            to,
            v: triton_attest::handoff::VERSION,
        };
        let record_hash = record.hash()?;
        let evidence = own_report(
            self.reports.as_ref(),
            &record.grant_report_data()?,
            &self.roots,
        )?;
        let moved = State {
            generation,
            chain_head: record_hash,
            ..state.clone()
        };
        // The capacity covers the payload, so no copy of a secret stays behind.
        let mut payload = zeroize::Zeroizing::new(Vec::with_capacity(512));
        payload.push(PAYLOAD_VERSION);
        payload.extend_from_slice(data_key);
        payload.extend_from_slice(&moved.encode()?);
        let info = [SEAL_INFO, &record_hash].concat();
        let sealed = hpke::seal(receiver, &info, &record_hash, &payload)?;
        let granted = Granted {
            record: record.canonical_json()?,
            report: evidence.report,
            vcek: evidence.vcek,
            sealed,
        };
        Ok((record, granted))
    }
}

fn next(count: u64) -> Result<u64> {
    count
        .checked_add(1)
        .ok_or_else(|| Error::Handoff("counter overflow".into()))
}

/// `state` at the next state version.
fn raised(state: &State) -> Result<State> {
    Ok(State {
        state_version: next(state.state_version)?,
        ..state.clone()
    })
}

#[cfg(test)]
mod tests;
