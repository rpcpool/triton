//! The handoff sender: it moves the identity to another attested KBS VM. It checks the
//! receiver's evidence and, for another release, the successor entry and its approval. It raises
//! the sealed grant counter, and only then seals the state to the receiver's key.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use p384::pkcs8::DecodePublicKey as _;
use triton_attest::authority::Descriptor;
use triton_attest::handoff::{
    Offer, Record, RecordFrom, RecordTo, ReleaseTag, SEAL_INFO, SuccessorEntry, check_succession,
};
use triton_attest::predecessors::Predecessors;
use triton_attest::{
    Allowlist, AllowlistEntry, Cpu, Expectations, GuestPolicy, Product, Report, Roots, Tcb, Vcek,
    verify_with_roots,
};
use triton_kbs_ipc::{Grant, NONCE_LEN};

use crate::front::Bucket;
use crate::seal::{Identity, State};
use crate::snp::ReportSource;
use crate::{Error, Result};

pub mod adopt;
pub mod hpke;
pub mod receive;

/// The format version of the sealed payload: this byte, then [`State::encode`].
pub const PAYLOAD_VERSION: u8 = 1;
/// The nonces that wait for an offer. A new nonce beyond this count drops the oldest.
pub const MAX_NONCES: usize = 64;
/// The shortest time between two grants.
pub const GRANT_INTERVAL: Duration = Duration::from_secs(120);

/// The releases that may send the identity to this build, as [`Predecessors`] reads them.
const PREDECESSORS_JSON: &str = include_str!("../../handoff/predecessors.json");

/// What the build compiles into its sender and its receiver: its tag, its authority, its TCB
/// floors and its predecessors.
#[derive(Debug, Clone)]
pub struct Build {
    pub release: String,
    pub descriptor: Descriptor,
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
    /// The lowest release that may hold this identity, from the sealed state.
    pub min_release: String,
}

impl Me {
    /// Reads the identity and the chip from a fresh report of this VM.
    pub fn from_report(
        reports: &dyn ReportSource,
        roots: &Roots,
        genesis_id: &str,
        genesis_hash: [u8; 64],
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
            genesis_id: genesis_id.to_owned(),
            genesis_hash,
            min_release: min_release.to_owned(),
        })
    }
}

/// The identity and the chain position that a running instance holds in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub genesis_id: String,
    pub genesis_hash: [u8; 64],
    pub generation: u64,
    pub grants: u64,
    pub head: [u8; 64],
}

impl Held {
    /// Refuses a sealed state of another identity or at another chain position.
    pub fn check(&self, state: &State) -> Result<()> {
        if crate::keys::genesis_id(&state.tmk) != self.genesis_id {
            return Err(Error::Handoff(
                "the data disk header holds another identity than this instance".into(),
            ));
        }
        let head = Chain::of(state, &self.genesis_hash).head;
        if (state.generation, state.grants) != (self.generation, self.grants) || head != self.head {
            return Err(Error::Handoff(format!(
                "the data disk header holds generation {} with {} grants, and this instance \
                 holds generation {} with {} grants",
                state.generation, state.grants, self.generation, self.grants
            )));
        }
        Ok(())
    }
}

/// The sealed state of this instance on its data disk.
pub trait Sealed: Send + Sync {
    /// Unseals the state, adds one grant, seals the result and waits until it is durable.
    /// Returns the state with the new count. A disk that holds another identity or position
    /// than `held` is refused.
    fn count_grant(&self, held: &Held) -> Result<State>;
    /// Checks that the sealed state is `landed`, makes it durable and raises the seal floor to
    /// it. An error means that the floor may still be below `landed`.
    fn hold_landed(&self, landed: &Held) -> Result<()>;
}

/// The sealed state in the header slots of `disk`, under the keys of `psp`.
pub struct OnDisk<D, P> {
    pub disk: Arc<D>,
    pub psp: Arc<P>,
    pub me: Identity,
    pub min_tcb: Tcb,
}

impl<D, P> Sealed for OnDisk<D, P>
where
    D: crate::disk::Storage + Send + Sync,
    P: crate::snp::DerivedKeySource + Send + Sync,
{
    fn count_grant(&self, held: &Held) -> Result<State> {
        crate::boot::count_grant(&*self.disk, &*self.psp, &self.me, &self.min_tcb, held)
    }

    fn hold_landed(&self, landed: &Held) -> Result<()> {
        crate::boot::hold_landed(&*self.disk, &*self.psp, &self.me, &self.min_tcb, landed)
    }
}

/// The chain position that the binding doc publishes. The sender raises `grants`.
#[derive(Debug)]
pub struct Chain {
    pub generation: u64,
    pub grants: AtomicU64,
    /// The genesis hash at generation 0, then the hash of the last handoff record.
    pub head: [u8; 64],
}

impl Chain {
    /// The chain position of `state` for an identity with this genesis hash.
    pub fn of(state: &State, genesis_hash: &[u8; 64]) -> Self {
        Self {
            generation: state.generation,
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
    /// The sender failed after its checks passed. The grant counter may have risen.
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

struct Live {
    nonces: VecDeque<[u8; NONCE_LEN]>,
    nonce_budget: Bucket,
    last_grant: Option<Instant>,
}

/// The sender of one instance.
pub struct Sender {
    build: Build,
    me: Me,
    sealed: Arc<dyn Sealed>,
    reports: Arc<dyn ReportSource>,
    roots: Roots,
    chain: Arc<Chain>,
    live: Mutex<Live>,
    /// Held for the length of one grant.
    granting: Mutex<()>,
}

/// What the receiver's evidence must show.
struct Accept {
    release: String,
    measurement: [u8; 48],
    policy: GuestPolicy,
    min_tcb: Tcb,
    /// The successor entry hash, or empty for the sender's own build.
    entry: String,
}

impl Sender {
    /// The sender of an instance that booted with `state` and the genesis `record`, and its
    /// chain position for the binding doc.
    pub fn start(
        build: Build,
        state: &State,
        record: &triton_attest::GenesisRecord,
        sealed: Arc<dyn Sealed>,
        reports: Arc<dyn ReportSource>,
        roots: Roots,
    ) -> Result<(Arc<Self>, Arc<Chain>)> {
        let genesis_hash = record.hash()?;
        let me = Me::from_report(
            reports.as_ref(),
            &roots,
            &record.doc.genesis_id,
            genesis_hash,
            &state.min_release,
        )?;
        let chain = Arc::new(Chain::of(state, &genesis_hash));
        let sender = Self::new(build, me, sealed, reports, roots, chain.clone());
        Ok((Arc::new(sender), chain))
    }

    pub fn new(
        build: Build,
        me: Me,
        sealed: Arc<dyn Sealed>,
        reports: Arc<dyn ReportSource>,
        roots: Roots,
        chain: Arc<Chain>,
    ) -> Self {
        Self {
            build,
            me,
            sealed,
            reports,
            roots,
            chain,
            live: Mutex::new(Live {
                nonces: VecDeque::new(),
                nonce_budget: Bucket::new(8, 1, Instant::now()),
                last_grant: None,
            }),
            granting: Mutex::new(()),
        }
    }

    /// A new nonce for one offer. It lives in memory and one grant request uses it up.
    pub fn nonce(&self, now: Instant) -> std::result::Result<[u8; NONCE_LEN], Refused> {
        use rand_core::RngCore as _;
        let mut live = self.live.lock().map_err(failed)?;
        if !live.nonce_budget.take(now) {
            return Err(Refused::Busy);
        }
        let mut nonce = [0u8; NONCE_LEN];
        rand_core::OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(failed)?;
        if live.nonces.len() == MAX_NONCES {
            live.nonces.pop_front();
        }
        live.nonces.push_back(nonce);
        Ok(nonce)
    }

    /// Takes `nonce` out of the waiting set. False when the sender never gave it or it is used.
    fn take_nonce(&self, nonce: &[u8; NONCE_LEN]) -> bool {
        let Ok(mut live) = self.live.lock() else {
            return false;
        };
        match live.nonces.iter().position(|n| n == nonce) {
            Some(at) => live.nonces.remove(at).is_some(),
            None => false,
        }
    }

    /// Checks a grant request at `now` and, if every check passes, counts and seals the grant.
    pub fn grant(&self, request: &Grant, now: Instant) -> std::result::Result<Granted, Refused> {
        let Ok(_one) = self.granting.try_lock() else {
            return Err(Refused::Busy);
        };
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

        {
            let mut live = self.live.lock().map_err(failed)?;
            if live
                .last_grant
                .is_some_and(|last| now.saturating_duration_since(last) < GRANT_INTERVAL)
            {
                return Err(Refused::Busy);
            }
            live.last_grant = Some(now);
        }
        // Counter first: the sealed count rises before any ciphertext exists.
        let held = Held {
            genesis_id: self.me.genesis_id.clone(),
            genesis_hash: self.me.genesis_hash,
            generation: self.chain.generation,
            grants: self.chain.grants.load(Ordering::SeqCst),
            head: self.chain.head,
        };
        let state = match self.sealed.count_grant(&held) {
            Ok(state) => state,
            Err(e) => {
                self.adopt_landed_count(held);
                return Err(failed(e));
            }
        };
        self.chain.grants.store(state.grants, Ordering::SeqCst);
        self.seal_grant(state, to, &accept, &receiver_key)
            .map_err(failed)
    }

    /// A slot write may land and still report a failure. If the header now holds this identity
    /// at one more grant and the seal floor holds that count, the sender names it.
    fn adopt_landed_count(&self, held: Held) {
        let Some(grants) = held.grants.checked_add(1) else {
            return;
        };
        let landed = Held { grants, ..held };
        // The floor first: no later boot of this disk may open a state below a named count.
        if self.sealed.hold_landed(&landed).is_ok() {
            self.chain.grants.store(grants, Ordering::SeqCst);
        }
    }

    /// The grant count that the binding doc of a new leaf names.
    pub fn grants(&self) -> u64 {
        self.chain.grants.load(Ordering::SeqCst)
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

    /// Builds the record for the counted `state`, gets the report over it and seals the payload.
    fn seal_grant(
        &self,
        state: State,
        to: RecordTo,
        accept: &Accept,
        receiver: &p384::PublicKey,
    ) -> Result<Granted> {
        let generation = state
            .generation
            .checked_add(1)
            .ok_or_else(|| Error::Handoff("generation overflow".into()))?;
        let parent = if state.generation == 0 {
            self.me.genesis_hash
        } else {
            state.chain_head
        };
        let record = Record {
            ca_epoch: state.ca_epoch,
            entry: accept.entry.clone(),
            from: RecordFrom {
                chip_id: hex::encode(self.me.chip_id),
                measurement: hex::encode(self.me.identity.measurement),
                release: self.build.release.clone(),
            },
            generation,
            genesis: hex::encode(self.me.genesis_hash),
            grants: state.grants,
            parent: hex::encode(parent),
            to,
            v: triton_attest::handoff::VERSION,
        };
        let record_json = record.canonical_json()?;
        let record_hash = record.hash()?;
        let report_data = record.grant_report_data()?;
        let evidence = self.reports.report(&report_data)?;
        // Check our own evidence before it leaves: VCEK chain, signature and REPORT_DATA.
        let report = Report::from_bytes(&evidence.report)?;
        let vcek = Vcek::from_der(&evidence.vcek)?;
        vcek.chain_to(&self.roots)?;
        report.verify_signature(&vcek)?;
        if report.report_data() != &report_data {
            return Err(Error::Handoff("the report does not bind the record".into()));
        }
        let next = State {
            generation,
            chain_head: record_hash,
            ..state
        };
        let mut payload = zeroize::Zeroizing::new(vec![PAYLOAD_VERSION]);
        payload.extend_from_slice(&next.encode()?);
        let info = [SEAL_INFO, &record_hash].concat();
        let sealed = hpke::seal(receiver, &info, &record_hash, &payload)?;
        Ok(Granted {
            record: record_json,
            report: evidence.report,
            vcek: evidence.vcek,
            sealed,
        })
    }
}

#[cfg(test)]
mod tests;
