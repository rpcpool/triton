//! A handoff moves the identity and its data to another attested KBS VM. The sender freezes the
//! writes, streams the encrypted data, checks the receiver and seals its disk as granted before
//! the grant leaves. Both sides check each other with the same [`Rules`].

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use p384::ecdsa::VerifyingKey;
use triton_attest::handoff::{SEAL_INFO, grant_report_data, offer_report_data};
use triton_attest::trust::{ApprovalKey, Release, check_move_seq};
use triton_attest::{Cpu, Product, Report, Roots, Tcb, Vcek};
use triton_kbs_ipc::{Document, Granted, Offer, Phase, Status};

use crate::boot::NoChange;
use crate::seal::{Identity, Role, Tmk};
use crate::snp::{Evidence, ReportSource};
use crate::{Error, Result};

pub mod hpke;
pub mod receive;
pub mod stream;

use stream::Snapshot;

fn bad<T>(m: impl Into<String>) -> Result<T> {
    Err(Error::Handoff(m.into()))
}

/// What a VM requires of the other side of a handoff. The build compiles it in.
pub struct Rules {
    pub roots: Roots,
    /// The key that signs the trust document.
    pub key: VerifyingKey,
    /// The lowest TCB of each product.
    pub floor: fn(Product, Option<Cpu>) -> Tcb,
}

/// The highest verified trust document `seq` persisted on the encrypted data disk.
pub const TRUST_SEQ_FILE: &str = "trust-seq";

pub(crate) fn load_trust_seq(dir: &Path) -> Result<Option<u64>> {
    let path = dir.join(TRUST_SEQ_FILE);
    let raw = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::Io(path.display().to_string(), e)),
    };
    let seq = raw
        .trim()
        .parse::<u64>()
        .map_err(|_| Error::Handoff("malformed trust-seq".into()))?;
    Ok(Some(seq))
}

pub(crate) fn save_trust_seq(dir: &Path, seq: u64) -> Result<()> {
    let path = dir.join(TRUST_SEQ_FILE);
    crate::boot::write_atomic_mode(&path, format!("{seq}\n").as_bytes(), true, Some(0o600))
}

impl Rules {
    pub fn compiled(roots: Roots) -> Result<Self> {
        Ok(Self {
            roots,
            key: ApprovalKey::compiled()?.key,
            floor: triton_attest::tcb::floor,
        })
    }

    /// Checks a report over `report_data`: a genuine chip, a confidential VMPL 0 guest with zero
    /// HOST_DATA, and the TCB minimum. Returns the build that it names.
    fn check(&self, report: &[u8], vcek: &[u8], report_data: &[u8; 64]) -> Result<Release> {
        let report = Report::from_bytes(report)?;
        let vcek = Vcek::from_der(vcek)?;
        let product = vcek.chain_to(&self.roots)?;
        report.verify_signature(&vcek)?;
        report.check_matches_vcek(&vcek, product)?;
        report.policy().check_confidential()?;
        if report.vmpl() != 0 || report.host_data() != &[0; 32] {
            return bad("the report is not a VMPL 0 report with zero HOST_DATA");
        }
        if report.report_data() != report_data {
            return bad("the report does not bind the message");
        }
        let floor = (self.floor)(product, report.cpu());
        for (name, tcb) in [
            ("reported", report.reported_tcb()?),
            ("launch", report.launch_tcb()?),
            ("committed", report.committed_tcb()?),
        ] {
            if !tcb.meets(&floor) {
                return bad(format!("the {name} TCB {tcb} is below the minimum {floor}"));
            }
        }
        Ok(Release {
            measurement: *report.measurement(),
            policy: report.policy(),
        })
    }

    /// This VM's own report over `report_data`. It passes the check that the other side makes.
    fn own(&self, reports: &dyn ReportSource, report_data: &[u8; 64]) -> Result<Evidence> {
        let evidence = reports.report(report_data)?;
        self.check(&evidence.report, &evidence.vcek, report_data)?;
        Ok(evidence)
    }

    fn allow(
        &self,
        from: &Release,
        to: &Release,
        document: &Document,
        dir: &Path,
    ) -> Result<Option<u64>> {
        let saved = load_trust_seq(dir)?;
        let verified = check_move_seq(
            from,
            to,
            &document.json,
            &document.signature,
            &self.key,
            saved,
        )?;
        let best = [saved, verified].into_iter().flatten().max();
        if let Some(seq) = best
            && saved.is_none_or(|prev| seq > prev)
        {
            save_trust_seq(dir, seq)?;
        }
        Ok(best)
    }
}

/// The sealed role of this instance on its data disk.
pub trait Sealed: Send + Sync {
    /// Seals the role that `apply` makes of the sealed one. It returns once the new role is
    /// durable. See [`crate::boot::change`].
    fn change(
        &self,
        apply: &mut dyn FnMut(&Role) -> Result<Role>,
    ) -> std::result::Result<(), NoChange>;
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
        apply: &mut dyn FnMut(&Role) -> Result<Role>,
    ) -> std::result::Result<(), NoChange> {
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

/// Why a handoff step did not run.
#[derive(Debug)]
pub enum Refused {
    /// Another step runs. The state is unchanged.
    Busy,
    /// A check refuses the request. The state is unchanged.
    Denied(String),
    /// The step failed after its checks passed.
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

type Answer<T> = std::result::Result<T, Refused>;

fn denied<T>(why: impl std::fmt::Display) -> Answer<T> {
    Err(deny(why))
}

fn deny(e: impl std::fmt::Display) -> Refused {
    Refused::Denied(e.to_string())
}

fn failed(e: impl std::fmt::Display) -> Refused {
    Refused::Failed(e.to_string())
}

/// Seals a new role. After a write that failed, `unknown` stops every later step of this boot.
fn seal_role(
    sealed: &dyn Sealed,
    unknown: &AtomicBool,
    apply: &mut dyn FnMut(&Role) -> Result<Role>,
) -> Answer<()> {
    sealed.change(apply).map_err(|e| match e {
        NoChange::Refused(e) => failed(e),
        NoChange::Unknown(e) => {
            unknown.store(true, Ordering::SeqCst);
            failed(e)
        }
    })
}

/// Where the sender is in a handoff.
struct Stage {
    /// The frozen data. Writes are stopped while it is here. A reboot drops it.
    snapshot: Option<Snapshot>,
    /// The disk is sealed as granted. Writes stay stopped for good.
    granted: bool,
}

/// The sender of one instance.
pub struct Sender {
    rules: Rules,
    me: Release,
    sealed: Arc<dyn Sealed>,
    reports: Arc<dyn ReportSource>,
    services: Arc<dyn Services>,
    /// Held for the length of one call.
    stage: Mutex<Stage>,
    /// A write failed, so the sealed content is unknown. This boot does nothing more.
    unknown: AtomicBool,
}

impl Sender {
    /// The sender of an instance that booted with `role`. A granted disk takes no write: the
    /// caller starts the services frozen.
    pub fn start(
        rules: Rules,
        role: &Role,
        sealed: Arc<dyn Sealed>,
        reports: Arc<dyn ReportSource>,
        services: Arc<dyn Services>,
    ) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            me: Identity::from_report(&reports.report(&[0; 64])?.report)?.build(),
            rules,
            sealed,
            reports,
            services,
            stage: Mutex::new(Stage {
                snapshot: None,
                granted: matches!(role, Role::Granted(_)),
            }),
            unknown: AtomicBool::new(false),
        }))
    }

    fn stage(&self) -> Answer<MutexGuard<'_, Stage>> {
        let stage = self.stage.try_lock().map_err(|_| Refused::Busy)?;
        if self.unknown.load(Ordering::SeqCst) {
            return Err(failed("a write failed; this VM must start again"));
        }
        Ok(stage)
    }

    /// Where this sender is. Without a snapshot, the size is that of a snapshot made now.
    pub fn status(&self) -> Answer<Status> {
        let stage = self.stage()?;
        let mut status = Status {
            phase: match (stage.granted, &stage.snapshot) {
                (true, _) => Phase::Granted,
                (false, Some(_)) => Phase::Frozen,
                (false, None) => Phase::Serving,
            },
            ..Status::default()
        };
        match &stage.snapshot {
            Some(snapshot) => {
                status.snapshot = snapshot.id;
                status.pieces = snapshot.pieces();
                status.bytes = snapshot.room;
            }
            None => status.bytes = stream::room(self.sealed.dir()).map_err(failed)?,
        }
        Ok(status)
    }

    /// Stops the writes and makes the snapshot. A sender that has a snapshot keeps it.
    pub fn freeze(&self) -> Answer<()> {
        let mut stage = self.stage()?;
        if stage.snapshot.is_some() {
            return Ok(());
        }
        let frozen = self
            .services
            .freeze()
            .and_then(|()| Snapshot::new(self.sealed.dir()));
        match frozen {
            Ok(snapshot) => {
                stage.snapshot = Some(snapshot);
                Ok(())
            }
            Err(e) => {
                if !stage.granted {
                    self.services.thaw();
                }
                Err(failed(e))
            }
        }
    }

    /// Drops the snapshot and lets the writes go on. It needs that no grant left.
    pub fn abort(&self) -> Answer<()> {
        let mut stage = self.stage()?;
        if stage.granted {
            return denied("this disk gave the identity away");
        }
        if stage.snapshot.take().is_some() {
            self.services.thaw();
        }
        Ok(())
    }

    /// Piece `index` of the frozen data `snapshot`.
    pub fn piece(&self, snapshot: &[u8; 16], index: u64) -> Answer<Vec<u8>> {
        match &mut self.stage()?.snapshot {
            Some(data) if data.id == *snapshot => data.piece(index).map_err(deny),
            _ => denied("this sender has no such snapshot"),
        }
    }

    /// Checks the receiver. If every check passes, it seals this disk as granted and gives the
    /// grant. A granted disk may grant again: the operator makes sure that the first receiver is gone.
    pub fn grant(&self, offer: &Offer, document: &Document) -> Answer<Granted> {
        let mut stage = self.stage()?;
        let Some(snapshot) = &stage.snapshot else {
            return denied("no data was sent");
        };
        let key = p384::PublicKey::from_sec1_bytes(&offer.key)
            .map_err(|_| deny("the offer key is not a P-384 public key"))?;
        let to = self
            .rules
            .check(
                &offer.report,
                &offer.vcek,
                &offer_report_data(&offer.data, &offer.key),
            )
            .map_err(deny)?;
        let seq = self
            .rules
            .allow(&self.me, &to, document, self.sealed.dir())
            .map_err(deny)?;
        // The receiver has all of the frozen data, as this sender read it.
        if snapshot.digest() != Some(offer.data) {
            return denied("the receiver does not hold the data of this sender");
        }
        let mut granted = None;
        seal_role(self.sealed.as_ref(), &self.unknown, &mut |role| {
            let Some(tmk) = role.tmk() else {
                return bad("the disk does not hold the identity");
            };
            granted = Some(self.make_grant(tmk, snapshot.key(), seq, &key, &offer.data)?);
            Ok(Role::Granted(tmk.clone()))
        })?;
        stage.granted = true;
        granted.ok_or_else(|| failed("no grant"))
    }

    /// Seals the key of the data, TMK and the highest trust document `seq`, if any, to the
    /// receiver, with a report over the sealed bytes.
    fn make_grant(
        &self,
        tmk: &Tmk,
        data_key: &[u8; 32],
        seq: Option<u64>,
        receiver: &p384::PublicKey,
        data: &[u8; 48],
    ) -> Result<Granted> {
        let mut payload = zeroize::Zeroizing::new([0u8; 72]);
        payload[..32].copy_from_slice(data_key);
        payload[32..64].copy_from_slice(tmk.as_ref());
        let len = match seq {
            Some(seq) => {
                payload[64..].copy_from_slice(&seq.to_le_bytes());
                72
            }
            None => 64,
        };
        let info = [SEAL_INFO, data].concat();
        let sealed = hpke::seal(receiver, &info, &[], &payload[..len])?;
        let evidence = self
            .rules
            .own(self.reports.as_ref(), &grant_report_data(&sealed))?;
        Ok(Granted {
            sealed,
            report: evidence.report,
            vcek: evidence.vcek,
        })
    }
}

#[cfg(test)]
mod tests;
