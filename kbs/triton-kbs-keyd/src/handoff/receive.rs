//! The handoff receiver: a VM whose disk waits for an identity. It collects the encrypted data of
//! a sender, makes an offer that names this data, and checks the sender's grant. It then opens
//! the data on its own disk and seals the disk as the holder of the identity.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use triton_kbs_sandbox::console;

use p384::SecretKey;
use triton_attest::handoff::chain::{Link, MAX_RECORDS};
use triton_attest::handoff::{Offer, Record, ReleaseTag, SEAL_INFO, SuccessorEntry};
use triton_attest::{Product, Report, Roots, Tcb, Vcek};
use triton_kbs_ipc::{Phase, Status};
use zeroize::Zeroizing;

use super::chain::{self, Approvers};
use super::stream::{self, Inbox};
use super::{Build, PAYLOAD_VERSION, Refused, Sealed, denied, deny, failed, hpke};
use crate::boot::NoChange;
use crate::front::Bucket;
use crate::keys::genesis_id;
use crate::ratls::spki_b64;
use crate::seal::{Identity, Role, State};
use crate::snp::ReportSource;
use crate::{Error, Result};

fn bad<T>(m: impl Into<String>) -> Result<T> {
    Err(Error::Handoff(m.into()))
}

/// An offer with the report that binds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offered {
    /// The canonical offer doc.
    pub offer: Vec<u8>,
    /// The receiver's report with `REPORT_DATA` = the offer hash, and its VCEK.
    pub report: Vec<u8>,
    pub vcek: Vec<u8>,
}

/// The receiver of one disk. Its HPKE key is in the seal of the disk, so it is the same
/// receiver after a reboot.
pub struct Station {
    build: Build,
    identity: Identity,
    product: Product,
    chip_id: [u8; 64],
    key: SecretKey,
    sealed: Arc<dyn Sealed>,
    reports: Arc<dyn ReportSource>,
    roots: Roots,
    offers: Mutex<Bucket>,
    /// Held for the length of one call.
    inbox: Mutex<Inbox>,
    accepted: AtomicBool,
    /// A write failed and the sealed content is unknown. This boot accepts nothing more.
    unknown: AtomicBool,
    /// The series label that the host passed, if any. It is a guard only.
    series: Option<String>,
}

impl Station {
    /// Reads this VM's identity, product and chip from a fresh report. `key` is the HPKE key in
    /// the seal of the disk, and `series` the label that the host passed.
    pub fn start(
        build: Build,
        key: SecretKey,
        sealed: Arc<dyn Sealed>,
        reports: Arc<dyn ReportSource>,
        roots: Roots,
        series: Option<String>,
    ) -> Result<Self> {
        let evidence = super::own_report(reports.as_ref(), &[0; 64], &roots)?;
        let report = Report::from_bytes(&evidence.report)?;
        Ok(Self {
            build,
            identity: Identity::from_report(&evidence.report)?,
            product: Vcek::from_der(&evidence.vcek)?.chain_to(&roots)?,
            chip_id: *report.chip_id(),
            key,
            inbox: Mutex::new(Inbox::open(sealed.dir())?),
            sealed,
            reports,
            roots,
            offers: Mutex::new(Bucket::new(4, 1, Instant::now())),
            accepted: AtomicBool::new(false),
            unknown: AtomicBool::new(false),
            series,
        })
    }

    /// Whether this disk holds the identity now. The VM then starts again and serves it.
    pub fn accepted(&self) -> bool {
        self.accepted.load(Ordering::SeqCst)
    }

    fn inbox(&self) -> std::result::Result<std::sync::MutexGuard<'_, Inbox>, Refused> {
        if self.accepted() {
            return denied("this disk holds the identity");
        }
        if self.unknown.load(Ordering::SeqCst) {
            return Err(failed("a write failed; this VM must start again"));
        }
        self.inbox.try_lock().map_err(|_| Refused::Busy)
    }

    /// The data that arrived, and the free bytes of the disk.
    pub fn status(&self) -> std::result::Result<Status, Refused> {
        let (snapshot, pieces) = self.inbox()?.position();
        let dir = self.sealed.dir();
        Ok(Status {
            phase: Phase::Receiving,
            snapshot,
            pieces,
            bytes: free_bytes(dir).map_err(failed)?,
            record: Vec::new(),
            series: self.series.clone().unwrap_or_default(),
        })
    }

    /// Takes one piece of the sender's data. Nothing is trusted before the grant.
    pub fn take(
        &self,
        snapshot: &[u8; 16],
        index: u64,
        piece: &[u8],
    ) -> std::result::Result<(), Refused> {
        self.inbox()?.take(snapshot, index, piece).map_err(deny)
    }

    /// An offer for the identity `genesis_id` and the sender's `nonce`, over the data that
    /// arrived. The host names both. Neither is trusted: the grant check covers them.
    pub fn offer(
        &self,
        genesis_id: &[u8; 16],
        nonce: &[u8; 32],
        now: Instant,
    ) -> std::result::Result<Offered, Refused> {
        let inbox = self.inbox()?;
        self.check_own_tcb()?;
        if !self.offers.lock().map_err(failed)?.take(now) {
            return Err(Refused::Busy);
        }
        let offer = Offer {
            data: inbox.hold().map_err(failed)?,
            genesis_id: hex::encode(genesis_id),
            handoff_authority: hex::encode(self.build.descriptor.hash().map_err(failed)?),
            hpke_pub: spki_b64(&self.key).map_err(failed)?,
            nonce: hex::encode(nonce),
            release: self.build.release.clone(),
            v: triton_attest::handoff::VERSION,
        };
        let evidence = super::own_report(
            self.reports.as_ref(),
            &offer.report_data().map_err(failed)?,
            &self.roots,
        )
        .map_err(failed)?;
        Ok(Offered {
            offer: offer.canonical_json().map_err(failed)?,
            report: evidence.report,
            vcek: evidence.vcek,
        })
    }

    /// The next boot opens the seal only at or above the seal floor of this build.
    fn check_own_tcb(&self) -> std::result::Result<(), Refused> {
        let floor = self.build.floor(self.product, self.identity.cpu)?;
        let own =
            Tcb::from_raw(self.identity.committed_tcb, self.identity.turin).map_err(failed)?;
        if !own.meets(&floor) {
            return denied(format!(
                "the committed TCB {own} of this VM is below the seal floor {floor} of this build"
            ));
        }
        Ok(())
    }

    /// Checks a grant, opens the data on this disk and seals the disk as the holder. The seal
    /// comes last: a VM that stops earlier is the same receiver and accepts the grant again.
    pub fn accept(&self, request: &triton_kbs_ipc::Accept) -> std::result::Result<(), Refused> {
        let inbox = self.inbox()?;
        self.check_own_tcb()?;
        let (record, report) = self.check_sender(request)?;
        if record.data != inbox.digest() {
            return denied("the grant is for other data than this VM holds");
        }
        let named = self.check_route(&record, &report, &request.entry)?;
        let (state, data_key) = self.open(&record, &request.sealed).map_err(deny)?;
        if named.is_some_and(|id| id != genesis_id(&state.tmk)) {
            return denied("the entry names another identity");
        }
        let own = ReleaseTag::parse(&self.build.release).map_err(failed)?;
        let lowest = ReleaseTag::parse(&state.min_release).map_err(deny)?;
        if own.precedence(&lowest) == std::cmp::Ordering::Less {
            return denied("this build is below the lowest release of the identity");
        }

        let dir = self.sealed.dir();
        inbox.unpack(&data_key).map_err(deny)?;
        // The record names the keys of the received TMK, and the grant names this record.
        let genesis = crate::boot::load_genesis_record(dir, &state.tmk).map_err(deny)?;
        let genesis_hash = genesis.hash().map_err(deny)?;
        if record.genesis != hex::encode(genesis_hash) {
            return denied("the record names another genesis");
        }
        crate::boot::check_series(&genesis.doc, self.series.as_deref()).map_err(deny)?;
        let accept = super::own_report(
            self.reports.as_ref(),
            &record.accept_report_data().map_err(failed)?,
            &self.roots,
        )
        .map_err(failed)?;
        let mut links = chain::read_chain(dir, &genesis_hash).map_err(deny)?;
        links.records.push(Link {
            accept_report: accept.report,
            accept_vcek: accept.vcek,
            approval: request.approval.clone(),
            entry: request.entry.clone(),
            record: request.record.clone(),
            report: request.report.clone(),
            vcek: request.vcek.clone(),
        });
        let approvers = Approvers::of(&genesis.doc, &self.build);
        let links = chain::check_chain(&links, &genesis_hash, &state, &self.roots, &approvers)
            .map_err(deny)?;
        chain::store_chain(dir, &links).map_err(failed)?;
        let sealed = self.sealed.change(&mut |contents| match &contents.role {
            Role::Receiving(key) if *key == self.key => Ok(Role::Holding(state.clone())),
            _ => bad("the disk does not wait for this handoff"),
        });
        match sealed {
            Ok(_) => {}
            Err(NoChange::Refused(e)) => return Err(failed(e)),
            Err(NoChange::Unknown(e)) => {
                self.unknown.store(true, Ordering::SeqCst);
                return Err(failed(e));
            }
        }
        self.accepted.store(true, Ordering::SeqCst);
        // The next boot removes the stream when this fails.
        let _ = stream::clear(dir);
        Ok(())
    }

    /// Checks the sender's report and that the record names this receiver.
    fn check_sender(
        &self,
        request: &triton_kbs_ipc::Accept,
    ) -> std::result::Result<(Record, Report), Refused> {
        let record = Record::from_canonical_json(&request.record).map_err(deny)?;
        let data = record.grant_report_data().map_err(deny)?;
        let report = super::checked_report(&request.report, &request.vcek, &data, &self.roots)
            .map_err(deny)?;
        if *report.measurement() != self.identity.measurement
            && !self.build.predecessors.contains(report.measurement())
        {
            return denied("the sender's MEASUREMENT is no predecessor of this build");
        }
        let product = Vcek::from_der(&request.vcek)
            .and_then(|vcek| vcek.chain_to(&self.roots))
            .map_err(deny)?;
        let floor = self.build.floor(product, report.cpu())?;
        if !report.reported_tcb().map_err(deny)?.meets(&floor)
            || !report.committed_tcb().map_err(deny)?.meets(&floor)
        {
            return denied("the sender's TCB is below the minimum");
        }
        if record.from.measurement != hex::encode(report.measurement())
            || record.from.chip_id != hex::encode(report.chip_id())
        {
            return denied("the record names another sender than the report");
        }
        let authority = self.build.descriptor.hash().map_err(failed)?;
        if record.to.hpke_pub != spki_b64(&self.key).map_err(failed)?
            || record.to.measurement != hex::encode(self.identity.measurement)
            || record.to.chip_id != hex::encode(self.chip_id)
            || record.to.release != self.build.release
            || record.to.handoff_authority != hex::encode(authority)
        {
            return denied("the record names another receiver");
        }
        if record.generation > MAX_RECORDS as u64 {
            return denied("the record is past the last generation of a chain");
        }
        Ok((record, report))
    }

    /// Opens the payload of a checked grant: the state and the key of the data.
    fn open(&self, record: &Record, sealed: &[u8]) -> Result<(State, Zeroizing<[u8; 32]>)> {
        let record_hash = record.hash()?;
        let info = [SEAL_INFO, &record_hash].concat();
        let payload = hpke::open(&self.key, &info, &record_hash, sealed)?;
        let Some((&PAYLOAD_VERSION, rest)) = payload.split_first() else {
            return bad("unknown payload version");
        };
        let Some((data_key, state)) = rest.split_first_chunk::<32>() else {
            return bad("the payload is too short");
        };
        let state = State::decode(state)?;
        if state.generation != record.generation
            || state.grants != record.grants
            || state.chain_head != record_hash
            || state.ca_epoch != record.ca_epoch
        {
            return bad("the payload and the record differ");
        }
        Ok((state, Zeroizing::new(*data_key)))
    }

    /// The entry rule. Without an entry the sender runs this build. With one, the entry names
    /// this build. [`chain::check_chain`] checks its approval. Returns the identity it names.
    fn check_route(
        &self,
        record: &Record,
        sender: &Report,
        entry: &[u8],
    ) -> std::result::Result<Option<String>, Refused> {
        if record.entry.is_empty() {
            if !entry.is_empty() {
                return denied("a record without an entry came with one");
            }
            if record.from.release != self.build.release
                || *sender.measurement() != self.identity.measurement
            {
                return denied("a sender of another build needs a successor entry");
            }
            return Ok(None);
        }
        if entry.is_empty() {
            return denied("the record names a successor entry, and none came with it");
        }
        let entry = SuccessorEntry::from_canonical_json(entry).map_err(deny)?;
        if hex::encode(entry.hash().map_err(deny)?) != record.entry {
            return denied("the record names another entry");
        }
        if entry.release.as_str() != self.build.release {
            return denied("the entry names another release than this build");
        }
        if entry.measurement != self.identity.measurement {
            return denied("the entry does not name this build");
        }
        Ok(Some(entry.genesis_id))
    }
}

/// The free bytes of the filesystem of `dir`. Few free inodes lower the number.
#[cfg(target_os = "linux")]
fn free_bytes(dir: &std::path::Path) -> Result<u64> {
    let stat =
        rustix::fs::statvfs(dir).map_err(|e| Error::Io(dir.display().to_string(), e.into()))?;
    let inodes = stat.f_favail.saturating_mul(super::stream::PER_INODE);
    Ok(stat.f_bavail.saturating_mul(stat.f_frsize).min(inodes))
}

#[cfg(not(target_os = "linux"))]
fn free_bytes(_: &std::path::Path) -> Result<u64> {
    Ok(0)
}

/// How long the VM stays up after an acceptance, so the answer reaches the driver.
#[cfg(target_os = "linux")]
const AFTER_ACCEPT: std::time::Duration = std::time::Duration::from_secs(3);

/// Runs the VM of a receiver: the front alone, with the handoff listener, until the disk holds
/// the identity. Returns the reason to power off.
#[cfg(target_os = "linux")]
pub fn serve(
    runtime: &tokio::runtime::Runtime,
    services: Vec<crate::supervise::Service>,
    station: Station,
    names: &crate::ratls::ServerNames,
) -> Error {
    let station = Arc::new(station);
    let started = || -> Result<Vec<crate::supervise::Service>> {
        let reception = crate::front::Reception {
            station: station.clone(),
            tls: crate::ratls::Unattested::new(names)?,
        };
        let handoff = crate::config::HANDOFF_LISTEN;
        let link = Arc::new(crate::front::Link::receiver(handoff, Arc::new(reception))?);
        // A receiver holds nothing for Trustee or the writer to serve.
        let front = services.into_iter().filter(|s| s.is_front()).collect();
        let services = crate::supervise::link_front(front, link)?;
        crate::sandbox::enter_thread().map_err(|e| Error::Io("seccomp".into(), e))?;
        console!("triton-kbs-keyd: receive mode: no identity; waiting for a handoff");
        Ok(services)
    };
    let services = match started() {
        Ok(services) => services,
        Err(e) => return e,
    };
    let switch = crate::supervise::Switch::new(&services, false);
    runtime.block_on(async {
        let accepted = async {
            while !station.accepted() {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            tokio::time::sleep(AFTER_ACCEPT).await;
        };
        tokio::select! {
            failed = crate::supervise::run_all(services, switch) => failed,
            () = accepted => Error::Shutdown("the accepted handoff"),
        }
    })
}
