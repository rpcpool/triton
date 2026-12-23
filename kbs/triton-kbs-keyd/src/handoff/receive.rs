//! The handoff receiver. A VM in receive mode holds no identity: it makes an offer for a
//! sender's nonce, checks the sender's grant, opens the state and seals it to its own chip and
//! build as a transfer seal. A later boot on the data disk adopts that seal ([`super::adopt`]).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use triton_kbs_sandbox::console;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::SecretKey;
use p384::pkcs8::EncodePublicKey as _;
use triton_attest::handoff::chain::MAX_RECORDS;
use triton_attest::handoff::{Offer, Record, ReleaseTag, SEAL_INFO, SuccessorEntry};
use triton_attest::{GenesisRecord, Product, Report, Roots, Tcb, Vcek};

use super::{Build, Granted, PAYLOAD_VERSION, Refused, denied, deny, failed, hpke};
use crate::front::Bucket;
use crate::keys::{DerivedKeys, genesis_id};
use crate::ratls::{random_key, spki_b64};
use crate::seal::{self, Identity, State};
use crate::snp::{DerivedKeySource, ReportSource};
use crate::{Error, Result};

/// The slot generation of a transfer seal. A header slot never holds it.
pub const TRANSFER_GENERATION: u64 = 0;

/// What the receiver is and what it accepts as its sender.
#[derive(Debug, Clone)]
pub struct Expect {
    /// The receiver's own MEASUREMENT and chip, as its report shows them.
    pub measurement: [u8; 48],
    pub chip_id: [u8; 64],
    /// The MEASUREMENTs of the builds that may send: the receiver's own and its predecessors.
    pub senders: Vec<[u8; 48]>,
    pub min_tcb: Tcb,
}

/// A receiver that waits for one grant.
pub struct Receiver {
    key: SecretKey,
    offer: Offer,
}

fn bad<T>(m: impl Into<String>) -> Result<T> {
    Err(Error::Handoff(m.into()))
}

impl Receiver {
    /// Makes the HPKE key and the offer for the sender's `nonce`.
    pub fn new(
        genesis_id: &str,
        nonce: &[u8; 32],
        release: &str,
        authority: &[u8; 64],
    ) -> Result<Self> {
        Self::with_key(random_key()?, genesis_id, nonce, release, authority)
    }

    /// The offer of a receiver that already holds its HPKE key.
    pub fn with_key(
        key: SecretKey,
        genesis_id: &str,
        nonce: &[u8; 32],
        release: &str,
        authority: &[u8; 64],
    ) -> Result<Self> {
        let offer = Offer {
            genesis_id: genesis_id.to_owned(),
            handoff_authority: hex::encode(authority),
            hpke_pub: spki_b64(&key)?,
            nonce: hex::encode(nonce),
            release: release.to_owned(),
            v: triton_attest::handoff::VERSION,
        };
        offer.validate()?;
        Ok(Self { key, offer })
    }

    pub fn offer(&self) -> &Offer {
        &self.offer
    }

    /// Checks the sender's grant and opens the state. `genesis` is the record that the
    /// receiver's operator pinned.
    pub fn accept(
        &self,
        expect: &Expect,
        granted: &Granted,
        genesis: &GenesisRecord,
        roots: &Roots,
    ) -> Result<State> {
        let record = self.check_sender(expect, granted, roots)?.0;
        self.open(&record, granted, genesis)
    }

    /// Checks the sender's report and the record. Returns the record, the report and the
    /// sender's product.
    pub fn check_sender(
        &self,
        expect: &Expect,
        granted: &Granted,
        roots: &Roots,
    ) -> Result<(Record, Report, Product)> {
        let record = Record::from_canonical_json(&granted.record)?;
        // The sender's report: a genuine chip, a known build, and this exact record.
        let report = Report::from_bytes(&granted.report)?;
        let vcek = Vcek::from_der(&granted.vcek)?;
        let product = vcek.chain_to(roots)?;
        report.verify_signature(&vcek)?;
        report.check_matches_vcek(&vcek, product)?;
        report.policy().check_confidential()?;
        if report.vmpl() != 0 || report.host_data() != &[0; 32] {
            return bad("the sender's report is not a VMPL 0 report with zero HOST_DATA");
        }
        if report.report_data() != &record.grant_report_data()? {
            return bad("the sender's report does not bind the record");
        }
        if !expect.senders.contains(report.measurement()) {
            return bad("the sender's MEASUREMENT is no predecessor of this build");
        }
        if !report.reported_tcb()?.meets(&expect.min_tcb)
            || !report.committed_tcb()?.meets(&expect.min_tcb)
        {
            return bad("the sender's TCB is below the minimum");
        }
        if record.from.measurement != hex::encode(report.measurement())
            || record.from.chip_id != hex::encode(report.chip_id())
        {
            return bad("the record names another sender than the report");
        }
        // The record names this receiver and its offer.
        if record.to.hpke_pub != self.offer.hpke_pub
            || record.to.measurement != hex::encode(expect.measurement)
            || record.to.chip_id != hex::encode(expect.chip_id)
            || record.to.release != self.offer.release
            || record.to.handoff_authority != self.offer.handoff_authority
        {
            return bad("the record names another receiver");
        }
        Ok((record, report, product))
    }

    /// Opens the payload of a checked grant. `genesis` is the genesis record of the identity:
    /// the received key must be its key.
    pub fn open(
        &self,
        record: &Record,
        granted: &Granted,
        genesis: &GenesisRecord,
    ) -> Result<State> {
        let genesis_hash = genesis.hash()?;
        if record.genesis != hex::encode(genesis_hash) {
            return bad("the record names another genesis");
        }
        let record_hash = record.hash()?;
        let info = [SEAL_INFO, &record_hash].concat();
        let payload = hpke::open(&self.key, &info, &record_hash, &granted.sealed)?;
        let Some((&PAYLOAD_VERSION, state)) = payload.split_first() else {
            return bad("unknown payload version");
        };
        let state = State::decode(state)?;
        if state.generation != record.generation
            || state.grants != record.grants
            || state.chain_head != record_hash
            || state.ca_epoch != record.ca_epoch
        {
            return bad("the payload and the record differ");
        }
        // The keys of the received TMK are the keys of the pinned genesis.
        let keys = DerivedKeys::derive(&state.tmk, 0);
        if genesis_id(&state.tmk) != genesis.doc.genesis_id
            || genesis.doc.genesis_id != self.offer.genesis_id
            || spki_b64(&keys.ca)? != genesis.doc.ca_pub
            || spki_b64(&keys.token)? != genesis.doc.token_pub
            || spki_b64(&keys.registry)? != genesis.doc.reg_pub
        {
            return bad("the received key is not the key of the pinned genesis");
        }
        Ok(state)
    }

    /// The DER SubjectPublicKeyInfo of the HPKE key, as the offer carries it.
    pub fn public_der(&self) -> Result<Vec<u8>> {
        let der = self
            .key
            .public_key()
            .to_public_key_der()
            .map_err(|e| Error::Handoff(e.to_string()))?;
        debug_assert_eq!(URL_SAFE_NO_PAD.encode(der.as_bytes()), self.offer.hpke_pub);
        Ok(der.as_bytes().to_vec())
    }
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

/// An accepted grant: the state under the transfer seal, and the acceptance report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// The state sealed to this chip and build at [`TRANSFER_GENERATION`].
    pub seal: Vec<u8>,
    /// The receiver's report with `REPORT_DATA` = the accept hash of the record, and its VCEK.
    pub report: Vec<u8>,
    pub vcek: Vec<u8>,
}

/// The receiver of one boot in receive mode. It has one HPKE key and accepts one grant.
pub struct Station {
    build: Build,
    identity: Identity,
    product: Product,
    chip_id: [u8; 64],
    key: SecretKey,
    psp: Arc<dyn DerivedKeySource + Send + Sync>,
    reports: Arc<dyn ReportSource>,
    roots: Roots,
    offers: Mutex<Bucket>,
    accepting: Mutex<()>,
    accepted: AtomicBool,
    /// The series label that the host passed, if any. See [`Station::for_series`].
    series: Option<String>,
}

impl Station {
    /// Reads this VM's identity, product and chip from a fresh report and makes the HPKE key.
    pub fn start(
        build: Build,
        psp: Arc<dyn DerivedKeySource + Send + Sync>,
        reports: Arc<dyn ReportSource>,
        roots: Roots,
    ) -> Result<Self> {
        let evidence = reports.report(&[0; 64])?;
        let report = Report::from_bytes(&evidence.report)?;
        let vcek = Vcek::from_der(&evidence.vcek)?;
        let product = vcek.chain_to(&roots)?;
        report.verify_signature(&vcek)?;
        report.check_matches_vcek(&vcek, product)?;
        Ok(Self {
            build,
            identity: Identity::from_report(&evidence.report)?,
            product,
            chip_id: *report.chip_id(),
            key: random_key()?,
            psp,
            reports,
            roots,
            offers: Mutex::new(Bucket::new(4, 1, Instant::now())),
            accepting: Mutex::new(()),
            accepted: AtomicBool::new(false),
            series: None,
        })
    }

    /// Makes the host's label a guard: this station refuses the genesis record of another
    /// series. Without a label it takes the series that the record names.
    pub fn for_series(mut self, label: Option<String>) -> Self {
        self.series = label;
        self
    }

    /// Whether this boot accepted a grant. The VM then powers off.
    pub fn accepted(&self) -> bool {
        self.accepted.load(Ordering::SeqCst)
    }

    fn receiver(&self, genesis_id: &str, nonce: &[u8; 32]) -> Result<Receiver> {
        let authority = self.build.descriptor.hash()?;
        Receiver::with_key(
            self.key.clone(),
            genesis_id,
            nonce,
            &self.build.release,
            &authority,
        )
    }

    /// The report for `report_data`, after the checks on this VM's own evidence.
    fn report(&self, report_data: &[u8; 64]) -> Result<crate::snp::Evidence> {
        let evidence = self.reports.report(report_data)?;
        let report = Report::from_bytes(&evidence.report)?;
        let vcek = Vcek::from_der(&evidence.vcek)?;
        vcek.chain_to(&self.roots)?;
        report.verify_signature(&vcek)?;
        if report.report_data() != report_data {
            return bad("the report does not bind its data");
        }
        Ok(evidence)
    }

    /// An offer for the identity `genesis_id` and the sender's `nonce`. The host names both.
    /// Neither is trusted: the grant check ties the received key to the genesis record.
    pub fn offer(
        &self,
        genesis_id: &[u8; 16],
        nonce: &[u8; 32],
        now: Instant,
    ) -> std::result::Result<Offered, Refused> {
        if self.accepted() {
            return denied("this boot accepted a grant");
        }
        self.check_own_tcb()?;
        if !self.offers.lock().map_err(failed)?.take(now) {
            return Err(Refused::Busy);
        }
        let receiver = self
            .receiver(&hex::encode(genesis_id), nonce)
            .map_err(failed)?;
        let offer = receiver.offer();
        let evidence = self
            .report(&offer.report_data().map_err(failed)?)
            .map_err(failed)?;
        Ok(Offered {
            offer: offer.canonical_json().map_err(failed)?,
            report: evidence.report,
            vcek: evidence.vcek,
        })
    }

    /// The next boot opens the transfer seal only at or above the seal floor of this build.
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

    /// Checks a grant, opens it and seals the state to this chip and build.
    pub fn accept(
        &self,
        request: &triton_kbs_ipc::Accept,
    ) -> std::result::Result<Accepted, Refused> {
        let Ok(_one) = self.accepting.try_lock() else {
            return Err(Refused::Busy);
        };
        if self.accepted() {
            return denied("this boot accepted a grant");
        }
        self.check_own_tcb()?;
        let genesis = GenesisRecord::from_json(&request.genesis).map_err(deny)?;
        crate::boot::check_series(&genesis.doc, self.series.as_deref()).map_err(deny)?;
        let receiver = self
            .receiver(&genesis.doc.genesis_id, &[0; 32])
            .map_err(failed)?;
        let sender_product = Vcek::from_der(&request.vcek)
            .and_then(|vcek| vcek.chain_to(&self.roots))
            .map_err(deny)?;
        // `check_sender` verifies the signature of this report before it uses the floor.
        let sender_cpu = Report::from_bytes(&request.report).map_err(deny)?.cpu();
        let mut senders = vec![self.identity.measurement];
        // A predecessor is listed per product, and the sender's VCEK names its product.
        let listed = self.build.predecessors.iter();
        senders.extend(
            listed
                .filter(|(p, _)| *p == sender_product)
                .map(|(_, m)| *m),
        );
        let expect = Expect {
            measurement: self.identity.measurement,
            chip_id: self.chip_id,
            senders,
            min_tcb: self.build.floor(sender_product, sender_cpu)?,
        };
        let granted = Granted {
            record: request.record.clone(),
            report: request.report.clone(),
            vcek: request.vcek.clone(),
            sealed: request.sealed.clone(),
        };
        let (record, report, _) = receiver
            .check_sender(&expect, &granted, &self.roots)
            .map_err(deny)?;
        if record.generation > MAX_RECORDS as u64 {
            return denied("the record is past the last generation of a chain");
        }
        self.check_route(&record, &report, sender_product, &request.entry, &genesis)?;
        let state = receiver.open(&record, &granted, &genesis).map_err(deny)?;
        let own = ReleaseTag::parse(&self.build.release).map_err(failed)?;
        let floor = ReleaseTag::parse(&state.min_release).map_err(deny)?;
        if own.precedence(&floor) == std::cmp::Ordering::Less {
            return denied("this build is below the lowest release of the identity");
        }
        // The seal exists before the acceptance report and before any answer.
        let seal = seal::seal(
            self.psp.as_ref(),
            &self.identity,
            &state,
            TRANSFER_GENERATION,
        )
        .map_err(failed)?;
        let evidence = self
            .report(&record.accept_report_data().map_err(failed)?)
            .map_err(failed)?;
        self.accepted.store(true, Ordering::SeqCst);
        Ok(Accepted {
            seal,
            report: evidence.report,
            vcek: evidence.vcek,
        })
    }

    /// The chip rule and the entry rule. Without an entry the sender runs this build on this
    /// chip or on a compiled chip. With one, the entry names this build and both chips.
    fn check_route(
        &self,
        record: &Record,
        sender: &Report,
        sender_product: Product,
        entry: &[u8],
        genesis: &GenesisRecord,
    ) -> std::result::Result<(), Refused> {
        let sender_chip = sender.chip_id();
        if record.entry.is_empty() {
            if !entry.is_empty() {
                return denied("a record without an entry came with one");
            }
            if record.from.release != self.build.release {
                return denied("a sender of another release needs a successor entry");
            }
            let compiled = self
                .build
                .chips
                .iter()
                .any(|(p, c)| *p == sender_product && c == sender_chip);
            if !compiled && *sender_chip != self.chip_id {
                return denied("the sender's chip is not in the chip list of this build");
            }
            return Ok(());
        }
        if entry.is_empty() {
            return denied("the record names a successor entry, and none came with it");
        }
        let entry = SuccessorEntry::from_canonical_json(entry).map_err(deny)?;
        if hex::encode(entry.hash().map_err(deny)?) != record.entry {
            return denied("the record names another entry");
        }
        if entry.genesis_id != genesis.doc.genesis_id {
            return denied("the entry names another identity");
        }
        if entry.release.as_str() != self.build.release {
            return denied("the entry names another release than this build");
        }
        let mine = entry
            .product(self.product)
            .filter(|p| p.measurement == self.identity.measurement)
            .ok_or_else(|| deny("the entry does not name this build"))?;
        if !mine.chips.contains(&self.chip_id) {
            return denied("the entry does not name this chip");
        }
        let theirs = entry
            .product(sender_product)
            .ok_or_else(|| deny("the entry does not name the sender's product"))?;
        if !theirs.chips.contains(sender_chip) {
            return denied("the entry does not name the sender's chip");
        }
        Ok(())
    }
}

/// How long the VM stays up after an acceptance, so the answer reaches the driver.
#[cfg(target_os = "linux")]
const AFTER_ACCEPT: std::time::Duration = std::time::Duration::from_secs(3);

/// Runs a VM in receive mode: the front alone, with the offer and accept routes, until one
/// grant is accepted. Returns the reason to power off.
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
        let served = crate::front::Served::Receive(Arc::new(reception));
        let link = Arc::new(crate::front::Link::bind_for(crate::config::LISTEN, served)?);
        // A receiver holds nothing for Trustee or the writer to serve.
        let front = services.into_iter().filter(|s| s.is_front()).collect();
        let services = crate::supervise::link_front(front, link)?;
        crate::sandbox::enter_thread().map_err(|e| Error::Io("seccomp".into(), e))?;
        console!(
            "triton-kbs-keyd: receive mode: no identity and no data disk; waiting for a grant"
        );
        Ok(services)
    };
    let services = match started() {
        Ok(services) => services,
        Err(e) => return e,
    };
    runtime.block_on(async {
        let accepted = async {
            while !station.accepted() {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            tokio::time::sleep(AFTER_ACCEPT).await;
        };
        tokio::select! {
            failed = crate::supervise::run_all(services) => failed,
            () = accepted => Error::Shutdown("the accepted handoff"),
        }
    })
}
