//! The handoff receiver: a VM whose disk waits for an identity. It collects the encrypted data of
//! a sender, makes an offer that names this data, and checks the sender's grant. It then opens
//! the data on its own disk and seals the disk as the holder of the identity.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use triton_kbs_sandbox::console;

use p384::SecretKey;
use p384::elliptic_curve::sec1::ToSec1Point as _;
use triton_attest::handoff::{SEAL_INFO, grant_report_data, offer_report_data};
use triton_attest::trust::Release;
use triton_kbs_ipc::{Document, Granted, Offer, Phase, Status};
use zeroize::Zeroizing;

use super::stream::{self, Inbox};
use super::{Answer, Refused, Rules, Sealed, bad, denied, deny, failed, hpke};
use crate::seal::{Identity, Role, Tmk};
use crate::snp::ReportSource;
use crate::{Error, Result};

/// The receiver of one disk. Its HPKE key is in the seal of the disk, so it is the same
/// receiver after a reboot.
pub struct Station {
    rules: Rules,
    me: Release,
    key: SecretKey,
    sealed: Arc<dyn Sealed>,
    reports: Arc<dyn ReportSource>,
    /// Held for the length of one call.
    inbox: Mutex<Inbox>,
    accepted: AtomicBool,
    /// A write failed and the sealed content is unknown. This boot accepts nothing more.
    unknown: AtomicBool,
}

impl Station {
    /// `key` is the HPKE key in the seal of the disk.
    pub fn start(
        rules: Rules,
        key: SecretKey,
        sealed: Arc<dyn Sealed>,
        reports: Arc<dyn ReportSource>,
    ) -> Result<Self> {
        Ok(Self {
            me: Identity::from_report(&reports.report(&[0; 64])?.report)?.build(),
            rules,
            key,
            inbox: Mutex::new(Inbox::open(sealed.dir())?),
            sealed,
            reports,
            accepted: AtomicBool::new(false),
            unknown: AtomicBool::new(false),
        })
    }

    /// Whether this disk holds the identity now. The VM then starts again and serves it.
    pub fn accepted(&self) -> bool {
        self.accepted.load(Ordering::SeqCst)
    }

    fn inbox(&self) -> Answer<MutexGuard<'_, Inbox>> {
        if self.accepted() {
            return denied("this disk holds the identity");
        }
        if self.unknown.load(Ordering::SeqCst) {
            return Err(failed("a write failed; this VM must start again"));
        }
        self.inbox.try_lock().map_err(|_| Refused::Busy)
    }

    /// The data that arrived, and the free bytes of the disk.
    pub fn status(&self) -> Answer<Status> {
        let (snapshot, pieces) = self.inbox()?.position();
        let dir = self.sealed.dir();
        Ok(Status {
            phase: Phase::Receiving,
            snapshot,
            pieces,
            bytes: free_bytes(dir).map_err(failed)?,
        })
    }

    /// Takes one piece of the sender's data. Nothing is trusted before the grant.
    pub fn take(&self, snapshot: &[u8; 16], index: u64, piece: &[u8]) -> Answer<()> {
        self.inbox()?.take(snapshot, index, piece).map_err(deny)
    }

    /// An offer over the data that arrived and the key of this disk.
    pub fn offer(&self) -> Answer<Offer> {
        let data = self.inbox()?.hold().map_err(failed)?;
        let point = self.key.public_key().to_sec1_point(false);
        let key: [u8; 97] = point.as_bytes().try_into().map_err(failed)?;
        let evidence = self
            .rules
            .own(self.reports.as_ref(), &offer_report_data(&data, &key))
            .map_err(failed)?;
        Ok(Offer {
            data,
            key,
            report: evidence.report,
            vcek: evidence.vcek,
        })
    }

    /// Checks the sender, opens the data on this disk and seals the disk as the holder. The seal
    /// comes last: a VM that stops earlier is the same receiver and accepts the grant again.
    pub fn accept(&self, granted: &Granted, document: &Document) -> Answer<()> {
        let inbox = self.inbox()?;
        let bound = grant_report_data(&granted.sealed);
        let from = self
            .rules
            .check(&granted.report, &granted.vcek, &bound)
            .map_err(deny)?;
        let dir = self.sealed.dir();
        let verified_seq = self
            .rules
            .allow(&from, &self.me, document, dir)
            .map_err(deny)?;
        let (data_key, tmk, sender_seq) =
            self.open(&inbox.digest(), &granted.sealed).map_err(deny)?;

        inbox.unpack(&data_key).map_err(deny)?;
        // The stream does not hold the sequence number. The grant carries the sender's one.
        if let Some(seq) = [sender_seq, verified_seq].into_iter().flatten().max() {
            super::save_trust_seq(dir, seq).map_err(deny)?;
        }
        crate::boot::load_genesis(dir, &tmk).map_err(deny)?;
        super::seal_role(
            self.sealed.as_ref(),
            &self.unknown,
            &mut |role| match role {
                Role::Receiving(key) if *key == self.key => Ok(Role::Holding(tmk.clone())),
                _ => bad("the disk does not wait for this handoff"),
            },
        )?;
        self.accepted.store(true, Ordering::SeqCst);
        // The next boot removes the stream when this fails.
        let _ = stream::clear(dir);
        Ok(())
    }

    /// Opens the payload of a grant for the data with this digest: the key of the data, TMK and
    /// the `seq` of the sender, if it has one.
    fn open(&self, data: &[u8; 48], sealed: &[u8]) -> Result<(Tmk, Tmk, Option<u64>)> {
        let info = [SEAL_INFO, data].concat();
        let payload = hpke::open(&self.key, &info, &[], sealed)?;
        let other = "the payload has another form";
        let Some((data_key, rest)) = payload.split_first_chunk::<32>() else {
            return bad(other);
        };
        let Some((tmk, rest)) = rest.split_first_chunk::<32>() else {
            return bad(other);
        };
        let seq = match (rest, rest.first_chunk::<8>()) {
            ([], _) => None,
            ([_, _, _, _, _, _, _, _], Some(seq)) => Some(u64::from_le_bytes(*seq)),
            _ => return bad(other),
        };
        Ok((Zeroizing::new(*data_key), Zeroizing::new(*tmk), seq))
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
