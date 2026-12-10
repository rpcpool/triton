//! INSECURE TEST BUILD only (feature `insecure-test-boot`): a fake PSP and test-signed reports
//! replace /dev/sev-guest. CI runs genesis, writes the genesis record, reopens and reseals the
//! disk, starts Trustee and probes the TLS listener. The release image never enables the feature.

use std::fs;
use std::io::Write as _;
use std::sync::Arc;

use hkdf::Hkdf;
use sha2::Sha256;
use triton_attest::{GenesisRecord, testing};
use zeroize::Zeroizing;

use crate::boot::{self, Header, Origin};
use crate::disk::Storage;
use crate::endorse::{self, Endorsed};
use crate::seal::{Identity, State};
use crate::snp::{DerivedKeySource, Evidence, KeyRequest, ReportSource};
use crate::{Error, Result, trustee};

mod confined;
mod handoff;
mod probe;

pub use confined::child_probe;

const _: () = assert!(
    option_env!("TRITON_KBS_RELEASE").is_none(),
    "a release build must not enable insecure-test-boot"
);

/// Printed at every test boot. A release init must not contain it.
pub const MARKER: &str = "INSECURE TEST BUILD";
const COUNT_FILE: &str = "test-boot-count";
/// The release tag of every test boot.
pub const RELEASE: &str = "kbs-v0.0.0-test";

/// Test-signed reports from the fake AMD chain in `triton_attest::testing`.
pub(crate) struct TestReports;

impl ReportSource for TestReports {
    fn report(&self, report_data: &[u8; 64]) -> Result<Evidence> {
        let fields = testing::ReportFields {
            report_data: *report_data,
            ..testing::ReportFields::default()
        };
        Ok(Evidence {
            report: testing::signed_report(&fields),
            vcek: testing::VCEK_DER.to_vec(),
        })
    }
}

/// Test-signed reports from a host with an empty certificate table.
struct NoTableReports;

impl ReportSource for NoTableReports {
    fn report(&self, report_data: &[u8; 64]) -> Result<Evidence> {
        let mut evidence = TestReports.report(report_data)?;
        evidence.vcek.clear();
        Ok(evidence)
    }
}

/// The release VCEK path with the test chain: a fw_cfg certificate table when the host passes
/// one, otherwise the test VCEK as a host certificate table would carry it.
fn endorsed() -> Result<Arc<Endorsed>> {
    let roots = testing::roots();
    let reports = match endorse::read_fw_cfg(endorse::FW_CFG_CERTS)? {
        Some(raw) => Endorsed::new(Arc::new(NoTableReports), &roots, &move || {
            Ok(Some(raw.clone()))
        })?,
        None => Endorsed::new(Arc::new(TestReports), &roots, &|| Ok(None))?,
    };
    eprintln!(
        "triton-kbs-keyd: test: VCEK from {}: {} chip {} tcb {}",
        reports.source,
        reports.product(),
        hex::encode(reports.vcek().hw_id()),
        reports.vcek().tcb()
    );
    Ok(Arc::new(reports))
}

struct FixedPsp;

impl DerivedKeySource for FixedPsp {
    fn derived_key(&self, req: &KeyRequest) -> Result<Zeroizing<[u8; 32]>> {
        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(MARKER.as_bytes()), &[0; 32])
            .expand(&req.tcb_version, key.as_mut())
            .map_err(|_| Error::Firmware("fixed PSP".into()))?;
        Ok(key)
    }
}

/// Runs genesis on a blank header or reopens the disk, counts the boot, starts the service and
/// probes it, then returns the reason to power off.
pub fn run(
    runtime: &tokio::runtime::Runtime,
    disk: Arc<crate::disk::Dm>,
    services: Vec<crate::supervise::Service>,
) -> Error {
    // As in the release boot, the VCEK and guest list checks run before genesis touches the disk.
    let probed = endorsed().and_then(|reports| {
        let raw = endorse::read_fw_cfg_bounded(
            endorse::FW_CFG_GUEST_VCEKS,
            triton_attest::guestvceks::MAX_LEN,
        )?;
        let guests = trustee::guest_vceks(raw.as_deref(), &testing::roots())?;
        let (state, record) = boot_once(disk.as_ref())?;
        if services.is_empty() {
            return Ok(());
        }
        let verifier = Arc::new(crate::handoff::relverify::Spawned::new(
            runtime.handle().clone(),
        )?);
        // The test chain's TCB is below every release floor, so this sender has none.
        let build = crate::handoff::Build {
            floors: vec![(reports.product(), handoff::ZERO_TCB)],
            ..crate::handoff::Build::compiled(RELEASE)?
        };
        let sealed = Arc::new(crate::handoff::OnDisk {
            disk: disk.clone(),
            psp: Arc::new(FixedPsp),
            me: IDENTITY,
            min_tcb: handoff::ZERO_TCB,
        });
        let (sender, chain) = crate::handoff::Sender::start(
            build,
            &state,
            &record,
            sealed,
            reports.clone(),
            testing::roots(),
            verifier.clone(),
        )?;
        probe::serve_and_probe(
            runtime,
            probe::Instance {
                state_dir: disk.state_dir(),
                state: &state,
                record: &record,
            },
            reports,
            &guests,
            services,
            probe::Handoff {
                sender,
                chain,
                verifier,
            },
        )
    });
    match probed {
        Ok(()) => Error::Shutdown("the test boot"),
        Err(e) => e,
    }
}

/// The identity that every test boot seals to.
const IDENTITY: Identity = Identity {
    policy: 0x30000,
    measurement: [0; 48],
    committed_tcb: [0; 8],
    turin: false,
};

fn boot_once(disk: &dyn Storage) -> Result<(State, GenesisRecord)> {
    eprintln!("triton-kbs-keyd: {MARKER}: fixed fake PSP, not for release");
    let me = IDENTITY;
    let min = handoff::ZERO_TCB;
    // The same header rules as the release boot: only a blank header runs genesis.
    let header = boot::read_header(disk)?;
    let booted = boot::start(disk, &header, &FixedPsp, &me, RELEASE, &min)?;
    let state = match header {
        Header::Blank => {
            eprintln!("triton-kbs-keyd: test: genesis formatted the data disk");
            booted.state
        }
        Header::Sealed(_) => {
            eprintln!(
                "triton-kbs-keyd: test: unsealed TMK and opened the data disk ({:?})",
                booted.origin
            );
            // Every test boot reseals, so CI exercises the slot alternation.
            let (slot, generation) = boot::commit(
                disk,
                &FixedPsp,
                &me,
                &booted.state,
                booted.slot,
                booted.generation,
            )?;
            eprintln!("triton-kbs-keyd: test: resealed into slot {slot} generation {generation}");
            booted.state
        }
    };
    let dir = disk.state_dir();
    if booted.origin == Origin::Genesis {
        boot::write_genesis_record(dir, &state.tmk, RELEASE, &TestReports, &testing::roots())?;
        eprintln!("triton-kbs-keyd: test: wrote the genesis record");
    }
    let record = boot::load_genesis_record(dir, &state.tmk)?;
    boot::check_authority(&record.doc, state.generation)?;
    eprintln!("triton-kbs-keyd: genesis {}", hex::encode(record.hash()?));
    let path = disk.state_dir().join(COUNT_FILE);
    let io = |e| Error::Io(path.display().to_string(), e);
    let count: u32 = match fs::read_to_string(&path) {
        Ok(text) => text
            .trim()
            .parse()
            .map_err(|_| Error::Disk("bad test boot count".into()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(io(e)),
    };
    let count = count.saturating_add(1);
    let mut file = fs::File::create(&path).map_err(io)?;
    writeln!(file, "{count}").map_err(io)?;
    file.sync_all().map_err(io)?;
    eprintln!("triton-kbs-keyd: test: boot count {count}");
    Ok((state, record))
}
