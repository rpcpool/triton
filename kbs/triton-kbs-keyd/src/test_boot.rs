//! INSECURE TEST BUILD only (feature `insecure-test-boot`): a fake PSP and test-signed reports
//! replace /dev/sev-guest. CI runs genesis, writes the genesis record, reopens and reseals the
//! disk, starts Trustee and probes the TLS listener. The release image never enables the feature.

use std::fs;
use std::io::Write as _;
use std::sync::Arc;
use triton_kbs_sandbox::console;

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
    console!(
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
    mode: boot::BootMode,
    series: Option<String>,
) -> Error {
    if mode == boot::BootMode::Receive {
        return receive(runtime, services, series);
    }
    // As in the release boot, the VCEK and guest list checks run before genesis touches the disk.
    let probed = endorsed().and_then(|reports| {
        let raw = endorse::read_fw_cfg_bounded(
            endorse::FW_CFG_GUEST_VCEKS,
            triton_attest::guestvceks::MAX_LEN,
        )?;
        let guests = trustee::guest_vceks(raw.as_deref(), &testing::roots())?;
        let adopt = crate::handoff::adopt::read()?;
        // As in the release boot, the seal identity is the build that the reports name.
        let me = boot::identity(reports.as_ref())?;
        let (state, record) = boot_once(disk.as_ref(), &me, adopt.as_ref(), series.as_deref())?;
        let chain_doc = crate::handoff::adopt::load_chain(
            disk.state_dir(),
            &record.hash()?,
            &state,
            adopt.as_ref().map(|a| &a.chain),
            &testing::roots(),
            &crate::handoff::adopt::Approvers::of(&record.doc)?,
        )?;
        console!(
            "triton-kbs-keyd: generation {} with {} grants",
            state.generation,
            state.grants
        );
        if services.is_empty() {
            return Ok(());
        }
        // The two-VM handoff test keeps an instance up until the runner ends it.
        let serve_only = endorse::read_fw_cfg_bounded(FW_CFG_TEST_MODE, 16)?
            .is_some_and(|raw| raw.strip_suffix(b"\n").unwrap_or(&raw) == b"serve");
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
            me: me.clone(),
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
                chain: &chain_doc,
                serve_only,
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

/// The test file that keeps an instance serving: `serve`.
const FW_CFG_TEST_MODE: &str = "/sys/firmware/qemu_fw_cfg/by_name/opt/one.triton/test-mode/raw";

/// Receive mode with the test chain and the fake PSP: the release receiver and its routes.
fn receive(
    runtime: &tokio::runtime::Runtime,
    services: Vec<crate::supervise::Service>,
    series: Option<String>,
) -> Error {
    console!("triton-kbs-keyd: {MARKER}: fixed fake PSP, not for release");
    let station = endorsed().and_then(|reports| {
        let build = crate::handoff::Build {
            floors: vec![(reports.product(), handoff::ZERO_TCB)],
            ..crate::handoff::Build::compiled(RELEASE)?
        };
        let station = crate::handoff::receive::Station::start(
            build,
            Arc::new(FixedPsp),
            reports,
            testing::roots(),
        )?
        .for_series(series);
        let locked = crate::confine::lock_devices(std::path::Path::new("/dev"))?;
        console!(
            "triton-kbs-keyd: locked {} device nodes for root alone",
            locked.len()
        );
        Ok((station, crate::config::receive_names()?))
    });
    match station {
        Ok((station, names)) => crate::handoff::receive::serve(runtime, services, station, &names),
        Err(e) => e,
    }
}

fn boot_once(
    disk: &dyn Storage,
    me: &Identity,
    adopt: Option<&crate::handoff::adopt::Adopt>,
    series: Option<&str>,
) -> Result<(State, GenesisRecord)> {
    console!("triton-kbs-keyd: {MARKER}: fixed fake PSP, not for release");
    let min = handoff::ZERO_TCB;
    // The same header rules as the release boot: only a blank header runs genesis.
    let header = boot::read_header(disk)?;
    let booted = match adopt {
        None => boot::start(disk, &header, &FixedPsp, me, RELEASE, &min, series)?,
        Some(adopt) => boot::start_adopting(
            disk,
            &header,
            &FixedPsp,
            me,
            RELEASE,
            &min,
            adopt,
            &testing::roots(),
            &triton_attest::authority::known()?,
            series,
        )?,
    };
    let state = match header {
        Header::Blank => {
            console!("triton-kbs-keyd: test: genesis formatted the data disk");
            booted.state
        }
        Header::Sealed(_) if booted.origin == Origin::Adopted => booted.state,
        Header::Sealed(_) => {
            console!(
                "triton-kbs-keyd: test: unsealed TMK and opened the data disk ({:?})",
                booted.origin
            );
            // Every test boot reseals, so CI exercises the slot alternation.
            let (slot, generation) = boot::commit(
                disk,
                &FixedPsp,
                me,
                &booted.state,
                booted.slot,
                booted.generation,
            )?;
            console!("triton-kbs-keyd: test: resealed into slot {slot} generation {generation}");
            booted.state
        }
    };
    let dir = disk.state_dir();
    if booted.origin == Origin::Genesis {
        let label = boot::pending_series(dir)?;
        let roots = testing::roots();
        boot::write_genesis_record(dir, &state.tmk, RELEASE, &label, &TestReports, &roots)?;
        console!("triton-kbs-keyd: test: wrote the genesis record");
    }
    let record = boot::load_genesis_record(dir, &state.tmk)?;
    boot::check_authority(&record.doc, state.generation)?;
    boot::check_series(&record.doc, series)?;
    console!("triton-kbs-keyd: genesis {}", hex::encode(record.hash()?));
    console!("triton-kbs-keyd: series {}", record.doc.series);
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
    console!("triton-kbs-keyd: test: boot count {count}");
    Ok((state, record))
}
