//! INSECURE TEST BUILD only (feature `insecure-test-boot`): a fake PSP and test-signed reports
//! replace /dev/sev-guest. CI runs genesis, writes the genesis record, reopens and reseals the
//! disk, starts Trustee and probes the TLS listener. The release image never enables the feature.

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use triton_kbs_sandbox::console;

use hkdf::Hkdf;
use sha2::Sha256;
use triton_attest::predecessors::Predecessors;
use triton_attest::{GenesisRecord, Product, testing};
use zeroize::Zeroizing;

use crate::boot::{self, Header};
use crate::disk::Storage;
use crate::endorse::{self, Endorsed};
use crate::seal::{Identity, Role, State};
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
/// The release tag of a test boot without a test build file.
pub const RELEASE: &str = "kbs-v0.0.0-test";

/// The build and the chip that this test VM shows in its reports. The host may pass another one,
/// so one image stands for two releases or two CPU generations.
pub(crate) struct TestBuild {
    pub release: String,
    pub product: Product,
    pub measurement: [u8; 48],
    pub predecessors: Vec<[u8; 48]>,
}

/// The test build file: `{"release","product","measurement"}` and `predecessors` in the form of
/// `measurements.json`.
const FW_CFG_TEST_BUILD: &str = "/sys/firmware/qemu_fw_cfg/by_name/opt/one.triton/test-build/raw";

impl TestBuild {
    fn parse(raw: &[u8]) -> Result<Self> {
        #[derive(serde::Deserialize)]
        struct File {
            release: String,
            product: String,
            measurement: String,
        }
        let bad = |e: String| Error::Config(format!("test build: {e}"));
        let file: File = serde_json::from_slice(raw).map_err(|e| bad(e.to_string()))?;
        let mut measurement = [0u8; 48];
        hex::decode_to_slice(&file.measurement, &mut measurement)
            .map_err(|e| bad(e.to_string()))?;
        Ok(Self {
            product: match file.product.as_str() {
                "milan" => Product::Milan,
                "turin" => Product::Turin,
                other => return Err(bad(format!("no test chain for {other}"))),
            },
            release: file.release,
            measurement,
            predecessors: Predecessors::listed(raw)?.measurements(),
        })
    }

    /// The handoff rules of this build. The test chains are below every release floor.
    fn rules(&self) -> Result<crate::handoff::Build> {
        Ok(crate::handoff::Build {
            floors: [Product::Milan, Product::Turin]
                .map(|p| (p, handoff::ZERO_TCB))
                .into(),
            predecessors: self.predecessors.clone(),
            ..crate::handoff::Build::compiled(&self.release)?
        })
    }
}

/// The build of this boot. It is the default one until [`run`] read the test build file.
pub(crate) fn build() -> &'static TestBuild {
    BUILD.get_or_init(|| TestBuild {
        release: RELEASE.into(),
        product: Product::Milan,
        measurement: testing::ReportFields::default().measurement,
        predecessors: Vec::new(),
    })
}

static BUILD: OnceLock<TestBuild> = OnceLock::new();

/// Both test chains: a peer may run on the other generation.
pub(crate) fn roots() -> triton_attest::Roots {
    testing::roots().and(testing::turin::roots())
}

/// Test-signed reports from the fake AMD chains in `triton_attest::testing`.
pub(crate) struct TestReports;

impl ReportSource for TestReports {
    fn report(&self, report_data: &[u8; 64]) -> Result<Evidence> {
        let build = build();
        let turin = build.product == Product::Turin;
        let fields = testing::ReportFields {
            report_data: *report_data,
            measurement: build.measurement,
            ..if turin {
                testing::turin::fields()
            } else {
                testing::ReportFields::default()
            }
        };
        Ok(if turin {
            Evidence {
                report: testing::turin::signed_report(&fields),
                vcek: testing::turin::VCEK_DER.to_vec(),
            }
        } else {
            Evidence {
                report: testing::signed_report(&fields),
                vcek: testing::VCEK_DER.to_vec(),
            }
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
    let roots = roots();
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
        // As the firmware does, another chip or another MEASUREMENT gets another key.
        let build = build();
        let chip = if build.product == Product::Turin {
            testing::turin::chip_id()
        } else {
            testing::chip_id()
        };
        Hkdf::<Sha256>::new(Some(MARKER.as_bytes()), &build.measurement)
            .expand_multi_info(&[&req.tcb_version, &chip], key.as_mut())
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
    let file = endorse::read_fw_cfg_bounded(FW_CFG_TEST_BUILD, 64 * 1024);
    match file.and_then(|raw| raw.as_deref().map(TestBuild::parse).transpose()) {
        Ok(Some(build)) => {
            console!(
                "triton-kbs-keyd: test: build {} on {} with MEASUREMENT {}",
                build.release,
                build.product,
                hex::encode(build.measurement)
            );
            if BUILD.set(build).is_err() {
                return Error::Config("test build: set twice".into());
            }
        }
        Ok(None) => {}
        Err(e) => return e,
    }
    console!("triton-kbs-keyd: {MARKER}: fixed fake PSP, not for release");
    // As in the release boot, the VCEK and guest list checks run before genesis touches the disk.
    let probed = endorsed().and_then(|reports| {
        let raw = endorse::read_fw_cfg_bounded(
            endorse::FW_CFG_GUEST_VCEKS,
            triton_attest::guestvceks::MAX_LEN,
        )?;
        let guests = trustee::guest_vceks(raw.as_deref(), &roots())?;
        // As in the release boot, the seal identity is the build that the reports name.
        let me = boot::identity(reports.as_ref())?;
        let blank = match mode {
            boot::BootMode::Receive => boot::Blank::Receive,
            _ => boot::Blank::Genesis(series.as_deref()),
        };
        let role = open(disk.as_ref(), &me, blank)?;
        let rules = build().rules()?;
        let sealed = Arc::new(crate::handoff::OnDisk {
            disk: disk.clone(),
            psp: Arc::new(FixedPsp),
            me,
            min_tcb: handoff::ZERO_TCB,
            on_unknown: |e| crate::fatal::power_off(e),
        });
        let state = match &role {
            Role::Receiving(key) => {
                let station = crate::handoff::receive::Station::start(
                    rules,
                    key.clone(),
                    sealed,
                    reports,
                    roots(),
                    series.clone(),
                )?;
                let locked = crate::confine::lock_devices(Path::new("/dev"))?;
                console!(
                    "triton-kbs-keyd: locked {} device nodes for root alone",
                    locked.len()
                );
                let names = crate::config::receive_names()?;
                return Err(crate::handoff::receive::serve(
                    runtime, services, station, &names,
                ));
            }
            Role::Holding(state) | Role::Granted { state, .. } => state,
        };
        let record = record(disk.as_ref(), state, series.as_deref())?;
        let dir = disk.state_dir();
        let chain_doc = crate::handoff::chain::load_chain(
            dir,
            &record.hash()?,
            state,
            &roots(),
            &crate::handoff::chain::Approvers::of(&record.doc, &rules),
        )?;
        if matches!(role, Role::Holding(_)) {
            crate::handoff::stream::clear(dir)?;
        }
        console!(
            "triton-kbs-keyd: generation {} with {} grants",
            state.generation,
            state.grants
        );
        if services.is_empty() {
            return Ok(());
        }
        // The two-VM handoff test keeps an instance up until the runner ends it.
        let test_mode = endorse::read_fw_cfg_bounded(FW_CFG_TEST_MODE, 16)?;
        let serve = test_mode.as_deref().map(serve_mode).transpose()?;
        let switch = crate::supervise::Switch::new(&services, matches!(role, Role::Granted { .. }));
        let (sender, chain) = crate::handoff::Sender::start(
            rules,
            &role,
            &record,
            sealed,
            reports.clone(),
            switch.clone(),
            roots(),
        )?;
        probe::serve_and_probe(
            runtime,
            probe::Instance {
                state_dir: dir,
                state,
                record: &record,
                chain: &chain_doc,
                serve,
            },
            reports,
            &guests,
            services,
            probe::Handoff {
                sender,
                chain,
                switch,
            },
        )
    });
    match probed {
        Ok(()) => Error::Shutdown("the test boot"),
        Err(e) => e,
    }
}

/// The test file that keeps an instance serving: `serve`, or `store` or `read` for a secret.
/// `store 100` also fills Trustee's storage with 100 MiB, and `read 100` checks them.
const FW_CFG_TEST_MODE: &str = "/sys/firmware/qemu_fw_cfg/by_name/opt/one.triton/test-mode/raw";

fn serve_mode(raw: &[u8]) -> Result<probe::Serve> {
    let unknown = || Error::Config("unknown test mode".into());
    let text = std::str::from_utf8(raw).map_err(|_| unknown())?;
    let (word, mib) = text.split_once(' ').unwrap_or((text, "0"));
    let mib = mib.parse().map_err(|_| unknown())?;
    match word {
        "serve" => Ok(probe::Serve::Only),
        "store" => Ok(probe::Serve::StoreSecret { mib }),
        "read" => Ok(probe::Serve::ReadSecret { mib }),
        _ => Err(unknown()),
    }
}

/// Opens the disk by the header rules of the release boot.
fn open(disk: &dyn Storage, me: &Identity, blank: boot::Blank<'_>) -> Result<Role> {
    let min = handoff::ZERO_TCB;
    let header = boot::read_header(disk)?;
    let booted = boot::start(disk, &header, &FixedPsp, me, &build().release, &min, blank)?;
    match header {
        Header::Blank => console!("triton-kbs-keyd: test: formatted the data disk"),
        Header::Sealed(_) => {
            console!(
                "triton-kbs-keyd: test: opened the data disk ({:?})",
                booted.origin
            );
            // Every test boot reseals, so CI exercises the slot alternation.
            let (slot, generation) = boot::commit(
                disk,
                &FixedPsp,
                me,
                &booted.contents,
                booted.slot,
                booted.generation,
            )?;
            console!("triton-kbs-keyd: test: resealed into slot {slot} generation {generation}");
        }
    }
    Ok(booted.contents.role)
}

/// The genesis record of `state`, written now when genesis just ran, and the boot count.
fn record(disk: &dyn Storage, state: &State, series: Option<&str>) -> Result<GenesisRecord> {
    let dir = disk.state_dir();
    if boot::exists(&dir.join(boot::GENESIS_PENDING_FILE))? {
        let label = boot::pending_series(dir)?;
        let roots = roots();
        let release = &build().release;
        boot::write_genesis_record(dir, &state.tmk, release, &label, &TestReports, &roots)?;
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
    Ok(record)
}
