//! INSECURE TEST BUILD only (feature `insecure-test-boot`): a fake PSP and test-signed reports
//! replace /dev/sev-guest. CI runs genesis, writes the genesis record, reopens and reseals the
//! disk, starts Trustee and probes the TLS listener. The release image never enables the feature.

use std::fs;
use std::io::Write as _;
use std::sync::{Arc, OnceLock};
use triton_kbs_sandbox::console;

use hkdf::Hkdf;
use sha2::{Digest as _, Sha256};
use triton_attest::predecessors::Predecessors;
use triton_attest::{GenesisRecord, Product, testing};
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
/// The release tag of a test boot without a test build file.
pub const RELEASE: &str = "kbs-v0.0.0-test";

/// The build and the chip that this test VM shows in its reports. The host may pass another one,
/// so one image stands for two releases or two CPU generations.
pub(crate) struct TestBuild {
    pub release: String,
    pub product: Product,
    pub measurement: [u8; 48],
    pub predecessors: Vec<(Product, [u8; 48])>,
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
            predecessors: Predecessors::listed(raw)?.measurements()?,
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

/// The image's release verifier, and beside it the test key that stands for the workflow.
struct TestVerifier(Arc<crate::handoff::relverify::Spawned>);

impl crate::handoff::ReleaseVerifier for TestVerifier {
    fn ask(&self, question: &[u8]) -> Result<Vec<u8>> {
        use p384::ecdsa::signature::Verifier as _;
        use triton_kbs_ipc::relverify::{Question, Verdict};
        let answer = self.0.ask(question)?;
        let Ok((id, asked)) = Question::decode(question) else {
            return Ok(answer);
        };
        let message = testing::release_message(&asked.tag, &asked.sums);
        let signed = p384::ecdsa::Signature::from_slice(&asked.bundle).is_ok_and(|signature| {
            let key = testing::release_key();
            key.verifying_key().verify(&message, &signature).is_ok()
        });
        if !signed {
            return Ok(answer);
        }
        let mut root_sha256 = [0u8; 32];
        hex::decode_to_slice(
            triton_attest::authority::TRUSTED_ROOT_SHA256,
            &mut root_sha256,
        )
        .map_err(|e| Error::Config(e.to_string()))?;
        console!(
            "triton-kbs-keyd: test: the test release key signed {}",
            asked.tag
        );
        let verdict = Verdict {
            verified: true,
            question_sha256: Sha256::digest(question).into(),
            sums_sha256: Sha256::digest(&asked.sums).into(),
            root_sha256,
            signed_time: 1,
        };
        Ok(verdict.encode(id))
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
    if mode == boot::BootMode::Receive {
        return receive(runtime, services, series);
    }
    // As in the release boot, the VCEK and guest list checks run before genesis touches the disk.
    let probed = endorsed().and_then(|reports| {
        let raw = endorse::read_fw_cfg_bounded(
            endorse::FW_CFG_GUEST_VCEKS,
            triton_attest::guestvceks::MAX_LEN,
        )?;
        let guests = trustee::guest_vceks(raw.as_deref(), &roots())?;
        let adopt = crate::handoff::adopt::read()?;
        // As in the release boot, the seal identity is the build that the reports name.
        let me = boot::identity(reports.as_ref())?;
        let (state, record) = boot_once(disk.as_ref(), &me, adopt.as_ref(), series.as_deref())?;
        let chain_doc = crate::handoff::adopt::load_chain(
            disk.state_dir(),
            &record.hash()?,
            &state,
            adopt.as_ref().map(|a| &a.chain),
            &roots(),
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
        let serve = match endorse::read_fw_cfg_bounded(FW_CFG_TEST_MODE, 16)?.as_deref() {
            None => None,
            Some(b"serve") => Some(probe::Serve::Only),
            Some(b"store") => Some(probe::Serve::StoreSecret),
            Some(b"read") => Some(probe::Serve::ReadSecret),
            Some(_) => return Err(Error::Config("unknown test mode".into())),
        };
        let verifier = Arc::new(crate::handoff::relverify::Spawned::new(
            runtime.handle().clone(),
        )?);
        let sealed = Arc::new(crate::handoff::OnDisk {
            disk: disk.clone(),
            psp: Arc::new(FixedPsp),
            me: me.clone(),
            min_tcb: handoff::ZERO_TCB,
        });
        let (sender, chain) = crate::handoff::Sender::start(
            build().rules()?,
            &state,
            &record,
            sealed,
            reports.clone(),
            roots(),
            Arc::new(TestVerifier(verifier.clone())),
        )?;
        probe::serve_and_probe(
            runtime,
            probe::Instance {
                state_dir: disk.state_dir(),
                state: &state,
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
                verifier,
            },
        )
    });
    match probed {
        Ok(()) => Error::Shutdown("the test boot"),
        Err(e) => e,
    }
}

/// The test file that keeps an instance serving: `serve`, or `store` or `read` for a secret.
const FW_CFG_TEST_MODE: &str = "/sys/firmware/qemu_fw_cfg/by_name/opt/one.triton/test-mode/raw";

/// Receive mode with the test chain and the fake PSP: the release receiver and its routes.
fn receive(
    runtime: &tokio::runtime::Runtime,
    services: Vec<crate::supervise::Service>,
    series: Option<String>,
) -> Error {
    console!("triton-kbs-keyd: {MARKER}: fixed fake PSP, not for release");
    let station = endorsed().and_then(|reports| {
        let station = crate::handoff::receive::Station::start(
            build().rules()?,
            Arc::new(FixedPsp),
            reports,
            roots(),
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
    let release = &build().release;
    // The same header rules as the release boot: only a blank header runs genesis.
    let header = boot::read_header(disk)?;
    let booted = match adopt {
        None => boot::start(disk, &header, &FixedPsp, me, release, &min, series)?,
        Some(adopt) => boot::start_adopting(
            disk,
            &header,
            &FixedPsp,
            me,
            release,
            &min,
            adopt,
            &roots(),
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
        let roots = roots();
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
    Ok((state, record))
}
