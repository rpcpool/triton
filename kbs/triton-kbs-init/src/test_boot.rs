//! INSECURE TEST BUILD only (feature `insecure-test-boot`): a fake PSP and test-signed reports
//! replace /dev/sev-guest. CI runs genesis, reopens and reseals the disk, starts Trustee and
//! probes the TLS listener. The release image never enables the feature; CI checks for [`MARKER`].

use std::fs;
use std::io::Write as _;

use hkdf::Hkdf;
use sha2::Sha256;
use triton_attest::Tcb;
use zeroize::Zeroizing;

use crate::boot;
use crate::disk::Storage;
use crate::seal::{Identity, State};
use crate::snp::{DerivedKeySource, KeyRequest};
use crate::{Error, Result};

mod probe;

const _: () = assert!(
    option_env!("TRITON_KBS_RELEASE").is_none(),
    "a release build must not enable insecure-test-boot"
);

/// Printed at every test boot. A release init must not contain it.
pub const MARKER: &str = "INSECURE TEST BUILD";
const COUNT_FILE: &str = "test-boot-count";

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
    disk: &dyn Storage,
    services: Vec<Vec<String>>,
) -> Error {
    let probed = boot_once(disk).and_then(|state| {
        if services.is_empty() {
            return Ok(());
        }
        probe::serve_and_probe(runtime, disk.state_dir(), &state, services)
    });
    match probed {
        Ok(()) => Error::Shutdown("the test boot"),
        Err(e) => e,
    }
}

fn boot_once(disk: &dyn Storage) -> Result<State> {
    eprintln!("triton-kbs-init: {MARKER}: fixed fake PSP, not for release");
    let me = Identity {
        policy: 0x30000,
        measurement: [0; 48],
        committed_tcb: [0; 8],
        turin: false,
    };
    let min = Tcb {
        bootloader: 0,
        tee: 0,
        snp: 0,
        microcode: 0,
        fmc: None,
    };
    let state = match boot::read_slots(disk) {
        Err(Error::NoSealedTmk) => {
            let state = boot::genesis(disk, &FixedPsp, &me, "kbs-v0.0.0-test", &min)?;
            let pending = disk.state_dir().join(boot::GENESIS_PENDING_FILE);
            fs::remove_file(&pending).map_err(|e| Error::Io(pending.display().to_string(), e))?;
            eprintln!("triton-kbs-init: test: genesis formatted the data disk");
            state
        }
        Ok(slots) => {
            let booted = boot::boot(disk, &slots, &FixedPsp, &me, &min)?;
            eprintln!(
                "triton-kbs-init: test: unsealed TMK and opened the data disk ({:?})",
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
            eprintln!("triton-kbs-init: test: resealed into slot {slot} generation {generation}");
            booted.state
        }
        Err(e) => return Err(e),
    };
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
    eprintln!("triton-kbs-init: test: boot count {count}");
    Ok(state)
}
