//! SNP DIAGNOSTIC BUILD only (feature `snp-diag`): asks the real PSP for a report and derived
//! keys, prints public report fields and key fingerprints, then powers off. It never prints a
//! key or CHIP_ID. The release image never enables the feature; CI checks its init for [`MARKER`].

use hkdf::Hkdf;
use sev::firmware::guest::Firmware;
use sev::firmware::host::CertType;
use sha2::{Digest as _, Sha256, Sha512};
use triton_attest::{Report, Tcb, Vcek};

use crate::Error;
use crate::sev_guest::SevGuest;
use crate::snp::{DerivedKeySource as _, KeyRequest, ROOT_KEY_VCEK, SEAL_FIELDS, field};

const _: () = assert!(
    option_env!("TRITON_KBS_RELEASE").is_none(),
    "a release build must not enable snp-diag"
);

/// Printed at every diagnostic boot. A release init must not contain it.
pub const MARKER: &str = "SNP DIAGNOSTIC BUILD";
/// REPORT_DATA is SHA-512 of this public constant.
const REPORT_DATA_LABEL: &[u8] = b"triton-kbs-diag report v1";
/// A key fingerprint is HMAC-SHA256(key, this public constant), truncated to 16 bytes.
const FINGERPRINT_LABEL: &[u8] = b"triton-kbs-diag fingerprint v1";

/// MSG_KEY_REQ word 0 values.
const ROOT_KEY_VMRK: u32 = 1;
const ROOT_KEY_DEFAULT: u32 = 0;
const ROOT_KEY_VLEK: u32 = 2 << 1;

fn say(line: std::fmt::Arguments<'_>) {
    eprintln!("triton-kbs-diag: {line}");
}

/// Runs the diagnostic and returns the reason to power off.
pub fn run() -> Error {
    say(format_args!(
        "{MARKER}: real PSP, public report fields and key fingerprints only, not for release"
    ));
    match diagnose() {
        Ok(()) => {
            say(format_args!("done"));
            Error::Shutdown("the diagnostic boot")
        }
        Err(e) => e,
    }
}

fn diagnose() -> crate::Result<()> {
    let report_data: [u8; 64] = Sha512::digest(REPORT_DATA_LABEL).into();
    let mut fw = Firmware::open().map_err(|e| Error::Io("/dev/sev-guest".into(), e))?;
    let raw = fw
        .get_report(Some(1), Some(report_data), Some(0))
        .map_err(|e| Error::Firmware(format!("SNP_GET_REPORT: {e}")))?;
    print_report(&raw, &report_data)?;
    check_vcek(&mut fw, &report_data);

    let committed: [u8; 8] = raw[0x1e0..0x1e8].try_into().expect("8 bytes");
    let turin = Report::from_bytes(&raw)
        .map(|r| r.turin_tcb_layout())
        .unwrap_or(false);
    let guest = SevGuest::open()?;
    for (id, request) in key_requests(committed, turin) {
        match guest.derived_key(&request) {
            Ok(key) => {
                let (mac, _) = Hkdf::<Sha256>::extract(Some(key.as_ref()), FINGERPRINT_LABEL);
                say(format_args!(
                    "key {id} root={:#x} fields={:#x} vmpl={} tcb={} fp={}",
                    request.root_key_select,
                    request.guest_field_select,
                    request.vmpl,
                    hex::encode(request.tcb_version),
                    hex::encode(&mac[..16])
                ));
            }
            Err(e) => say(format_args!("key {id} error {e}")),
        }
    }
    Ok(())
}

/// The derived-key probes. `seal` is the production sealing request; the rest vary one input.
fn key_requests(committed: [u8; 8], turin: bool) -> Vec<(&'static str, KeyRequest)> {
    let with = |root: u32, fields: u64, vmpl: u32, tcb: [u8; 8]| KeyRequest {
        root_key_select: root,
        guest_field_select: fields,
        vmpl,
        guest_svn: 0,
        tcb_version: tcb,
    };
    let above = Tcb::from_raw(committed, turin)
        .map(|mut t| {
            t.microcode = t.microcode.saturating_add(1);
            t.to_raw()
        })
        .unwrap_or([0xff; 8]);
    vec![
        ("seal", KeyRequest::seal(committed)),
        ("seal-again", KeyRequest::seal(committed)),
        (
            "default-root",
            with(ROOT_KEY_DEFAULT, SEAL_FIELDS, 0, committed),
        ),
        ("vlek", with(ROOT_KEY_VLEK, SEAL_FIELDS, 0, committed)),
        ("vmrk", with(ROOT_KEY_VMRK, SEAL_FIELDS, 0, committed)),
        ("chip-only", with(ROOT_KEY_VCEK, 0, 0, [0; 8])),
        (
            "policy-only",
            with(ROOT_KEY_VCEK, field::GUEST_POLICY, 0, [0; 8]),
        ),
        (
            "measurement-only",
            with(ROOT_KEY_VCEK, field::MEASUREMENT, 0, [0; 8]),
        ),
        ("tcb-zero", with(ROOT_KEY_VCEK, SEAL_FIELDS, 0, [0; 8])),
        ("tcb-above", with(ROOT_KEY_VCEK, SEAL_FIELDS, 0, above)),
        (
            "mit-vector",
            with(
                ROOT_KEY_VCEK,
                SEAL_FIELDS | field::LAUNCH_MIT_VECTOR,
                0,
                committed,
            ),
        ),
        ("vmpl1", with(ROOT_KEY_VCEK, SEAL_FIELDS, 1, committed)),
    ]
}

fn u32_at(raw: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(raw[at..at + 4].try_into().expect("4 bytes"))
}

fn u64_at(raw: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(raw[at..at + 8].try_into().expect("8 bytes"))
}

/// Prints the public fields at their ATTESTATION_REPORT offsets. CHIP_ID and REPORT_ID stay out.
fn print_report(raw: &[u8], report_data: &[u8; 64]) -> crate::Result<()> {
    if raw.len() < 0x2a0 {
        return Err(Error::Firmware(format!("report length {}", raw.len())));
    }
    let zero = |r: std::ops::Range<usize>| raw[r].iter().all(|&b| b == 0);
    say(format_args!(
        "report version={} guest_svn={} policy={:#x} vmpl={} sig_algo={} platform_info={:#x} key_info={:#x}",
        u32_at(raw, 0x00),
        u32_at(raw, 0x04),
        u64_at(raw, 0x08),
        u32_at(raw, 0x30),
        u32_at(raw, 0x34),
        u64_at(raw, 0x40),
        u32_at(raw, 0x48),
    ));
    say(format_args!(
        "report measurement={}",
        hex::encode(&raw[0x90..0xc0])
    ));
    say(format_args!(
        "report host_data={}",
        hex::encode(&raw[0xc0..0xe0])
    ));
    say(format_args!(
        "report report_data_matches={} family_id_zero={} image_id_zero={} id_key_digest_zero={} author_key_digest_zero={}",
        raw[0x50..0x90] == report_data[..],
        zero(0x10..0x20),
        zero(0x20..0x30),
        zero(0xe0..0x110),
        zero(0x110..0x140),
    ));
    let turin = Report::from_bytes(raw).map(|r| r.turin_tcb_layout());
    for (name, at) in [
        ("current_tcb", 0x38),
        ("reported_tcb", 0x180),
        ("committed_tcb", 0x1e0),
        ("launch_tcb", 0x1f0),
    ] {
        let bytes: [u8; 8] = raw[at..at + 8].try_into().expect("8 bytes");
        let parsed = match &turin {
            Ok(t) => Tcb::from_raw(bytes, *t).map_or_else(|e| e.to_string(), |t| format!("{t:?}")),
            Err(e) => format!("unparsed: {e}"),
        };
        say(format_args!(
            "report {name}={} {parsed}",
            hex::encode(bytes)
        ));
    }
    say(format_args!(
        "report cpuid_fam={:#x} cpuid_mod={:#x} cpuid_step={:#x} fw_current={}.{}.{} fw_committed={}.{}.{} launch_mit={:#x} current_mit={:#x}",
        raw[0x188],
        raw[0x189],
        raw[0x18a],
        raw[0x1ea],
        raw[0x1e9],
        raw[0x1e8],
        raw[0x1ee],
        raw[0x1ed],
        raw[0x1ec],
        u64_at(raw, 0x1f8),
        u64_at(raw, 0x200),
    ));
    match &turin {
        Ok(_) => say(format_args!("report parse ok")),
        Err(e) => say(format_args!("report parse error {e}")),
    }
    Ok(())
}

/// Reports whether the host certificate table serves a VCEK, and checks the report against it.
fn check_vcek(fw: &mut Firmware, report_data: &[u8; 64]) {
    let (raw, certs) = match fw.get_ext_report(Some(1), Some(*report_data), Some(0)) {
        Ok(out) => out,
        Err(e) => return say(format_args!("vcek ext_report error {e}")),
    };
    let Some(der) = certs
        .into_iter()
        .flatten()
        .find(|c| c.cert_type == CertType::VCEK)
        .map(|c| c.data)
    else {
        return say(format_args!("vcek host_table=none"));
    };
    let checked = (|| {
        let vcek = Vcek::from_der(&der)?;
        let product = vcek.chain_to_pinned_root()?;
        let report = Report::from_bytes(&raw)?;
        report.verify_signature(&vcek)?;
        report.check_matches_vcek(&vcek, product)?;
        Ok::<_, triton_attest::Error>(product)
    })();
    match checked {
        Ok(product) => say(format_args!(
            "vcek host_table=yes chain={product} signature=ok"
        )),
        Err(e) => say(format_args!("vcek host_table=yes error {e}")),
    }
}
