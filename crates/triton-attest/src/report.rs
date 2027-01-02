//! The SNP attestation report. The `sev` crate parses it; this type keeps the raw bytes too.

use p384::ecdsa::signature::hazmat::PrehashVerifier as _;
use sev::firmware::guest::AttestationReport;
use sev::firmware::host::TcbVersion;
use sev::parser::ByteParser as _;
use sha2::{Digest as _, Sha384};

use crate::policy::GuestPolicy;
use crate::roots::Product;
use crate::tcb::{Cpu, Tcb};
use crate::vcek::Vcek;
use crate::{Error, Result};

/// Length of an ATTESTATION_REPORT structure.
pub const REPORT_LEN: usize = 0x4a0;
/// Length of the signed prefix of the report.
pub const SIGNED_LEN: usize = 0x2a0;
/// Offset of COMMITTED_TCB.
const COMMITTED_TCB: usize = 0x1e0;
/// Offset of LAUNCH_TCB.
pub const LAUNCH_TCB: usize = 0x1f0;
/// SIGNATURE_ALGO value for ECDSA P-384 with SHA-384.
const SIG_ALGO_ECDSA_P384_SHA384: u32 = 1;

/// A parsed report. Its fields are trusted only after [`Report::verify_signature`] succeeds.
#[derive(Debug, Clone)]
pub struct Report {
    raw: Vec<u8>,
    parsed: AttestationReport,
}

impl Report {
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() != REPORT_LEN {
            return Err(Error::Report(format!(
                "length {} is not {REPORT_LEN}",
                raw.len()
            )));
        }
        let parsed =
            AttestationReport::from_bytes(raw).map_err(|e| Error::Report(e.to_string()))?;
        if parsed.version < 2 {
            return Err(Error::Report(format!(
                "version {} is below 2",
                parsed.version
            )));
        }
        // `sev` drops reserved bytes inside the TCB fields and the signature, so a report must
        // re-encode to its own bytes: every reserved byte and unused field is zero.
        let reencoded = parsed
            .to_bytes()
            .map_err(|e| Error::Report(e.to_string()))?;
        if let Some(offset) = raw.iter().zip(reencoded.iter()).position(|(a, b)| a != b) {
            return Err(Error::Report(format!(
                "nonzero reserved byte at offset {offset:#x}"
            )));
        }
        // R and S are 48-byte values zero-extended to 72 bytes; `sev` keeps the padding unchecked.
        for start in [SIGNED_LEN + 48, SIGNED_LEN + 72 + 48] {
            if let Some(i) = raw[start..start + 24].iter().position(|&b| b != 0) {
                return Err(Error::Report(format!(
                    "nonzero reserved byte at offset {:#x}",
                    start + i
                )));
            }
        }
        if parsed.sig_algo != SIG_ALGO_ECDSA_P384_SHA384 {
            return Err(Error::Report(format!(
                "signature algorithm {} is not ECDSA P-384",
                parsed.sig_algo
            )));
        }
        if parsed.key_info.mask_chip_key() {
            return Err(Error::Report("MASK_CHIP_KEY is set".into()));
        }
        if parsed.key_info.signing_key() != 0 {
            return Err(Error::Report(format!(
                "signing key {} is not VCEK",
                parsed.key_info.signing_key()
            )));
        }
        let raw_key_info = u32::from(parsed.key_info);
        if raw_key_info & !0x1f != 0 {
            return Err(Error::Report(format!(
                "KEY_INFO {raw_key_info:#x} has nonzero reserved bits"
            )));
        }
        Ok(Self {
            raw: raw.to_vec(),
            parsed,
        })
    }

    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    pub fn version(&self) -> u32 {
        self.parsed.version
    }

    /// The policy as the raw 64-bit field at offset 0x08.
    pub fn policy(&self) -> GuestPolicy {
        let bytes: [u8; 8] = self.raw[0x08..0x10].try_into().expect("8-byte slice");
        GuestPolicy(u64::from_le_bytes(bytes))
    }

    pub fn vmpl(&self) -> u32 {
        self.parsed.vmpl
    }

    pub fn measurement(&self) -> &[u8; 48] {
        &self.parsed.measurement
    }

    pub fn report_data(&self) -> &[u8; 64] {
        &self.parsed.report_data
    }

    pub fn host_data(&self) -> &[u8; 32] {
        &self.parsed.host_data
    }

    pub fn chip_id(&self) -> &[u8; 64] {
        &self.parsed.chip_id
    }

    /// The CPU of a report from version 3 on.
    pub fn cpu(&self) -> Option<Cpu> {
        Some(Cpu {
            family: self.parsed.cpuid_fam_id?,
            model: self.parsed.cpuid_mod_id?,
        })
    }

    /// Whether the TCB fields use the Turin layout, with an FMC SVN.
    pub fn turin_tcb_layout(&self) -> bool {
        self.parsed.reported_tcb.fmc.is_some()
    }

    /// COMMITTED_TCB as its raw 8 bytes at offset 0x1e0, the value a key request may name.
    pub fn committed_tcb_raw(&self) -> [u8; 8] {
        self.raw[COMMITTED_TCB..COMMITTED_TCB + 8]
            .try_into()
            .expect("8-byte slice")
    }

    /// CURRENT_TCB, the TCB currently running on the platform.
    pub fn current_tcb(&self) -> Result<Tcb> {
        tcb_of(&self.parsed.current_tcb, "CURRENT_TCB")
    }

    /// COMMITTED_TCB, parsed.
    pub fn committed_tcb(&self) -> Result<Tcb> {
        tcb_of(&self.parsed.committed_tcb, "COMMITTED_TCB")
    }

    /// REPORTED_TCB, the TCB that the VCEK is issued for.
    pub fn reported_tcb(&self) -> Result<Tcb> {
        tcb_of(&self.parsed.reported_tcb, "REPORTED_TCB")
    }

    /// LAUNCH_TCB, the TCB of the firmware that launched the guest.
    pub fn launch_tcb(&self) -> Result<Tcb> {
        tcb_of(&self.parsed.launch_tcb, "LAUNCH_TCB")
    }

    /// The lower of REPORTED_TCB, LAUNCH_TCB, COMMITTED_TCB and CURRENT_TCB in each component:
    /// the TCB that a minimum must hold for.
    pub fn lowest_tcb(&self) -> Result<Tcb> {
        Ok(self
            .reported_tcb()?
            .lowest(&self.launch_tcb()?)
            .lowest(&self.committed_tcb()?)
            .lowest(&self.current_tcb()?))
    }

    /// Checks the ECDSA P-384 signature over the raw bytes 0x0..0x2a0 with the VCEK's key.
    /// It hashes the input bytes, not a re-encoding, so no signed byte escapes the check.
    pub fn verify_signature(&self, vcek: &Vcek) -> Result<()> {
        // R and S are little-endian in the report, each in the low 48 of 72 bytes.
        let mut rs = [0u8; 96];
        let (r, s) = rs.split_at_mut(48);
        r.copy_from_slice(&self.parsed.signature.r()[..48]);
        s.copy_from_slice(&self.parsed.signature.s()[..48]);
        r.reverse();
        s.reverse();
        let sig = p384::ecdsa::Signature::from_slice(&rs).map_err(|_| Error::BadSignature)?;
        let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(vcek.certificate().public_key_sec1())
            .map_err(|_| Error::BadSignature)?;
        key.verify_prehash(&Sha384::digest(&self.raw[..SIGNED_LEN]), &sig)
            .map_err(|_| Error::BadSignature)
    }

    /// Checks that the report's TCB and chip ID are the ones the VCEK was issued for.
    pub fn check_matches_vcek(&self, vcek: &Vcek, product: Product) -> Result<()> {
        let tcb = self.reported_tcb()?;
        if tcb.fmc.is_some() != product.has_fmc() {
            return Err(Error::Report(format!(
                "TCB layout does not match {product} (report version {})",
                self.version()
            )));
        }
        if tcb != vcek.tcb() {
            return Err(Error::VcekMismatch {
                field: "REPORTED_TCB",
                report: tcb.to_string(),
                vcek: vcek.tcb().to_string(),
            });
        }
        // The whole field must match: the hwID, and zeros after it where the hwID is shorter.
        let chip_id = self.chip_id();
        if *chip_id != vcek.chip_id(product)? {
            return Err(Error::VcekMismatch {
                field: "CHIP_ID",
                report: hex::encode(chip_id),
                vcek: hex::encode(vcek.hw_id()),
            });
        }
        Ok(())
    }
}

fn tcb_of(tcb: &TcbVersion, name: &str) -> Result<Tcb> {
    Tcb::from_sev(tcb)
        .ok_or_else(|| Error::Report(format!("{name} lacks bootloader or microcode SVN")))
}
