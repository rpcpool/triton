//! The two SNP guest services the KBS needs, as traits: derived keys and attestation reports.
//! `sev_guest` implements them over /dev/sev-guest. Tests use deterministic doubles.

use zeroize::Zeroizing;

use crate::Result;

/// MSG_KEY_REQ word 0: ROOT_KEY_SELECT = 0 (not VMRK) and KEY_SEL = 1 (VCEK) in bits 2:1.
/// The explicit VCEK selection keeps the root fixed if the host later installs a VLEK.
pub const ROOT_KEY_VCEK: u32 = 1 << 1;

/// GUEST_FIELD_SELECT bits, SEV-SNP firmware ABI (56860) table "MSG_KEY_REQ".
pub mod field {
    pub const GUEST_POLICY: u64 = 1 << 0;
    pub const IMAGE_ID: u64 = 1 << 1;
    pub const FAMILY_ID: u64 = 1 << 2;
    pub const MEASUREMENT: u64 = 1 << 3;
    pub const GUEST_SVN: u64 = 1 << 4;
    pub const TCB_VERSION: u64 = 1 << 5;
    pub const LAUNCH_MIT_VECTOR: u64 = 1 << 6;
}

/// The fields mixed into the sealing key: policy, measurement and TCB.
pub const SEAL_FIELDS: u64 = field::GUEST_POLICY | field::MEASUREMENT | field::TCB_VERSION;

/// One SNP_GET_DERIVED_KEY request (message version 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRequest {
    pub root_key_select: u32,
    pub guest_field_select: u64,
    pub vmpl: u32,
    pub guest_svn: u32,
    /// TCB_VERSION as its raw 8 bytes. It must not exceed COMMITTED_TCB.
    pub tcb_version: [u8; 8],
}

impl KeyRequest {
    /// The sealing key request for a TCB.
    pub fn seal(tcb_version: [u8; 8]) -> Self {
        Self {
            root_key_select: ROOT_KEY_VCEK,
            guest_field_select: SEAL_FIELDS,
            vmpl: 0,
            guest_svn: 0,
            tcb_version,
        }
    }
}

/// SNP_GET_DERIVED_KEY.
pub trait DerivedKeySource {
    fn derived_key(&self, request: &KeyRequest) -> Result<Zeroizing<[u8; 32]>>;
}

/// A raw report and the DER VCEK that signs it. The VCEK is empty when the source has none,
/// as with the SEV guest device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub report: Vec<u8>,
    pub vcek: Vec<u8>,
}

/// A VMPL 0 report. The SEV guest device uses SNP_GET_REPORT and returns no VCEK.
pub trait ReportSource: Send + Sync {
    fn report(&self, report_data: &[u8; 64]) -> Result<Evidence>;
}
