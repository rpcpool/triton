//! The expected SNP launch MEASUREMENT of a direct-boot guest, from the files that the VMM loads.
//! The virtee `sev` crate computes the digest. This module reads the files, so it sits behind the
//! `measure` feature, which no measured build enables.

use std::path::Path;

use sev::measurement::snp::{SnpMeasurementArgs, snp_calc_launch_digest};
use sev::measurement::vcpu_types::CpuType;
use sev::measurement::vmsa::{GuestFeatures, VMMType};

/// One launch: the firmware, the direct-boot files and the vCPU settings that enter the MEASUREMENT.
#[derive(Debug, Clone, Copy)]
pub struct Launch<'a> {
    /// The OVMF image with the SEV metadata and the kernel hashes table.
    pub ovmf: &'a Path,
    pub kernel: &'a Path,
    pub initrd: &'a Path,
    pub cmdline: &'a str,
    pub vcpus: u32,
    /// A QEMU CPU model name, such as `EPYC-Milan`.
    pub vcpu_type: &'a str,
    /// The SEV_FEATURES value of every VMSA.
    pub guest_features: u64,
    /// `QEMU`, `EC2` or `KRUN`.
    pub vmm_type: &'a str,
}

/// A launch whose MEASUREMENT cannot be computed.
#[derive(Debug, thiserror::Error)]
#[error("launch measurement: {0}")]
pub struct MeasureError(String);

/// The 48-byte MEASUREMENT that the PSP reports for `launch`.
pub fn launch_measurement(launch: &Launch<'_>) -> Result<[u8; 48], MeasureError> {
    let err = |what: &str, e: &dyn std::fmt::Debug| MeasureError(format!("{what}: {e:?}"));
    let vcpu_type = CpuType::try_from(launch.vcpu_type).map_err(|e| err("vCPU type", &e))?;
    let vmm_type: VMMType = launch.vmm_type.parse().map_err(|e| err("VMM type", &e))?;
    if launch.vcpus == 0 {
        return Err(MeasureError("the launch has no vCPU".into()));
    }
    let digest = snp_calc_launch_digest(SnpMeasurementArgs {
        vcpus: launch.vcpus,
        vcpu_type,
        ovmf_file: launch.ovmf.to_path_buf(),
        guest_features: GuestFeatures(launch.guest_features),
        kernel_file: Some(launch.kernel.to_path_buf()),
        initrd_file: Some(launch.initrd.to_path_buf()),
        append: Some(launch.cmdline),
        ovmf_hash_str: None,
        vmm_type: Some(vmm_type),
    })
    .map_err(|e| err("digest", &e))?;
    let bytes: Vec<u8> = digest.try_into().map_err(|e| err("digest", &e))?;
    bytes
        .try_into()
        .map_err(|_| MeasureError("the digest is not 48 bytes".into()))
}

/// `launch_measurement` as lowercase hex, the form of `measurements.json` and of the CLI.
pub fn launch_measurement_hex(launch: &Launch<'_>) -> Result<String, MeasureError> {
    launch_measurement(launch).map(hex::encode)
}
