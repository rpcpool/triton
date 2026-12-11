//! The key holder of the Triton confidential KBS VM. It seals the Triton Master Key (TMK) to the
//! chip, build and TCB with SNP_GET_DERIVED_KEY, derives the KBS keys from TMK, signs the RA-TLS
//! leaf and makes the evidence for `triton-kbs-front`, and supervises the services. It parses no
//! TLS and no HTTP. All key material is generated in the VM.

#[cfg(unix)]
pub mod admin;
pub mod boot;
pub mod config;
#[cfg(unix)]
pub mod confine;
#[cfg(all(target_os = "linux", feature = "snp-diag"))]
pub mod diag;
pub mod disk;
pub mod endorse;
#[cfg(target_os = "linux")]
pub mod fatal;
#[cfg(unix)]
pub mod front;
pub mod handoff;
pub mod header;
pub mod keys;
pub mod mounts;
#[cfg(target_os = "linux")]
pub mod net;
pub mod ratls;
#[cfg(target_os = "linux")]
pub mod sandbox;
pub mod seal;
#[cfg(target_os = "linux")]
pub mod sev_guest;
pub mod snp;
pub mod supervise;
#[cfg(all(target_os = "linux", feature = "insecure-test-boot"))]
pub mod test_boot;
pub mod token;
pub mod trustee;

#[cfg(all(feature = "insecure-test-boot", feature = "snp-diag"))]
compile_error!("insecure-test-boot and snp-diag are separate builds");

#[cfg(test)]
mod doubles;
#[cfg(test)]
mod policy_tests;
#[cfg(test)]
mod tests;

/// Every failure in this crate.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("SEV-SNP guest firmware: {0}")]
    Firmware(String),
    #[error("attestation: {0}")]
    Attest(#[from] triton_attest::Error),
    #[error("seal: {0}")]
    Seal(String),
    #[error("the seal belongs to another build or policy: {0}")]
    OtherBuild(String),
    #[error("the seal does not open on this chip and firmware")]
    Unseal,
    #[error(
        "no data disk header slot holds a usable sealed TMK; a handoff or recovery is required"
    )]
    NoUsableSlot,
    #[error(
        "rollback refused: {0}; the newest header slot is lost, and the identity returns to \
         this disk by handoff from an instance that holds it"
    )]
    Rollback(String),
    #[error("data disk header: {0}")]
    Header(String),
    #[error("data disk: {0}")]
    Disk(String),
    #[error("genesis refused: {0}")]
    Genesis(String),
    #[error("series: {0}")]
    Series(String),
    #[error("genesis record: {0}")]
    Record(String),
    #[error("handoff: {0}")]
    Handoff(String),
    #[error("certificate: {0}")]
    Certificate(String),
    #[cfg(feature = "insecure-test-boot")]
    #[error("TLS: {0}")]
    Tls(String),
    #[error("{0}: {1}")]
    Io(String, std::io::Error),
    #[error("network: {0}")]
    Net(String),
    #[error("VCEK: {0}")]
    Vcek(String),
    #[error("build configuration: {0}")]
    Config(String),
    #[error("supervised service: {0}")]
    Supervise(String),
    #[error("shutdown requested by {0}")]
    Shutdown(&'static str),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
