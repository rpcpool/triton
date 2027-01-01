//! AMD SEV-SNP attestation checks shared by the triton CLI and the confidential KBS.
//! It parses reports with the virtee `sev` crate, checks the VCEK chain against pinned AMD
//! roots, and checks TCB, guest policy, MEASUREMENT, the RA-TLS binding doc, the genesis doc and
//! the trust document. It has no I/O, so the CLI and the KBS run the same checks.

pub mod allowlist;
pub mod binding;
pub mod certtable;
pub mod genesis;
pub mod guestvceks;
pub mod handoff;
pub mod kata;
pub mod policy;
pub mod ratls;
pub mod release;
pub mod report;
pub mod roots;
pub mod series;
pub mod tcb;
#[cfg(feature = "testing")]
pub mod testing;
pub mod trust;
pub mod vcek;
pub mod verify;

pub use allowlist::{Allowlist, AllowlistEntry};
pub use binding::{BindingDoc, evidence_report_data, spki_sha256};
pub use certtable::CertTable;
pub use genesis::{GenesisDoc, verify_leaf_for_genesis};
pub use policy::GuestPolicy;
pub use ratls::{RaTlsEvidence, check_server_name, verify_evidence, verify_leaf};
pub use report::Report;
pub use roots::{Product, Roots};
pub use tcb::{Cpu, Tcb};
pub use vcek::Vcek;
pub use verify::{Expectations, Verified, verify, verify_with_roots};

/// Every failure that the checks in this crate report.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("attestation report: {0}")]
    Report(String),
    #[error("VCEK certificate: {0}")]
    Vcek(String),
    #[error("pinned AMD root for {0}: {1}")]
    Root(Product, String),
    #[error("VCEK does not chain to a pinned AMD ARK")]
    UntrustedVcek,
    #[error("report signature does not verify with the VCEK")]
    BadSignature,
    #[error("report {field} does not match the VCEK: report {report}, VCEK {vcek}")]
    VcekMismatch {
        field: &'static str,
        report: String,
        vcek: String,
    },
    #[error("reported TCB {actual} is below the minimum {minimum}")]
    TcbTooLow { actual: Tcb, minimum: Tcb },
    #[error("guest policy: {0}")]
    Policy(String),
    #[error("VMPL is {actual}, expected {expected}")]
    Vmpl { actual: u32, expected: u32 },
    #[error("HOST_DATA is {actual}, expected {expected}")]
    HostData { actual: String, expected: String },
    #[error("MEASUREMENT {0} is not in the allowlist")]
    UnknownMeasurement(String),
    #[error("REPORT_DATA does not match the expected binding")]
    ReportData,
    #[error("binding doc: {0}")]
    Binding(String),
    #[error("genesis doc: {0}")]
    Genesis(String),
    #[error("series: {0}")]
    Series(String),
    #[error("trust document: {0}")]
    Trust(String),
    #[error("release: {0}")]
    Release(String),
    #[error("Kata measurements: {0}")]
    Kata(String),
    #[error("host certificate table: {0}")]
    CertTable(String),
    #[error("guest VCEK list: {0}")]
    GuestVceks(String),
    #[error("the RA-TLS certificate does not name {0}")]
    ServerName(String),
    #[error("RA-TLS CMW: {0}")]
    Cmw(String),
    #[error("allowlist: {0}")]
    Allowlist(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// The expected launch MEASUREMENT from the image files, for build and check tools.
#[cfg(feature = "measure")]
pub mod measure;
