//! The full check of a KBS report, in the order the design lists it. Both the CLI (aTLS,
//! evidence endpoint) and the KBS (peer handoff) call [`verify`].

use crate::allowlist::Allowlist;
use crate::policy::GuestPolicy;
use crate::report::Report;
use crate::roots::{Product, Roots};
use crate::tcb::{Cpu, Tcb};
use crate::vcek::Vcek;
use crate::{Error, Result};

/// What a verifier requires of a report beyond a valid AMD signature.
#[derive(Debug, Clone)]
pub struct Expectations<'a> {
    /// The published TCB minimum.
    pub min_tcb: Tcb,
    /// The signature-checked allowlist.
    pub allowlist: &'a Allowlist,
    /// REPORT_DATA from the binding doc, or from the nonce for the evidence endpoint.
    pub report_data: [u8; 64],
    /// HOST_DATA, all zero for the KBS.
    pub host_data: [u8; 32],
    /// VMPL, 0 for the KBS.
    pub vmpl: u32,
}

/// The facts a successful [`verify`] establishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub product: Product,
    /// The CPU that the report names.
    pub cpu: Option<Cpu>,
    pub release: String,
    pub measurement: [u8; 48],
    pub policy: GuestPolicy,
    /// The lower of REPORTED_TCB, LAUNCH_TCB, COMMITTED_TCB and CURRENT_TCB in each component.
    pub tcb: Tcb,
    /// The report's 64-byte CHIP_ID. On Turin the hwID is its first 8 bytes and the rest are zero.
    pub chip_id: Vec<u8>,
}

/// Verifies a raw report and its DER VCEK against the pinned AMD roots and `expect`.
pub fn verify(report: &[u8], vcek_der: &[u8], expect: &Expectations<'_>) -> Result<Verified> {
    verify_with_roots(report, vcek_der, expect, &Roots::pinned()?)
}

/// [`verify`] against the given roots. Production callers pass [`Roots::pinned`].
pub fn verify_with_roots(
    report: &[u8],
    vcek_der: &[u8],
    expect: &Expectations<'_>,
    roots: &Roots,
) -> Result<Verified> {
    let report = Report::from_bytes(report)?;
    let vcek = Vcek::from_der(vcek_der)?;

    // 1-2. VCEK -> pinned ASK and ARK, the report signature, and TCB and chip ID vs the VCEK.
    let product = vcek.chain_to(roots)?;
    report.verify_signature(&vcek)?;
    report.check_matches_vcek(&vcek, product)?;
    if let Some(cpu) = report.cpu()
        && cpu.product() != Some(product)
    {
        return Err(Error::Report(format!(
            "report CPU family {:#x} model {:#x} does not match {product}",
            cpu.family, cpu.model
        )));
    }

    // 3. The TCB minimum, for REPORTED, LAUNCH, COMMITTED and CURRENT TCB.
    for actual in [
        report.reported_tcb()?,
        report.launch_tcb()?,
        report.committed_tcb()?,
        report.current_tcb()?,
    ] {
        if !actual.meets(&expect.min_tcb) {
            return Err(Error::TcbTooLow {
                actual,
                minimum: expect.min_tcb,
            });
        }
    }

    // 4. REPORT_DATA. The caller checks the binding doc against the TLS session.
    if report.report_data() != &expect.report_data {
        return Err(Error::ReportData);
    }

    // 6. MEASUREMENT in the allowlist.
    let entry = expect.allowlist.lookup(report.measurement())?;

    // 7. Policy equal to the release's, HOST_DATA and VMPL.
    let policy = report.policy();
    policy.check_confidential()?;
    if policy != entry.policy {
        return Err(Error::Policy(format!(
            "{policy} is not the {} policy {}",
            entry.release, entry.policy
        )));
    }
    if report.host_data() != &expect.host_data {
        return Err(Error::HostData {
            actual: hex::encode(report.host_data()),
            expected: hex::encode(expect.host_data),
        });
    }
    if report.vmpl() != expect.vmpl {
        return Err(Error::Vmpl {
            actual: report.vmpl(),
            expected: expect.vmpl,
        });
    }

    Ok(Verified {
        product,
        cpu: report.cpu(),
        release: entry.release.clone(),
        measurement: *report.measurement(),
        policy,
        tcb: report.lowest_tcb()?,
        chip_id: report.chip_id().to_vec(),
    })
}
