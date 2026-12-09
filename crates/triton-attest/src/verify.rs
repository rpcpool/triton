//! The full check of a KBS report, in the order the design lists it. Both the CLI (aTLS,
//! evidence endpoint) and the KBS (peer handoff) call [`verify`].

use crate::allowlist::{Allowlist, Revocations};
use crate::policy::GuestPolicy;
use crate::report::Report;
use crate::roots::{Product, Roots};
use crate::tcb::Tcb;
use crate::vcek::Vcek;
use crate::{Error, Result};

/// What a verifier requires of a report beyond a valid AMD signature.
#[derive(Debug, Clone)]
pub struct Expectations<'a> {
    /// The published TCB minimum.
    pub min_tcb: Tcb,
    /// The signature-checked allowlist and revocations.
    pub allowlist: &'a Allowlist,
    pub revocations: &'a Revocations,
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
    pub release: String,
    pub measurement: [u8; 48],
    pub policy: GuestPolicy,
    pub tcb: Tcb,
    pub chip_id: Vec<u8>,
}

/// What a report says about its origin, for a caller that trusts the REPORT_DATA value itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub product: Product,
    pub measurement: [u8; 48],
    pub tcb: Tcb,
    pub chip_id: Vec<u8>,
}

/// Checks only the VCEK chain to `roots`, the report signature and REPORT_DATA. It applies no
/// allowlist, revocation list, TCB minimum or policy, so it never authorizes a running KBS.
pub fn verify_origin(
    report: &[u8],
    vcek_der: &[u8],
    report_data: &[u8; 64],
    roots: &Roots,
) -> Result<Origin> {
    let report = Report::from_bytes(report)?;
    let vcek = Vcek::from_der(vcek_der)?;
    let product = vcek.chain_to(roots)?;
    report.verify_signature(&vcek)?;
    report.check_matches_vcek(&vcek, product)?;
    if report.report_data() != report_data {
        return Err(Error::ReportData);
    }
    Ok(Origin {
        product,
        measurement: *report.measurement(),
        tcb: report.reported_tcb()?,
        chip_id: vcek.hw_id().to_vec(),
    })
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

    // 3. The TCB minimum.
    let tcb = report.reported_tcb()?;
    if !tcb.meets(&expect.min_tcb) {
        return Err(Error::TcbTooLow {
            actual: tcb,
            minimum: expect.min_tcb,
        });
    }

    // 4. REPORT_DATA. The caller checks the binding doc against the TLS session.
    if report.report_data() != &expect.report_data {
        return Err(Error::ReportData);
    }

    // 6. MEASUREMENT in the allowlist and not revoked.
    let entry = expect
        .allowlist
        .lookup(report.measurement(), expect.revocations)?;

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
        release: entry.release.clone(),
        measurement: *report.measurement(),
        policy,
        tcb,
        chip_id: vcek.hw_id().to_vec(),
    })
}
