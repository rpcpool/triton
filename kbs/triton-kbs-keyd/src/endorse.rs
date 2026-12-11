//! The VCEK that signs this VM's reports. The release takes it from the GHCB certificate table
//! that the launcher puts in fw_cfg; test sources may carry one with each report. Both are host
//! input: the init checks the VCEK against the pinned roots and a fresh report.

use std::io::Read as _;
use std::sync::Arc;

use triton_attest::certtable::MAX_TABLE_LEN;
use triton_attest::{CertTable, Product, Report, Roots, Vcek};

use crate::snp::{Evidence, ReportSource};
use crate::{Error, Result};

/// The fw_cfg file `opt/one.triton/snp-certs` as the kernel's qemu_fw_cfg driver shows it.
pub const FW_CFG_CERTS: &str = "/sys/firmware/qemu_fw_cfg/by_name/opt/one.triton/snp-certs/raw";

/// The fw_cfg file `opt/one.triton/guest-vceks`: VCEKs for the chips that guests attest from.
pub const FW_CFG_GUEST_VCEKS: &str =
    "/sys/firmware/qemu_fw_cfg/by_name/opt/one.triton/guest-vceks/raw";

/// Where the verified VCEK came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    HostTable,
    FwCfg,
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Source::HostTable => "the host certificate table",
            Source::FwCfg => "fw_cfg",
        })
    }
}

/// Reads a fw_cfg certificate table. A missing file is `None`; the size is bounded.
pub fn read_fw_cfg(path: &str) -> Result<Option<Vec<u8>>> {
    read_fw_cfg_bounded(path, MAX_TABLE_LEN)
}

/// Reads at most `limit + 1` bytes of a fw_cfg file, so the parser sees an oversized file.
pub fn read_fw_cfg_bounded(path: &str, limit: usize) -> Result<Option<Vec<u8>>> {
    let io = |e| Error::Io(path.into(), e);
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(e)),
    };
    let mut raw = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(io)?;
    Ok(Some(raw))
}

/// A [`ReportSource`] whose every report is checked against one verified VCEK.
pub struct Endorsed {
    inner: Arc<dyn ReportSource>,
    der: Vec<u8>,
    vcek: Vcek,
    product: Product,
    pub source: Source,
}

impl Endorsed {
    /// Finds the VCEK of a report from `inner`: the source's, else the `fw_cfg` table's. It
    /// fails unless the VCEK chains to `roots`, names the report's chip and TCB and signs it.
    pub fn new(
        inner: Arc<dyn ReportSource>,
        roots: &Roots,
        fw_cfg: &dyn Fn() -> Result<Option<Vec<u8>>>,
    ) -> Result<Self> {
        let evidence = inner.report(&[0; 64])?;
        let report = Report::from_bytes(&evidence.report)?;
        let (der, vcek, product, source) = if evidence.vcek.is_empty() {
            let raw = fw_cfg()?
                .ok_or_else(|| Error::Vcek("fw_cfg opt/one.triton/snp-certs is missing".into()))?;
            let table = CertTable::parse(&raw)?;
            let (vcek, product) = table.verify(&report, roots)?;
            (table.vcek, vcek, product, Source::FwCfg)
        } else {
            let vcek = Vcek::from_der(&evidence.vcek)?;
            let product = vcek.chain_to(roots)?;
            report.check_matches_vcek(&vcek, product)?;
            report.verify_signature(&vcek)?;
            (evidence.vcek, vcek, product, Source::HostTable)
        };
        Ok(Self {
            inner,
            der,
            vcek,
            product,
            source,
        })
    }

    /// The verified VCEK, DER.
    pub fn vcek_der(&self) -> &[u8] {
        &self.der
    }

    pub fn vcek(&self) -> &Vcek {
        &self.vcek
    }

    pub fn product(&self) -> Product {
        self.product
    }
}

impl ReportSource for Endorsed {
    /// A report from the inner source with the verified VCEK. A report that this VCEK does
    /// not sign, for example after the host changed REPORTED_TCB, is an error.
    fn report(&self, report_data: &[u8; 64]) -> Result<Evidence> {
        let evidence = self.inner.report(report_data)?;
        let report = Report::from_bytes(&evidence.report)?;
        report
            .check_matches_vcek(&self.vcek, self.product)
            .and_then(|()| report.verify_signature(&self.vcek))
            .map_err(|e| Error::Vcek(format!("the report does not match the boot VCEK: {e}")))?;
        Ok(Evidence {
            report: evidence.report,
            vcek: self.der.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use triton_attest::testing::{self, ReportFields};

    use super::*;
    use crate::doubles::FakeReports;

    /// Test-signed reports with an empty host certificate table.
    struct NoTable(FakeReports);

    impl ReportSource for NoTable {
        fn report(&self, report_data: &[u8; 64]) -> Result<Evidence> {
            let mut e = self.0.report(report_data)?;
            e.vcek.clear();
            Ok(e)
        }
    }

    fn no_table(fields: ReportFields) -> Arc<dyn ReportSource> {
        Arc::new(NoTable(FakeReports::new(fields)))
    }

    fn table() -> Vec<u8> {
        include_bytes!("../../../crates/triton-attest/tests/data/test-cert-table.bin").to_vec()
    }

    fn endorse(inner: Arc<dyn ReportSource>, raw: Option<Vec<u8>>) -> Result<Endorsed> {
        Endorsed::new(inner, &testing::roots(), &move || Ok(raw.clone()))
    }

    #[test]
    fn the_host_table_vcek_is_used_when_present() {
        let inner = Arc::new(FakeReports::new(ReportFields::default()));
        let e = endorse(inner, None).unwrap();
        assert_eq!(e.source, Source::HostTable);
        assert_eq!(e.vcek_der(), testing::VCEK_DER);
    }

    #[test]
    fn an_empty_host_table_reads_fw_cfg() {
        let e = endorse(no_table(ReportFields::default()), Some(table())).unwrap();
        assert_eq!(e.source, Source::FwCfg);
        assert_eq!(e.vcek_der(), testing::VCEK_DER);
        let evidence = e.report(&[7; 64]).unwrap();
        assert_eq!(evidence.vcek, testing::VCEK_DER);
        assert_eq!(
            Report::from_bytes(&evidence.report).unwrap().report_data(),
            &[7; 64]
        );
    }

    #[test]
    fn no_vcek_anywhere_fails_closed() {
        let err = endorse(no_table(ReportFields::default()), None)
            .err()
            .unwrap();
        assert_eq!(
            err.to_string(),
            "VCEK: fw_cfg opt/one.triton/snp-certs is missing"
        );
    }

    #[test]
    fn a_malformed_fw_cfg_table_fails() {
        let mut raw = table();
        raw.truncate(raw.len() - 1);
        let err = endorse(no_table(ReportFields::default()), Some(raw))
            .err()
            .unwrap();
        assert!(err.to_string().contains("host certificate table"), "{err}");
    }

    #[test]
    fn a_vcek_for_another_tcb_fails() {
        let fields = ReportFields {
            reported_tcb: triton_attest::Tcb {
                snp: testing::TCB.snp + 1,
                ..testing::TCB
            },
            ..ReportFields::default()
        };
        let err = endorse(no_table(fields), Some(table())).err().unwrap();
        assert!(
            matches!(
                err,
                Error::Attest(triton_attest::Error::VcekMismatch {
                    field: "REPORTED_TCB",
                    ..
                })
            ),
            "{err}"
        );
    }

    #[test]
    fn a_vcek_that_does_not_chain_to_the_roots_fails() {
        let real = include_bytes!("../../../crates/triton-attest/tests/data/vcek_milan.der");
        let (ark, ask) = testing::roots().chain_der(Product::Milan).unwrap();
        let raw = CertTable {
            vcek: real.to_vec(),
            ask,
            ark,
        }
        .to_bytes();
        let err = endorse(no_table(ReportFields::default()), Some(raw))
            .err()
            .unwrap();
        assert!(
            matches!(err, Error::Attest(triton_attest::Error::UntrustedVcek)),
            "{err}"
        );
    }

    #[test]
    fn a_foreign_ask_or_ark_in_the_table_fails() {
        let mut parsed = CertTable::parse(&table()).unwrap();
        let (real_ark, real_ask) = Roots::pinned().unwrap().chain_der(Product::Milan).unwrap();
        parsed.ask = real_ask;
        let err = endorse(no_table(ReportFields::default()), Some(parsed.to_bytes()))
            .err()
            .unwrap();
        assert!(
            err.to_string().contains("the ASK is not the pinned"),
            "{err}"
        );
        let mut parsed = CertTable::parse(&table()).unwrap();
        parsed.ark = real_ark;
        let err = endorse(no_table(ReportFields::default()), Some(parsed.to_bytes()))
            .err()
            .unwrap();
        assert!(
            err.to_string().contains("the ARK is not the pinned"),
            "{err}"
        );
    }

    #[test]
    fn a_report_signed_by_another_key_fails() {
        struct Tampered(FakeReports);
        impl ReportSource for Tampered {
            fn report(&self, report_data: &[u8; 64]) -> Result<Evidence> {
                let mut e = self.0.report(report_data)?;
                // REPORT_DATA is signed; changing it after signing breaks the signature.
                e.report[0x50] ^= 1;
                e.vcek.clear();
                Ok(e)
            }
        }
        let inner = Arc::new(Tampered(FakeReports::new(ReportFields::default())));
        let err = endorse(inner, Some(table())).err().unwrap();
        assert!(
            matches!(err, Error::Attest(triton_attest::Error::BadSignature)),
            "{err}"
        );
    }

    #[test]
    fn a_later_report_for_another_tcb_is_refused() {
        let reports = Arc::new(NoTable(FakeReports::new(ReportFields::default())));
        let e = endorse(reports.clone(), Some(table())).unwrap();
        reports.0.fields.lock().unwrap().reported_tcb.microcode += 1;
        let err = e.report(&[0; 64]).unwrap_err();
        assert!(
            err.to_string()
                .starts_with("VCEK: the report does not match the boot VCEK"),
            "{err}"
        );
    }

    #[test]
    fn read_fw_cfg_handles_missing_and_oversized_files() {
        assert!(read_fw_cfg("/nonexistent/triton/raw").unwrap().is_none());
        let path = std::env::temp_dir().join(format!("fw-cfg-{}", std::process::id()));
        std::fs::write(&path, vec![1; MAX_TABLE_LEN + 100]).unwrap();
        let raw = read_fw_cfg(path.to_str().unwrap()).unwrap().unwrap();
        assert_eq!(raw.len(), MAX_TABLE_LEN + 1);
        assert!(CertTable::parse(&raw).is_err());
        std::fs::remove_file(path).unwrap();
    }
}
