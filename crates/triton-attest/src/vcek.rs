//! VCEK certificate parsing: the AMD TCB and hardware-ID extensions, and the chain to a
//! pinned ARK. Extension OIDs follow the AMD VCEK certificate specification (57230).

use sev::certs::snp::{Certificate, Verifiable as _};
use x509_cert::der::asn1::{Ia5StringRef, ObjectIdentifier};
use x509_cert::der::{Decode as _, Encode as _};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

use crate::roots::{Product, Roots};
use crate::tcb::Tcb;
use crate::{Error, Result};

const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const OID_PRODUCT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.2");
const OID_BL_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.1");
const OID_TEE_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.2");
const OID_SNP_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.3");
const OID_UCODE_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.8");
const OID_FMC_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.9");
const OID_HW_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.4");

/// A parsed VCEK. Its fields are trusted only after [`Vcek::chain_to_pinned_root`] succeeds.
#[derive(Debug, Clone)]
pub struct Vcek {
    cert: Certificate,
    product_name: String,
    tcb: Tcb,
    hw_id: Vec<u8>,
    issuer_der: Vec<u8>,
    not_before: u64,
    not_after: u64,
}

impl Vcek {
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let x509 = x509_cert::Certificate::from_der(der).map_err(|e| Error::Vcek(e.to_string()))?;
        // The ASK signature check re-encodes the TBS, so the input must be its own encoding.
        if x509.to_der().ok().as_deref() != Some(der) {
            return Err(Error::Vcek(
                "the certificate is not in canonical DER".into(),
            ));
        }
        if x509.tbs_certificate().signature() != x509.signature_algorithm() {
            return Err(Error::Vcek(
                "the TBS and outer signature algorithms differ".into(),
            ));
        }
        let ext = |oid: ObjectIdentifier, name: &str| -> Result<Option<&[u8]>> {
            let mut matches = x509
                .tbs_certificate()
                .extensions()
                .into_iter()
                .flatten()
                .filter(|e| e.extn_id == oid)
                .map(|e| e.extn_value.as_bytes());
            let first = matches.next();
            if matches.next().is_some() {
                return Err(Error::Vcek(format!("duplicate {name} extension")));
            }
            Ok(first)
        };
        if let Some(raw) = ext(OID_BASIC_CONSTRAINTS, "basicConstraints")? {
            let bc = BasicConstraints::from_der(raw)
                .map_err(|e| Error::Vcek(format!("basicConstraints: {e}")))?;
            if bc.ca {
                return Err(Error::Vcek("VCEK must not be a CA certificate".into()));
            }
        }
        if let Some(raw) = ext(OID_KEY_USAGE, "keyUsage")? {
            let ku = KeyUsage::from_der(raw).map_err(|e| Error::Vcek(format!("keyUsage: {e}")))?;
            if !ku.digital_signature() {
                return Err(Error::Vcek(
                    "VCEK keyUsage must permit digitalSignature".into(),
                ));
            }
        }
        let spl = |oid: ObjectIdentifier, name: &str| -> Result<u8> {
            let raw =
                ext(oid, name)?.ok_or_else(|| Error::Vcek(format!("missing {name} extension")))?;
            u8::from_der(raw).map_err(|e| Error::Vcek(format!("{name}: {e}")))
        };
        let product_name = ext(OID_PRODUCT_NAME, "productName")?
            .ok_or_else(|| Error::Vcek("missing productName extension".into()))
            .and_then(|raw| {
                Ia5StringRef::from_der(raw)
                    .map(|s| s.as_str().to_owned())
                    .map_err(|e| Error::Vcek(format!("productName: {e}")))
            })?;
        let fmc = match ext(OID_FMC_SPL, "fmcSPL")? {
            Some(_) => Some(spl(OID_FMC_SPL, "fmcSPL")?),
            None => None,
        };
        let tcb = Tcb {
            bootloader: spl(OID_BL_SPL, "blSPL")?,
            tee: spl(OID_TEE_SPL, "teeSPL")?,
            snp: spl(OID_SNP_SPL, "snpSPL")?,
            microcode: spl(OID_UCODE_SPL, "ucodeSPL")?,
            fmc,
        };
        // hwID holds the raw chip ID, with no inner DER wrapping.
        let hw_id = ext(OID_HW_ID, "hwID")?
            .ok_or_else(|| Error::Vcek("missing hwID extension".into()))?
            .to_vec();
        let issuer_der = x509
            .tbs_certificate()
            .issuer()
            .to_der()
            .map_err(|e| Error::Vcek(format!("issuer: {e}")))?;
        let validity = x509.tbs_certificate().validity();
        let not_before = validity.not_before.to_unix_duration().as_secs();
        let not_after = validity.not_after.to_unix_duration().as_secs();
        let cert = Certificate::from_der(der).map_err(|e| Error::Vcek(e.to_string()))?;
        if cert.to_der().ok().as_deref() != Some(der) {
            return Err(Error::Vcek(
                "the certificate is not in canonical DER".into(),
            ));
        }
        Ok(Self {
            cert,
            product_name,
            tcb,
            hw_id,
            issuer_der,
            not_before,
            not_after,
        })
    }

    /// Checks that the VCEK certificate validity window covers `now_unix` (Unix seconds).
    pub fn check_validity_at(&self, now_unix: u64) -> Result<()> {
        if now_unix < self.not_before || now_unix > self.not_after {
            return Err(Error::Vcek(format!(
                "VCEK is not valid at unix time {now_unix} (valid {}..={})",
                self.not_before, self.not_after
            )));
        }
        Ok(())
    }

    /// The `productName` extension, for example `Milan-B0` or `Turin`.
    pub fn product_name(&self) -> &str {
        &self.product_name
    }

    /// The TCB that AMD KDS issued this VCEK for.
    pub fn tcb(&self) -> Tcb {
        self.tcb
    }

    /// The hwID extension: 64 bytes on Milan and Genoa, 8 bytes on Turin.
    pub fn hw_id(&self) -> &[u8] {
        &self.hw_id
    }

    /// The 64-byte CHIP_ID of a report from this chip: the hwID, then zeros. A hwID of another
    /// length than `product` defines is an error.
    pub fn chip_id(&self, product: Product) -> Result<[u8; 64]> {
        if self.hw_id.len() != product.hw_id_len() {
            return Err(Error::Vcek(format!(
                "the hwID has {} bytes, and {product} has {}",
                self.hw_id.len(),
                product.hw_id_len()
            )));
        }
        let mut chip = [0u8; 64];
        chip[..self.hw_id.len()].copy_from_slice(&self.hw_id);
        Ok(chip)
    }

    pub fn certificate(&self) -> &Certificate {
        &self.cert
    }

    pub fn to_der(&self) -> Result<Vec<u8>> {
        self.cert.to_der().map_err(|e| Error::Vcek(e.to_string()))
    }

    /// Finds the pinned product whose ASK signs this VCEK. Peer-sent ARK and ASK are ignored.
    pub fn chain_to_pinned_root(&self) -> Result<Product> {
        self.chain_to(&Roots::pinned()?)
    }

    /// Finds the product in `roots` whose ASK signs this VCEK.
    pub fn chain_to(&self, roots: &Roots) -> Result<Product> {
        for (product, chain) in roots.chains() {
            let product = *product;
            if (&chain.ask, &self.cert).verify().is_ok() {
                let ask_der = chain
                    .ask
                    .to_der()
                    .map_err(|e| Error::Vcek(format!("ASK DER: {e}")))?;
                let ask_x509 = x509_cert::Certificate::from_der(&ask_der)
                    .map_err(|e| Error::Vcek(format!("ASK X.509: {e}")))?;
                let ask_subject_der = ask_x509
                    .tbs_certificate()
                    .subject()
                    .to_der()
                    .map_err(|e| Error::Vcek(format!("ASK subject: {e}")))?;
                if self.issuer_der != ask_subject_der {
                    return Err(Error::Vcek(format!(
                        "VCEK issuer does not match the {product} ASK subject"
                    )));
                }
                let prefix = product.to_string();
                let product_ok = self.product_name == prefix
                    || self
                        .product_name
                        .strip_prefix(&prefix)
                        .is_some_and(|rest| rest.starts_with('-'));
                if !product_ok {
                    return Err(Error::Vcek(format!(
                        "productName {} does not match the {product} ASK that signed it",
                        self.product_name
                    )));
                }
                return Ok(product);
            }
        }
        Err(Error::UntrustedVcek)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MILAN_VCEK: &[u8] = include_bytes!("../tests/data/vcek_milan.der");
    const TURIN_VCEK: &[u8] = include_bytes!("../tests/data/vcek_turin.der");

    #[test]
    fn milan_extensions() {
        let vcek = Vcek::from_der(MILAN_VCEK).unwrap();
        assert_eq!(vcek.product_name(), "Milan-B0");
        assert_eq!(
            vcek.tcb(),
            Tcb {
                bootloader: 3,
                tee: 0,
                snp: 8,
                microcode: 0x73,
                fmc: None
            }
        );
        assert_eq!(vcek.hw_id().len(), 64);
        assert_eq!(vcek.chain_to_pinned_root().unwrap(), Product::Milan);
    }

    #[test]
    fn turin_extensions() {
        let vcek = Vcek::from_der(TURIN_VCEK).unwrap();
        assert_eq!(vcek.product_name(), "Turin");
        assert_eq!(vcek.tcb().fmc, Some(0));
        assert_eq!(vcek.tcb().microcode, 9);
        assert_eq!(hex::encode(vcek.hw_id()), "1e550a8ee5cf9f4d");
        assert_eq!(vcek.chain_to_pinned_root().unwrap(), Product::Turin);
    }

    #[test]
    fn tampered_vcek_does_not_chain() {
        let mut der = MILAN_VCEK.to_vec();
        // The first "SEV-Milan" is the issuer CN, so the ASK signature no longer covers it.
        let at = der.windows(9).position(|w| w == b"SEV-Milan").unwrap();
        der[at + 4] = b'X';
        let vcek = Vcek::from_der(&der).unwrap();
        assert!(matches!(
            vcek.chain_to_pinned_root(),
            Err(Error::UntrustedVcek)
        ));
    }

    #[test]
    fn mismatched_signature_algorithms_are_rejected() {
        // RSASSA-PSS with SHA-384 (`...01 0a`): change the outer OID to RSA SHA-384 (`...01 0c`).
        let pss = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
        let last = MILAN_VCEK
            .windows(pss.len())
            .rposition(|w| w == pss)
            .unwrap();
        let mut outer = MILAN_VCEK.to_vec();
        outer[last + 8] = 0x0c;
        let err = Vcek::from_der(&outer).unwrap_err().to_string();
        assert!(err.contains("signature algorithms differ"), "{err}");
    }

    #[test]
    fn non_canonical_der_is_rejected() {
        // blSPL, 1.3.6.1.4.1.3704.1.3.1, with an explicit `critical FALSE`.
        let oid = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x9c, 0x78, 0x01, 0x03, 0x01];
        let der = crate::testing::with_explicit_default(MILAN_VCEK, &oid);
        assert_ne!(der, MILAN_VCEK);
        // The decoder accepts it and re-encodes the signed bytes, so only the guard rejects it.
        let x509 = x509_cert::Certificate::from_der(&der).unwrap();
        assert_eq!(x509.to_der().unwrap(), MILAN_VCEK);
        let err = Vcek::from_der(&der).unwrap_err().to_string();
        assert!(err.contains("not in canonical DER"), "{err}");
    }

    #[test]
    fn der_round_trips() {
        let vcek = Vcek::from_der(MILAN_VCEK).unwrap();
        assert_eq!(vcek.to_der().unwrap(), MILAN_VCEK);
    }

    #[test]
    fn validity_window_is_checked() {
        let vcek = Vcek::from_der(MILAN_VCEK).unwrap();
        // Valid 2023-04-03 to 2030-04-03.
        vcek.check_validity_at(vcek.not_before).unwrap();
        vcek.check_validity_at(vcek.not_after).unwrap();
        assert!(vcek.check_validity_at(vcek.not_before - 1).is_err());
        assert!(vcek.check_validity_at(vcek.not_after + 1).is_err());
    }

    #[test]
    fn duplicate_and_constraint_extensions_are_checked() {
        use x509_cert::der::asn1::OctetString;
        use x509_cert::ext::Extension;
        use x509_cert::ext::pkix::KeyUsages;

        let with_ext = |ext: Extension| -> Vec<u8> {
            crate::testing::with_extension(MILAN_VCEK, &ext.to_der().unwrap())
        };

        // Duplicate blSPL extension is rejected.
        let cert = x509_cert::Certificate::from_der(MILAN_VCEK).unwrap();
        let bl = cert
            .tbs_certificate()
            .extensions()
            .unwrap()
            .iter()
            .find(|e| e.extn_id == OID_BL_SPL)
            .unwrap()
            .clone();
        let dup = with_ext(bl);
        let err = Vcek::from_der(&dup).unwrap_err().to_string();
        assert!(err.contains("duplicate blSPL"), "{err}");

        // BasicConstraints cA=true is rejected; cA=false passes from_der.
        let ca_true = with_ext(Extension {
            extn_id: OID_BASIC_CONSTRAINTS,
            critical: true,
            extn_value: OctetString::new(
                BasicConstraints {
                    ca: true,
                    path_len_constraint: None,
                }
                .to_der()
                .unwrap(),
            )
            .unwrap(),
        });
        let err = Vcek::from_der(&ca_true).unwrap_err().to_string();
        assert!(err.contains("must not be a CA"), "{err}");

        let ca_false = with_ext(Extension {
            extn_id: OID_BASIC_CONSTRAINTS,
            critical: false,
            extn_value: OctetString::new(
                BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                }
                .to_der()
                .unwrap(),
            )
            .unwrap(),
        });
        assert!(Vcek::from_der(&ca_false).is_ok());

        // KeyUsage without digitalSignature is rejected; with digitalSignature passes.
        let no_ds = with_ext(Extension {
            extn_id: OID_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(
                KeyUsage(KeyUsages::KeyEncipherment.into())
                    .to_der()
                    .unwrap(),
            )
            .unwrap(),
        });
        let err = Vcek::from_der(&no_ds).unwrap_err().to_string();
        assert!(err.contains("digitalSignature"), "{err}");

        let with_ds = with_ext(Extension {
            extn_id: OID_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(
                KeyUsage(KeyUsages::DigitalSignature.into())
                    .to_der()
                    .unwrap(),
            )
            .unwrap(),
        });
        assert!(Vcek::from_der(&with_ds).is_ok());
    }

    #[test]
    fn product_name_delimiter_and_issuer_are_checked() {
        let mut vcek = Vcek::from_der(MILAN_VCEK).unwrap();
        vcek.product_name = "MilanFake".into();
        let err = vcek.chain_to_pinned_root().unwrap_err().to_string();
        assert!(err.contains("does not match the Milan ASK"), "{err}");

        let mut vcek = Vcek::from_der(MILAN_VCEK).unwrap();
        vcek.issuer_der.push(0);
        let err = vcek.chain_to_pinned_root().unwrap_err().to_string();
        assert!(err.contains("issuer does not match"), "{err}");
    }
}
