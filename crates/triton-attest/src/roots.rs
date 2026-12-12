//! Pinned AMD ARK and ASK certificates. They come from the `sev` crate's builtin copies of the
//! AMD KDS `cert_chain` files, and an independent SHA-256 pin must match each one.
//! The verifier never trusts an ARK or ASK that a peer sends.

use std::fmt;

use sev::certs::snp::{Certificate, Verifiable as _, builtin, ca};
use sha2::{Digest as _, Sha256};

use crate::{Error, Result};

/// An AMD EPYC product line with SEV-SNP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Product {
    Milan,
    Genoa,
    Turin,
}

impl Product {
    pub const ALL: [Product; 3] = [Product::Milan, Product::Genoa, Product::Turin];

    /// Whether this product's TCB_VERSION carries an FMC SVN (the Turin layout).
    pub fn has_fmc(self) -> bool {
        matches!(self, Product::Turin)
    }

    /// The length of the VCEK hwID: the bytes of CHIP_ID that name the chip. The rest are zero.
    pub fn hw_id_len(self) -> usize {
        match self {
            Product::Milan | Product::Genoa => 64,
            Product::Turin => 8,
        }
    }

    /// The `sev` crate's builtin ARK and ASK PEMs. They count only after [`Product::ca_chain`].
    fn builtin_pems(self) -> (&'static [u8], &'static [u8]) {
        match self {
            Product::Milan => (builtin::milan::ARK, builtin::milan::ASK),
            Product::Genoa => (builtin::genoa::ARK, builtin::genoa::ASK),
            Product::Turin => (builtin::turin::ARK, builtin::turin::ASK),
        }
    }

    /// SHA-256 of the DER ARK and ASK, as `(ark, ask)`.
    pub fn pinned_sha256(self) -> (&'static str, &'static str) {
        match self {
            Product::Milan => (
                "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd",
                "67d303bd3905fd38db8b20e0793699870e7fa612eaad5dec358293fd8c0bac1b",
            ),
            Product::Genoa => (
                "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1",
                "5464738c1546aed5f2cecf1dc98c5c960a92e8913238a61711bc90ec6e828521",
            ),
            Product::Turin => (
                "1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a",
                "5b77ef5fe7a7a004fd9032668fba9d0fda22f88c4442069a479636a6ae3b3185",
            ),
        }
    }

    /// The pinned ARK and ASK, after the hash pin and the ARK -> ASK signatures check out.
    pub fn ca_chain(self) -> Result<ca::Chain> {
        let (ark_pem, ask_pem) = self.builtin_pems();
        self.pinned_chain(ark_pem, ask_pem)
    }

    fn pinned_chain(self, ark_pem: &[u8], ask_pem: &[u8]) -> Result<ca::Chain> {
        let chain = ca::Chain::from_pem(ark_pem, ask_pem)
            .map_err(|e| Error::Root(self, format!("parse: {e}")))?;
        let (ark_pin, ask_pin) = self.pinned_sha256();
        check_pin(self, "ARK", &chain.ark, ark_pin)?;
        check_pin(self, "ASK", &chain.ask, ask_pin)?;
        (&chain)
            .verify()
            .map_err(|e| Error::Root(self, format!("ARK does not sign itself and the ASK: {e}")))?;
        Ok(chain)
    }
}

/// The ARK and ASK chains a verifier accepts, one per product.
#[derive(Debug, Clone)]
pub struct Roots {
    chains: Vec<(Product, ca::Chain)>,
}

impl Roots {
    /// The pinned AMD roots for every product.
    pub fn pinned() -> Result<Self> {
        let chains = Product::ALL
            .into_iter()
            .map(|p| Ok((p, p.ca_chain()?)))
            .collect::<Result<_>>()?;
        Ok(Self { chains })
    }

    /// Unpinned roots for tests that cannot use the AMD chain. The ARK must sign itself and the ASK.
    #[cfg(feature = "testing")]
    pub fn unpinned(product: Product, ark_pem: &[u8], ask_pem: &[u8]) -> Result<Self> {
        let chain = ca::Chain::from_pem(ark_pem, ask_pem)
            .map_err(|e| Error::Root(product, format!("parse: {e}")))?;
        (&chain).verify().map_err(|e| {
            Error::Root(
                product,
                format!("ARK does not sign itself and the ASK: {e}"),
            )
        })?;
        Ok(Self {
            chains: vec![(product, chain)],
        })
    }

    /// These roots and the chains of `other`.
    #[cfg(feature = "testing")]
    pub fn and(mut self, other: Roots) -> Self {
        self.chains.extend(other.chains);
        self
    }

    pub(crate) fn chains(&self) -> &[(Product, ca::Chain)] {
        &self.chains
    }

    /// The ARK and ASK for a product, as DER.
    pub fn chain_der(&self, product: Product) -> Result<(Vec<u8>, Vec<u8>)> {
        let (_, chain) = self
            .chains
            .iter()
            .find(|(p, _)| *p == product)
            .ok_or_else(|| Error::Root(product, "no root for this product".into()))?;
        let der = |c: &Certificate| c.to_der().map_err(|e| Error::Root(product, e.to_string()));
        Ok((der(&chain.ark)?, der(&chain.ask)?))
    }
}

impl fmt::Display for Product {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Product::Milan => "Milan",
            Product::Genoa => "Genoa",
            Product::Turin => "Turin",
        })
    }
}

fn check_pin(product: Product, name: &str, cert: &Certificate, pin: &str) -> Result<()> {
    let der = cert
        .to_der()
        .map_err(|e| Error::Root(product, format!("{name} DER: {e}")))?;
    let actual = hex::encode(Sha256::digest(der));
    if actual != pin {
        return Err(Error::Root(
            product,
            format!("{name} sha256 {actual} is not the pinned {pin}"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_roots_load_and_verify() {
        for product in Product::ALL {
            product.ca_chain().unwrap();
        }
    }

    #[test]
    fn pins_reject_other_certificates() {
        let (ark, ask) = Product::Milan.builtin_pems();
        let (genoa_ark, genoa_ask) = Product::Genoa.builtin_pems();
        assert!(Product::Genoa.pinned_chain(ark, ask).is_err());
        assert!(Product::Milan.pinned_chain(genoa_ark, genoa_ask).is_err());
        assert!(Product::Milan.pinned_chain(ark, genoa_ask).is_err());
        let test_ark = include_bytes!("../tests/data/test-ark.pem");
        let test_ask = include_bytes!("../tests/data/test-ask.pem");
        let err = Product::Milan.pinned_chain(test_ark, test_ask).unwrap_err();
        assert!(matches!(err, Error::Root(Product::Milan, _)), "{err}");
    }

    #[test]
    fn roots_of_different_products_do_not_cross_sign() {
        let milan = Product::Milan.ca_chain().unwrap();
        let genoa = Product::Genoa.ca_chain().unwrap();
        assert!((&milan.ark, &genoa.ask).verify().is_err());
    }
}
