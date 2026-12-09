//! The guest VCEK list: VCEKs for the chips that guests attest from, which the launcher passes
//! to the KBS VM in fw_cfg `opt/one.triton/guest-vceks`. All integers are little-endian:
//!
//! ```text
//! magic   8 bytes  "TKBSVCK1"
//! count   u16      1..=MAX_ENTRIES
//! entry   count times: u8 product (1 Milan, 2 Genoa, 3 Turin), u16 length, DER VCEK
//! ```
//!
//! The entries end the input. The host supplies the bytes, so the parser is strict and bounded,
//! and [`verify`] checks each VCEK against the pinned ASK of its product.

use std::collections::BTreeSet;

use crate::certtable::MAX_CERT_LEN;
use crate::roots::{Product, Roots};
use crate::vcek::Vcek;
use crate::{Error, Result};

pub const MAGIC: &[u8; 8] = b"TKBSVCK1";
/// The most VCEKs one list holds.
pub const MAX_ENTRIES: usize = 16;
const HEADER_LEN: usize = 8 + 2;
const ENTRY_HEADER_LEN: usize = 1 + 2;
/// The largest list the parser accepts.
pub const MAX_LEN: usize = HEADER_LEN + MAX_ENTRIES * (ENTRY_HEADER_LEN + MAX_CERT_LEN);

/// One VCEK of the list and the product that the host says it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub product: Product,
    pub der: Vec<u8>,
}

fn err(msg: impl Into<String>) -> Error {
    Error::GuestVceks(msg.into())
}

fn product_code(product: Product) -> u8 {
    match product {
        Product::Milan => 1,
        Product::Genoa => 2,
        Product::Turin => 3,
    }
}

fn product_of(code: u8) -> Result<Product> {
    Product::ALL
        .into_iter()
        .find(|p| product_code(*p) == code)
        .ok_or_else(|| err(format!("unknown product code {code}")))
}

fn check_count(n: usize) -> Result<()> {
    if n == 0 || n > MAX_ENTRIES {
        return Err(err(format!("{n} entries, expected 1 to {MAX_ENTRIES}")));
    }
    Ok(())
}

fn check_der_len(n: usize) -> Result<()> {
    if n == 0 || n > MAX_CERT_LEN {
        return Err(err(format!(
            "a VCEK of {n} bytes, expected 1 to {MAX_CERT_LEN}"
        )));
    }
    Ok(())
}

/// Writes a list. It fails on an empty or oversized list or certificate.
pub fn encode(entries: &[Entry]) -> Result<Vec<u8>> {
    check_count(entries.len())?;
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for e in entries {
        check_der_len(e.der.len())?;
        out.push(product_code(e.product));
        out.extend_from_slice(&(e.der.len() as u16).to_le_bytes());
        out.extend_from_slice(&e.der);
    }
    Ok(out)
}

/// Parses a list. It does not check the certificates; [`verify`] does.
pub fn parse(raw: &[u8]) -> Result<Vec<Entry>> {
    if raw.len() > MAX_LEN {
        return Err(err(format!("{} bytes is more than {MAX_LEN}", raw.len())));
    }
    let rest = raw
        .strip_prefix(MAGIC.as_slice())
        .ok_or_else(|| err("bad magic"))?;
    let take = |rest: &mut &[u8], n: usize| -> Result<Vec<u8>> {
        if rest.len() < n {
            return Err(err("truncated"));
        }
        let (head, tail) = rest.split_at(n);
        *rest = tail;
        Ok(head.to_vec())
    };
    let mut rest = rest;
    let u16_at = |b: Vec<u8>| u16::from_le_bytes([b[0], b[1]]) as usize;
    let count = u16_at(take(&mut rest, 2)?);
    check_count(count)?;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let product = product_of(take(&mut rest, 1)?[0])?;
        let len = u16_at(take(&mut rest, 2)?);
        check_der_len(len)?;
        entries.push(Entry {
            product,
            der: take(&mut rest, len)?,
        });
    }
    if !rest.is_empty() {
        return Err(err(format!("{} bytes after the last entry", rest.len())));
    }
    Ok(entries)
}

/// Checks that each VCEK chains to the pinned ASK of its stated product and that no chip and
/// TCB appears twice. It returns the parsed VCEKs in list order.
pub fn verify(entries: &[Entry], roots: &Roots) -> Result<Vec<Vcek>> {
    let mut seen = BTreeSet::new();
    entries
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let vcek = Vcek::from_der(&e.der).map_err(|x| err(format!("entry {i}: {x}")))?;
            let product = vcek
                .chain_to(roots)
                .map_err(|x| err(format!("entry {i}: {x}")))?;
            if product != e.product {
                return Err(err(format!(
                    "entry {i}: a {product} VCEK listed as {}",
                    e.product
                )));
            }
            if !seen.insert((vcek.hw_id().to_vec(), vcek.tcb().to_raw())) {
                return Err(err(format!("entry {i}: the chip and TCB appear twice")));
            }
            Ok(vcek)
        })
        .collect()
}

/// Parses and verifies a list.
pub fn parse_and_verify(raw: &[u8], roots: &Roots) -> Result<Vec<(Vcek, Vec<u8>)>> {
    let entries = parse(raw)?;
    let vceks = verify(&entries, roots)?;
    Ok(vceks
        .into_iter()
        .zip(entries.into_iter().map(|e| e.der))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;

    const MILAN: &[u8] = include_bytes!("../tests/data/vcek_milan.der");
    const TURIN: &[u8] = include_bytes!("../tests/data/vcek_turin.der");
    const GOLDEN: &[u8] = include_bytes!("../tests/data/test-guest-vceks.bin");

    fn entry(product: Product, der: &[u8]) -> Entry {
        Entry {
            product,
            der: der.to_vec(),
        }
    }

    #[test]
    fn the_golden_list_holds_the_test_vcek() {
        let list = [entry(Product::Milan, testing::VCEK_DER)];
        assert_eq!(encode(&list).unwrap(), GOLDEN);
        let got = parse_and_verify(GOLDEN, &testing::roots()).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1, testing::VCEK_DER);
        assert_eq!(got[0].0.tcb(), testing::TCB);
    }

    #[test]
    fn real_vceks_verify_against_the_pinned_roots() {
        let list = [entry(Product::Milan, MILAN), entry(Product::Turin, TURIN)];
        let raw = encode(&list).unwrap();
        assert_eq!(parse(&raw).unwrap(), list);
        let got = parse_and_verify(&raw, &Roots::pinned().unwrap()).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[1].0.hw_id().len(), 8);
    }

    #[test]
    fn a_wrong_product_fails() {
        let raw = encode(&[entry(Product::Genoa, MILAN)]).unwrap();
        let e = parse_and_verify(&raw, &Roots::pinned().unwrap()).unwrap_err();
        assert!(
            e.to_string().contains("a Milan VCEK listed as Genoa"),
            "{e}"
        );
    }

    #[test]
    fn a_bad_signature_or_foreign_chain_fails() {
        let mut der = MILAN.to_vec();
        let last = der.len() - 1;
        der[last] ^= 1;
        let raw = encode(&[entry(Product::Milan, &der)]).unwrap();
        assert!(parse_and_verify(&raw, &Roots::pinned().unwrap()).is_err());
        // The test chain is not an AMD chain.
        let raw = encode(&[entry(Product::Milan, testing::VCEK_DER)]).unwrap();
        let e = parse_and_verify(&raw, &Roots::pinned().unwrap()).unwrap_err();
        assert!(e.to_string().contains("pinned AMD ARK"), "{e}");
    }

    #[test]
    fn a_duplicate_chip_and_tcb_fails() {
        let raw = encode(&[entry(Product::Milan, MILAN), entry(Product::Milan, MILAN)]).unwrap();
        let e = parse_and_verify(&raw, &Roots::pinned().unwrap()).unwrap_err();
        assert!(e.to_string().contains("appear twice"), "{e}");
    }

    #[test]
    fn malformed_or_oversized_lists_fail() {
        let good = encode(&[entry(Product::Milan, MILAN)]).unwrap();
        let mut bad_product = good.clone();
        bad_product[10] = 9;
        let mut zero = good[..8].to_vec();
        zero.extend([0, 0]);
        let mut extra = good.clone();
        extra.push(0);
        let mut too_many = MAGIC.to_vec();
        too_many.extend((MAX_ENTRIES as u16 + 1).to_le_bytes());
        let mut long_cert = MAGIC.to_vec();
        long_cert.extend([1, 0, 1]);
        long_cert.extend((MAX_CERT_LEN as u16 + 1).to_le_bytes());
        long_cert.extend(vec![0x30; MAX_CERT_LEN + 1]);
        for (raw, why) in [
            (&b""[..], "bad magic"),
            (b"TKBSVCK0\x01\x00", "bad magic"),
            (&good[..good.len() - 1], "truncated"),
            (&good[..9], "truncated"),
            (&bad_product, "unknown product"),
            (&zero, "0 entries"),
            (&too_many, "17 entries"),
            (&extra, "after the last entry"),
            (&long_cert, "4097 bytes"),
            (&vec![0u8; MAX_LEN + 1], "more than"),
        ] {
            let e = parse(raw).unwrap_err().to_string();
            assert!(e.contains(why), "{why}: {e}");
        }
        assert!(encode(&[]).is_err());
        assert!(encode(&[entry(Product::Milan, &[0x30; MAX_CERT_LEN + 1])]).is_err());
        let list: Vec<_> = (0..=MAX_ENTRIES)
            .map(|_| entry(Product::Milan, MILAN))
            .collect();
        assert!(encode(&list).is_err());
    }
}
