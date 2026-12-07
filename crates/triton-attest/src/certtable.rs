//! The GHCB certificate table: entries of GUID, offset and length, a 24-byte zero terminator,
//! then the DER certificates. The host supplies it, so the parser is strict and bounded, and
//! [`verify`] checks the chain against pinned roots and the report before anything trusts it.

use crate::report::Report;
use crate::roots::{Product, Roots};
use crate::vcek::Vcek;
use crate::{Error, Result};

/// One table entry: a 16-byte GUID, a u32 offset and a u32 length, both little-endian.
pub const ENTRY_LEN: usize = 24;
/// The largest certificate the parser accepts.
pub const MAX_CERT_LEN: usize = 4 * 1024;
/// The largest table the parser accepts: three certificates and four entries.
pub const MAX_TABLE_LEN: usize = 4 * ENTRY_LEN + 3 * MAX_CERT_LEN;

/// GUIDs in RFC 4122 byte order, as the `sev` crate and the GHCB specification write them.
pub const GUID_ARK: [u8; 16] = guid("c0b406a4a803495297433fb6014cd0ae");
pub const GUID_ASK: [u8; 16] = guid("4ab7b379bbac4fe4a02f05aef327c782");
pub const GUID_VCEK: [u8; 16] = guid("63da758de6644564adc5f4b93be8accd");

const fn guid(hex: &str) -> [u8; 16] {
    let h = hex.as_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = (nibble(h[2 * i]) << 4) | nibble(h[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("not lowercase hex"),
    }
}

/// The three certificates of a table, as DER.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertTable {
    pub vcek: Vec<u8>,
    pub ask: Vec<u8>,
    pub ark: Vec<u8>,
}

fn err(msg: impl Into<String>) -> Error {
    Error::CertTable(msg.into())
}

impl CertTable {
    /// Parses a table that holds exactly one VCEK, ASK and ARK. The certificates must follow
    /// the terminator back to back in entry order and end the input.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() > MAX_TABLE_LEN {
            return Err(err(format!(
                "{} bytes is more than {MAX_TABLE_LEN}",
                raw.len()
            )));
        }
        let mut entries = Vec::new();
        let mut at = 0;
        loop {
            let entry = raw
                .get(at..at + ENTRY_LEN)
                .ok_or_else(|| err("no zero terminator"))?;
            at += ENTRY_LEN;
            if entry.iter().all(|&b| b == 0) {
                break;
            }
            if entries.len() == 3 {
                return Err(err("more than three entries"));
            }
            let guid: [u8; 16] = entry[..16].try_into().expect("16 bytes");
            let offset = u32::from_le_bytes(entry[16..20].try_into().expect("4 bytes")) as usize;
            let len = u32::from_le_bytes(entry[20..24].try_into().expect("4 bytes")) as usize;
            entries.push((guid, offset, len));
        }
        let (mut vcek, mut ask, mut ark) = (None, None, None);
        for (guid, offset, len) in entries {
            if offset != at {
                return Err(err(format!("certificate at {offset}, expected {at}")));
            }
            if len == 0 || len > MAX_CERT_LEN {
                return Err(err(format!("certificate length {len}")));
            }
            let der = raw
                .get(offset..offset + len)
                .ok_or_else(|| err("certificate past the end"))?
                .to_vec();
            at += len;
            let slot = match guid {
                GUID_VCEK => &mut vcek,
                GUID_ASK => &mut ask,
                GUID_ARK => &mut ark,
                other => return Err(err(format!("unknown GUID {}", hex::encode(other)))),
            };
            if slot.replace(der).is_some() {
                return Err(err(format!("duplicate GUID {}", hex::encode(guid))));
            }
        }
        if at != raw.len() {
            return Err(err(format!("{} trailing bytes", raw.len() - at)));
        }
        match (vcek, ask, ark) {
            (Some(vcek), Some(ask), Some(ark)) => Ok(Self { vcek, ask, ark }),
            _ => Err(err("a VCEK, an ASK and an ARK are required")),
        }
    }

    /// Writes the table in the layout [`CertTable::parse`] accepts: VCEK, ASK, ARK.
    pub fn to_bytes(&self) -> Vec<u8> {
        let certs = [
            (GUID_VCEK, &self.vcek),
            (GUID_ASK, &self.ask),
            (GUID_ARK, &self.ark),
        ];
        let mut out = Vec::new();
        let mut offset = (certs.len() + 1) * ENTRY_LEN;
        for (guid, der) in certs {
            out.extend_from_slice(&guid);
            out.extend_from_slice(&(offset as u32).to_le_bytes());
            out.extend_from_slice(&(der.len() as u32).to_le_bytes());
            offset += der.len();
        }
        out.extend_from_slice(&[0; ENTRY_LEN]);
        for (_, der) in certs {
            out.extend_from_slice(der);
        }
        out
    }

    /// Checks the table for `report`: the VCEK chains to a pinned ASK, the ASK and ARK are the
    /// pinned ones, and the VCEK names the report's chip and REPORTED_TCB and signs the report.
    pub fn verify(&self, report: &Report, roots: &Roots) -> Result<(Vcek, Product)> {
        let vcek = Vcek::from_der(&self.vcek)?;
        let product = vcek.chain_to(roots)?;
        let (ark, ask) = roots.chain_der(product)?;
        if self.ask != ask {
            return Err(err(format!("the ASK is not the pinned {product} ASK")));
        }
        if self.ark != ark {
            return Err(err(format!("the ARK is not the pinned {product} ARK")));
        }
        report.check_matches_vcek(&vcek, product)?;
        report.verify_signature(&vcek)?;
        Ok((vcek, product))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guids_match_the_sev_crate() {
        use sev::firmware::host::CertType;
        for (guid, kind) in [
            (GUID_ARK, CertType::ARK),
            (GUID_ASK, CertType::ASK),
            (GUID_VCEK, CertType::VCEK),
        ] {
            assert_eq!(hex::encode(guid), kind.to_string().replace('-', ""));
        }
    }

    fn table() -> CertTable {
        CertTable {
            vcek: vec![1; 10],
            ask: vec![2; 20],
            ark: vec![3; 30],
        }
    }

    #[test]
    fn round_trips() {
        let raw = table().to_bytes();
        assert_eq!(raw.len(), 4 * ENTRY_LEN + 60);
        assert_eq!(CertTable::parse(&raw).unwrap(), table());
    }

    #[test]
    fn entry_order_is_free() {
        let t = table();
        let mut raw = Vec::new();
        let mut offset = 4 * ENTRY_LEN;
        for (guid, der) in [(GUID_ARK, &t.ark), (GUID_VCEK, &t.vcek), (GUID_ASK, &t.ask)] {
            raw.extend_from_slice(&guid);
            raw.extend_from_slice(&(offset as u32).to_le_bytes());
            raw.extend_from_slice(&(der.len() as u32).to_le_bytes());
            offset += der.len();
        }
        raw.extend_from_slice(&[0; ENTRY_LEN]);
        raw.extend_from_slice(&t.ark);
        raw.extend_from_slice(&t.vcek);
        raw.extend_from_slice(&t.ask);
        assert_eq!(CertTable::parse(&raw).unwrap(), t);
    }

    fn rejects(raw: &[u8], want: &str) {
        let e = CertTable::parse(raw).unwrap_err().to_string();
        assert!(e.contains(want), "{e}");
    }

    #[test]
    fn truncated_tables_fail() {
        let raw = table().to_bytes();
        rejects(&[], "no zero terminator");
        rejects(&raw[..3 * ENTRY_LEN + 10], "no zero terminator");
        rejects(&raw[..raw.len() - 1], "past the end");
        rejects(&[0; ENTRY_LEN], "a VCEK, an ASK and an ARK are required");
        let mut extra = raw.clone();
        extra.push(0);
        rejects(&extra, "1 trailing bytes");
    }

    #[test]
    fn wrong_guids_fail() {
        let mut raw = table().to_bytes();
        raw[0] ^= 1;
        rejects(&raw, "unknown GUID");
        let mut dup = table().to_bytes();
        dup[ENTRY_LEN..ENTRY_LEN + 16].copy_from_slice(&GUID_VCEK);
        rejects(&dup, "duplicate GUID");
        // A VLEK is not a VCEK.
        let mut vlek = table().to_bytes();
        vlek[..16].copy_from_slice(&guid("a8074bc2a25a483eaae639c045a0b8a1"));
        rejects(&vlek, "unknown GUID");
    }

    #[test]
    fn oversized_tables_and_certificates_fail() {
        let big = CertTable {
            vcek: vec![1; MAX_CERT_LEN + 1],
            ..table()
        };
        rejects(&big.to_bytes(), "certificate length 4097");
        rejects(&vec![1; MAX_TABLE_LEN + 1], "more than");
        // A fourth non-zero entry.
        let mut four = vec![1; 4 * ENTRY_LEN];
        four.extend_from_slice(&[0; ENTRY_LEN]);
        rejects(&four, "more than three entries");
    }

    #[test]
    fn gaps_overlaps_and_zero_lengths_fail() {
        let mut raw = table().to_bytes();
        // The ASK entry points one byte later than the end of the VCEK.
        raw[ENTRY_LEN + 16] += 1;
        rejects(&raw, "expected");
        let mut zero = table().to_bytes();
        zero[20..24].copy_from_slice(&0u32.to_le_bytes());
        rejects(&zero, "certificate length 0");
    }
}
