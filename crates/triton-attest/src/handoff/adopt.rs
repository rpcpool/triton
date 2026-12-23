//! The adoption file: what a receiver needs at its first boot on the data disk. The file is
//! `TKBSADPT`, the seal length (u32 LE), the transfer seal, then the chain JSON. The seal opens
//! on the chip and under the build of the receiver alone, so the file holds no secret.

use super::bad;
use super::chain::{Chain, MAX_CHAIN_LEN};
use crate::Result;

const MAGIC: &[u8; 8] = b"TKBSADPT";
/// The largest transfer seal: one that a slot of the data disk header holds.
pub const MAX_SEAL: usize = 488;
/// The largest adoption file.
pub const MAX_LEN: usize = MAGIC.len() + 4 + MAX_SEAL + MAX_CHAIN_LEN;

/// A parsed adoption file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adopt {
    pub seal: Vec<u8>,
    pub chain: Chain,
}

impl Adopt {
    pub fn encode(seal: &[u8], chain: &Chain) -> Result<Vec<u8>> {
        if seal.is_empty() || seal.len() > MAX_SEAL {
            return bad("the transfer seal does not fit");
        }
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&(seal.len() as u32).to_le_bytes());
        out.extend_from_slice(seal);
        out.extend_from_slice(&chain.to_json()?);
        Ok(out)
    }

    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() > MAX_LEN {
            return bad("the adoption file is too long");
        }
        let Some((MAGIC, rest)) = raw.split_first_chunk::<8>() else {
            return bad("the adoption file has an unknown magic");
        };
        let Some((len, rest)) = rest.split_first_chunk::<4>() else {
            return bad("the adoption file is truncated");
        };
        let len = u32::from_le_bytes(*len) as usize;
        if len == 0 || len > MAX_SEAL {
            return bad("the transfer seal length is out of range");
        }
        let Some((seal, chain)) = rest.split_at_checked(len) else {
            return bad("the adoption file is truncated");
        };
        Ok(Self {
            seal: seal.to_vec(),
            chain: Chain::from_json(chain)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_round_trips_and_a_damaged_one_fails() {
        let chain = Chain {
            genesis: [7; 64],
            records: Vec::new(),
        };
        let raw = Adopt::encode(&[1, 2, 3], &chain).unwrap();
        let parsed = Adopt::parse(&raw).unwrap();
        assert_eq!(
            (parsed.seal.as_slice(), parsed.chain),
            (&[1, 2, 3][..], chain.clone())
        );
        assert!(Adopt::encode(&[], &chain).is_err());
        assert!(Adopt::encode(&[1; MAX_SEAL + 1], &chain).is_err());
        for cut in [0, 7, 11, 13, raw.len() - 1] {
            assert!(Adopt::parse(&raw[..cut]).is_err(), "{cut}");
        }
        let mut other = raw.clone();
        other[0] ^= 1;
        assert!(Adopt::parse(&other).is_err());
        let mut long = raw;
        long[8..12].copy_from_slice(&489u32.to_le_bytes());
        assert!(Adopt::parse(&long).is_err());
    }
}
