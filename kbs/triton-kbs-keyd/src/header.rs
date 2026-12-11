//! The two data disk header slots. Slot A is sector 0 and slot B starts at 4 KiB, so they never
//! share a physical block. Each slot: magic `TKBSDISK`, version (u16 LE), reserved (u16, zero),
//! generation (u64 LE, nonzero), blob length (u32 LE), the sealed blob, zero padding.

use crate::{Error, Result};

/// The size of one slot: one sector, so a slot write is a single sector write.
pub const SECTOR: usize = 512;
const MAGIC: &[u8; 8] = b"TKBSDISK";
const VERSION: u16 = 2;
const PREFIX: usize = 8 + 2 + 2 + 8 + 4;
/// The largest sealed blob a slot holds.
pub const MAX_BLOB: usize = SECTOR - PREFIX;

/// A header slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    A,
    B,
}

impl Slot {
    pub const ALL: [Slot; 2] = [Slot::A, Slot::B];

    /// The byte offset of the slot on the raw device.
    pub fn offset(self) -> u64 {
        match self {
            Slot::A => 0,
            Slot::B => 4096,
        }
    }

    pub fn other(self) -> Slot {
        match self {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        }
    }
}

impl std::fmt::Display for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Slot::A => "A",
            Slot::B => "B",
        })
    }
}

/// A parsed, not yet unsealed slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sealed<'a> {
    pub generation: u64,
    pub blob: &'a [u8],
}

/// Encodes a slot sector for `blob` at `generation`.
pub fn encode(generation: u64, blob: &[u8]) -> Result<[u8; SECTOR]> {
    if generation == 0 {
        return Err(Error::Header("generation 0".into()));
    }
    if blob.is_empty() || blob.len() > MAX_BLOB {
        return Err(Error::Header(format!(
            "a sealed blob of {} bytes does not fit",
            blob.len()
        )));
    }
    let len = u32::try_from(blob.len()).map_err(|_| Error::Header("blob length".into()))?;
    let mut out = [0u8; SECTOR];
    out[..8].copy_from_slice(MAGIC);
    out[8..10].copy_from_slice(&VERSION.to_le_bytes());
    out[12..20].copy_from_slice(&generation.to_le_bytes());
    out[20..24].copy_from_slice(&len.to_le_bytes());
    out[PREFIX..PREFIX + blob.len()].copy_from_slice(blob);
    Ok(out)
}

/// Parses a slot sector. An all-zero sector is `None`. Anything else that is not exactly a
/// slot this code wrote is an error.
pub fn decode(raw: &[u8]) -> Result<Option<Sealed<'_>>> {
    let bad = |what: &str| Err(Error::Header(what.into()));
    if raw.len() != SECTOR {
        return bad("the slot is not one sector");
    }
    if raw.iter().all(|&b| b == 0) {
        return Ok(None);
    }
    if &raw[..8] != MAGIC {
        return bad("unknown magic");
    }
    if raw[8..10] != VERSION.to_le_bytes() {
        return bad("unknown version");
    }
    if raw[10..12] != [0, 0] {
        return bad("nonzero reserved field");
    }
    let mut generation = [0u8; 8];
    generation.copy_from_slice(&raw[12..20]);
    let generation = u64::from_le_bytes(generation);
    if generation == 0 {
        return bad("generation 0");
    }
    let mut len = [0u8; 4];
    len.copy_from_slice(&raw[20..24]);
    let len = u32::from_le_bytes(len) as usize;
    if len == 0 || len > MAX_BLOB {
        return bad("blob length out of range");
    }
    let (blob, padding) = raw[PREFIX..].split_at(len);
    if padding.iter().any(|&b| b != 0) {
        return bad("nonzero padding");
    }
    Ok(Some(Sealed { generation, blob }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_at_every_bound() {
        for (generation, len) in [(1, 1), (7, 100), (u64::MAX, MAX_BLOB)] {
            let blob: Vec<u8> = (0..len).map(|i| (i % 251) as u8 + 1).collect();
            let sector = encode(generation, &blob).unwrap();
            let got = decode(&sector).unwrap().unwrap();
            assert_eq!((got.generation, got.blob), (generation, blob.as_slice()));
        }
        assert!(encode(1, &[]).is_err());
        assert!(encode(1, &vec![1; MAX_BLOB + 1]).is_err());
        assert!(encode(0, b"sealed").is_err());
    }

    #[test]
    fn blank_is_none() {
        assert_eq!(decode(&[0; SECTOR]).unwrap(), None);
    }

    #[test]
    fn slots_sit_in_separate_4k_blocks() {
        assert_eq!(Slot::A.offset() / 4096, 0);
        assert_eq!(Slot::B.offset() / 4096, 1);
        assert_eq!(Slot::A.other(), Slot::B);
        assert!(Slot::B.offset() + SECTOR as u64 <= 1 << 20);
    }

    #[test]
    fn truncated_or_oversized_input_fails() {
        let sector = encode(1, b"sealed").unwrap();
        for raw in [&sector[..SECTOR - 1], &sector[..24], &[][..]] {
            assert!(matches!(decode(raw), Err(Error::Header(_))));
        }
        let mut long = sector.to_vec();
        long.push(0);
        assert!(matches!(decode(&long), Err(Error::Header(_))));
    }

    #[test]
    fn bad_fields_fail() {
        let sector = encode(1, b"sealed").unwrap();
        let with = |at: usize, value: u8| {
            let mut s = sector;
            s[at] = value;
            s
        };
        assert!(decode(&with(0, b'X')).is_err(), "magic");
        assert!(decode(&with(8, 1)).is_err(), "version");
        assert!(decode(&with(11, 1)).is_err(), "reserved");
        assert!(decode(&with(12, 0)).is_err(), "generation 0");
        assert!(decode(&with(20, 0)).is_err(), "zero length");
        assert!(decode(&with(21, 2)).is_err(), "length past the sector");
        assert!(decode(&with(23, 0x80)).is_err(), "huge length");
        assert!(decode(&with(SECTOR - 1, 1)).is_err(), "padding");
    }

    #[test]
    fn every_bit_flip_is_caught_or_changes_the_fields() {
        let blob = b"sealed blob";
        let sector = encode(5, blob).unwrap();
        for bit in 0..SECTOR * 8 {
            let mut s = sector;
            s[bit / 8] ^= 1 << (bit % 8);
            match decode(&s) {
                Ok(Some(got)) => {
                    // Only the generation, a longer length that takes in padding, or the blob change.
                    let at = bit / 8;
                    assert!((12..PREFIX + blob.len()).contains(&at), "bit {bit}");
                    assert!(got.generation != 5 || got.blob != blob, "bit {bit}");
                }
                Ok(None) => panic!("bit {bit} blanked the slot"),
                Err(e) => assert!(matches!(e, Error::Header(_)), "bit {bit}: {e}"),
            }
        }
    }
}
