//! The SNP guest policy. Bit numbers follow the SEV-SNP firmware ABI (56860), table "Guest Policy".

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{Error, Result};

/// The 64-bit guest policy from a report or a release manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GuestPolicy(pub u64);

impl GuestPolicy {
    pub const SMT: u64 = 1 << 16;
    pub const RESERVED_ONE: u64 = 1 << 17;
    pub const MIGRATE_MA: u64 = 1 << 18;
    pub const DEBUG: u64 = 1 << 19;
    pub const SINGLE_SOCKET: u64 = 1 << 20;
    pub const CIPHERTEXT_HIDING: u64 = 1 << 24;

    pub fn abi_major(self) -> u8 {
        (self.0 >> 8) as u8
    }

    pub fn abi_minor(self) -> u8 {
        self.0 as u8
    }

    fn has(self, bit: u64) -> bool {
        self.0 & bit != 0
    }

    /// Rejects any policy that allows debug or a migration agent, or lacks reserved bit 17.
    pub fn check_confidential(self) -> Result<()> {
        if self.has(Self::DEBUG) {
            return Err(Error::Policy(format!("{self} allows DEBUG")));
        }
        if self.has(Self::MIGRATE_MA) {
            return Err(Error::Policy(format!("{self} allows MIGRATE_MA")));
        }
        if !self.has(Self::RESERVED_ONE) {
            return Err(Error::Policy(format!(
                "{self} does not set reserved bit 17"
            )));
        }
        Ok(())
    }
}

impl fmt::Display for GuestPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

impl FromStr for GuestPolicy {
    type Err = Error;

    /// Parses the `0x`-prefixed hex form that release manifests use.
    fn from_str(s: &str) -> Result<Self> {
        s.strip_prefix("0x")
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            .map(Self)
            .ok_or_else(|| Error::Policy(format!("{s:?} is not a 0x-prefixed hex policy")))
    }
}

impl Serialize for GuestPolicy {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for GuestPolicy {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase_one_policy_is_confidential() {
        let policy: GuestPolicy = "0x30000".parse().unwrap();
        assert!(policy.has(GuestPolicy::SMT));
        policy.check_confidential().unwrap();
    }

    #[test]
    fn debug_migrate_and_reserved_bit_are_rejected() {
        let base = 0x30000;
        for bad in [
            base | GuestPolicy::DEBUG,
            base | GuestPolicy::MIGRATE_MA,
            base & !GuestPolicy::RESERVED_ONE,
        ] {
            assert!(GuestPolicy(bad).check_confidential().is_err(), "{bad:#x}");
        }
    }

    #[test]
    fn parse_and_display_round_trip() {
        assert_eq!(GuestPolicy(0x30000).to_string(), "0x30000");
        assert!("30000".parse::<GuestPolicy>().is_err());
        assert!("0xzz".parse::<GuestPolicy>().is_err());
    }
}
