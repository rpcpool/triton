//! TCB_VERSION components and the minimum check.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::roots::Product;

/// The CPU family and model that a report names, with the extended fields applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cpu {
    pub family: u8,
    pub model: u8,
}

impl Cpu {
    /// The SEV-SNP product. An unknown model has none, so it never gets another product's floor,
    /// VCEK URL or TCB layout.
    pub fn product(self) -> Option<Product> {
        match (self.family, self.model) {
            (0x19, 0x00..=0x0f) => Some(Product::Milan),
            (0x19, 0x10..=0x1f | 0xa0..=0xaf) => Some(Product::Genoa),
            (0x1a, 0x00..=0x1f) => Some(Product::Turin),
            _ => None,
        }
    }

    /// Zen 4c EPYC. Its VCEK chains to the Genoa ASK, and its microcode SVNs count separately.
    fn is_zen4c(self) -> bool {
        self.family == 0x19 && (0xa0..=0xaf).contains(&self.model)
    }
}

/// The lowest TCB for every KBS VM and machine. `true` marks Zen 4c. Genoa has microcode 0x0a101158
/// or 0x0aa0021c with SEV FW 1.58.04 (AMD-SB-3059), Turin 0x0b00217b with SEV FW 1.58.10.
#[rustfmt::skip]
const FLOORS: [(Product, bool, Tcb); 4] = [
    (Product::Milan, false, Tcb { fmc: None, bootloader: 4,  tee: 0, snp: 31, microcode: 222 }),
    (Product::Genoa, false, Tcb { fmc: None, bootloader: 10, tee: 0, snp: 30, microcode: 88 }),
    (Product::Genoa, true,  Tcb { fmc: None, bootloader: 10, tee: 0, snp: 30, microcode: 28 }),
    (Product::Turin, false, Tcb { fmc: None, bootloader: 3,  tee: 2, snp: 8,  microcode: 123 }),
];

/// The floor for `product` on the CPU that the signed report names, or the ordinary row without
/// one. Trustee's claims carry no FMC SVN, so no row has one.
pub fn floor(product: Product, cpu: Option<Cpu>) -> Tcb {
    let zen4c = product == Product::Genoa && cpu.is_some_and(Cpu::is_zen4c);
    FLOORS
        .iter()
        .find(|(p, z, _)| (*p, *z) == (product, zen4c))
        .map(|(_, _, tcb)| *tcb)
        .expect("FLOORS has a row for every product")
}

/// The SVNs in a TCB_VERSION. `fmc` exists on Turin only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Tcb {
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fmc: Option<u8>,
}

impl Tcb {
    /// Every TCB meets it.
    pub const ZERO: Self = Self {
        bootloader: 0,
        tee: 0,
        snp: 0,
        microcode: 0,
        fmc: None,
    };

    /// True when every component is at least the minimum's. A minimum `fmc` needs an `fmc`.
    pub fn meets(&self, minimum: &Tcb) -> bool {
        let fmc_ok = match (self.fmc, minimum.fmc) {
            (_, None) => true,
            (Some(have), Some(need)) => have >= need,
            (None, Some(_)) => false,
        };
        fmc_ok
            && self.bootloader >= minimum.bootloader
            && self.tee >= minimum.tee
            && self.snp >= minimum.snp
            && self.microcode >= minimum.microcode
    }

    /// The lower value of each component. `fmc` stays only when both have one.
    pub fn lowest(&self, other: &Tcb) -> Tcb {
        Tcb {
            bootloader: self.bootloader.min(other.bootloader),
            tee: self.tee.min(other.tee),
            snp: self.snp.min(other.snp),
            microcode: self.microcode.min(other.microcode),
            fmc: self.fmc.zip(other.fmc).map(|(a, b)| a.min(b)),
        }
    }

    /// Parses a raw 8-byte TCB_VERSION. It rejects nonzero reserved bytes.
    /// Pre-Turin: 0 bootloader, 1 tee, 2..6 reserved, 6 snp, 7 microcode.
    /// Turin: 0 fmc, 1 bootloader, 2 tee, 3 snp, 4..7 reserved, 7 microcode.
    pub fn from_raw(raw: [u8; 8], turin: bool) -> crate::Result<Self> {
        let (tcb, reserved) = if turin {
            let tcb = Self {
                fmc: Some(raw[0]),
                bootloader: raw[1],
                tee: raw[2],
                snp: raw[3],
                microcode: raw[7],
            };
            (tcb, &raw[4..7])
        } else {
            let tcb = Self {
                fmc: None,
                bootloader: raw[0],
                tee: raw[1],
                snp: raw[6],
                microcode: raw[7],
            };
            (tcb, &raw[2..6])
        };
        if reserved.iter().any(|&b| b != 0) {
            return Err(crate::Error::Report(format!(
                "TCB_VERSION {} has nonzero reserved bytes",
                hex::encode(raw)
            )));
        }
        Ok(tcb)
    }

    /// The raw 8-byte TCB_VERSION. `fmc` selects the Turin layout.
    pub fn to_raw(&self) -> [u8; 8] {
        match self.fmc {
            Some(fmc) => [
                fmc,
                self.bootloader,
                self.tee,
                self.snp,
                0,
                0,
                0,
                self.microcode,
            ],
            None => [
                self.bootloader,
                self.tee,
                0,
                0,
                0,
                0,
                self.snp,
                self.microcode,
            ],
        }
    }

    pub(crate) fn from_sev(tcb: &sev::firmware::host::TcbVersion) -> Option<Self> {
        Some(Self {
            bootloader: tcb.bootloader?,
            tee: tcb.tee,
            snp: tcb.snp,
            microcode: tcb.microcode?,
            fmc: tcb.fmc,
        })
    }
}

impl fmt::Display for Tcb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "bl={} tee={} snp={} ucode={}",
            self.bootloader, self.tee, self.snp, self.microcode
        )?;
        if let Some(fmc) = self.fmc {
            write!(f, " fmc={fmc}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_floors_are_pinned() {
        let row = |p, model| {
            let family = if p == Product::Turin { 0x1a } else { 0x19 };
            let t = floor(p, model);
            assert_eq!(t, floor(p, model.or(Some(Cpu { family, model: 0 }))));
            (t.fmc, t.bootloader, t.tee, t.snp, t.microcode)
        };
        assert_eq!(row(Product::Milan, None), (None, 4, 0, 31, 222));
        assert_eq!(row(Product::Genoa, None), (None, 10, 0, 30, 88));
        assert_eq!(row(Product::Turin, None), (None, 3, 2, 8, 123));
        for (family, model, microcode) in [
            (0x19, 0x11, 88),
            (0x19, 0x9f, 88),
            (0x19, 0xa0, 28),
            (0x19, 0xaf, 28),
            (0x19, 0xb0, 88),
            (0x1a, 0xa0, 88),
        ] {
            let cpu = Some(Cpu { family, model });
            let want = (None, 10, 0, 30, microcode);
            assert_eq!(row(Product::Genoa, cpu), want, "{family:#x} {model:#x}");
            assert_eq!(row(Product::Milan, cpu).4, 222);
        }
    }

    #[test]
    fn a_cpu_names_its_product() {
        let product = |family, model| Cpu { family, model }.product();
        for (family, first, last, want) in [
            (0x19, 0x00, 0x0f, Product::Milan),
            (0x19, 0x10, 0x1f, Product::Genoa),
            (0x19, 0xa0, 0xaf, Product::Genoa),
            (0x1a, 0x00, 0x1f, Product::Turin),
        ] {
            for model in first..=last {
                assert_eq!(product(family, model), Some(want), "{family:#x} {model:#x}");
            }
        }
        for (family, model) in [
            (0x19, 0x20),
            (0x19, 0x9f),
            (0x19, 0xb0),
            (0x1a, 0x20),
            (0x17, 0x31),
        ] {
            assert_eq!(product(family, model), None, "{family:#x} {model:#x}");
        }
    }

    use super::*;

    const BASE: Tcb = Tcb {
        bootloader: 3,
        tee: 0,
        snp: 8,
        microcode: 115,
        fmc: None,
    };

    #[test]
    fn meets_is_per_component() {
        assert!(BASE.meets(&BASE));
        let higher_snp = Tcb { snp: 9, ..BASE };
        assert!(!BASE.meets(&higher_snp));
        // A higher microcode does not make up for a lower SNP SVN.
        let mixed = Tcb {
            snp: 7,
            microcode: 200,
            ..BASE
        };
        assert!(!mixed.meets(&BASE));
    }

    #[test]
    fn raw_round_trips_and_rejects_reserved() {
        let raw = BASE.to_raw();
        assert_eq!(raw, [3, 0, 0, 0, 0, 0, 8, 115]);
        assert_eq!(Tcb::from_raw(raw, false).unwrap(), BASE);
        let turin = Tcb {
            fmc: Some(1),
            ..BASE
        };
        assert_eq!(Tcb::from_raw(turin.to_raw(), true).unwrap(), turin);
        for i in 2..6 {
            let mut bad = raw;
            bad[i] = 1;
            assert!(Tcb::from_raw(bad, false).is_err(), "byte {i}");
        }
        for i in 4..7 {
            let mut bad = turin.to_raw();
            bad[i] = 1;
            assert!(Tcb::from_raw(bad, true).is_err(), "byte {i}");
        }
    }

    #[test]
    fn fmc_minimum_needs_fmc() {
        let min = Tcb {
            fmc: Some(1),
            ..BASE
        };
        assert!(!BASE.meets(&min));
        assert!(
            Tcb {
                fmc: Some(1),
                ..BASE
            }
            .meets(&min)
        );
        assert!(
            !Tcb {
                fmc: Some(0),
                ..BASE
            }
            .meets(&min)
        );
        assert!(
            Tcb {
                fmc: Some(0),
                ..BASE
            }
            .meets(&BASE)
        );
    }
}
