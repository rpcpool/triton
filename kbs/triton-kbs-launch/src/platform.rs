//! The host platform: the product from CPUID, and the chip ID and REPORTED_TCB from `/dev/sev`.

use std::fs::File;
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};

use triton_attest::{Product, Tcb};

use crate::{Result, err};

/// `linux/psp-sev.h`: `_IOWR('S', 0x0, struct sev_issue_cmd)`.
const SEV_ISSUE_CMD: u32 = 0xC010_5300;
const SEV_GET_ID2: u32 = 8;
const SNP_PLATFORM_STATUS: u32 = 9;

/// `struct sev_issue_cmd`.
#[repr(C, packed)]
struct IssueCmd {
    cmd: u32,
    data: u64,
    error: u32,
}

/// `struct sev_user_data_get_id2`.
#[repr(C, packed)]
struct GetId2 {
    address: u64,
    length: u32,
}

/// `/dev/sev`, opened read-only. `SEV_GET_ID2` and `SNP_PLATFORM_STATUS` need no write access.
pub struct Platform {
    file: File,
    path: PathBuf,
}

impl Platform {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).map_err(|e| err!("open {}: {e}", path.display()))?;
        Ok(Self {
            file,
            path: path.to_owned(),
        })
    }

    fn issue(&self, cmd: u32, data: *mut u8) -> Result<()> {
        let mut arg = IssueCmd {
            cmd,
            data: data as u64,
            error: 0,
        };
        // SAFETY: `arg` and the buffer behind `data` live across the call and have the sizes the
        // kernel expects for `cmd`.
        let rc = unsafe {
            libc::ioctl(
                self.file.as_raw_fd(),
                SEV_ISSUE_CMD as _,
                &mut arg as *mut IssueCmd,
            )
        };
        if rc < 0 {
            let e = std::io::Error::last_os_error();
            let error = arg.error;
            return Err(err!(
                "{} command {cmd}: {e}, firmware error {error:#x}",
                self.path.display()
            ));
        }
        Ok(())
    }

    /// Socket 1's 64-byte chip ID. SNP reports carry this one.
    pub fn chip_id(&self) -> Result<[u8; 64]> {
        let mut ids = [0u8; 128];
        let mut get = GetId2 {
            address: ids.as_mut_ptr() as u64,
            length: ids.len() as u32,
        };
        self.issue(SEV_GET_ID2, (&mut get as *mut GetId2).cast())?;
        Ok(ids[..64].try_into().expect("64 bytes"))
    }

    /// The raw REPORTED_TCB_VERSION: the u64 at offset 24 of `sev_user_data_snp_status`.
    pub fn reported_tcb(&self) -> Result<[u8; 8]> {
        let mut status = [0u8; 32];
        self.issue(SNP_PLATFORM_STATUS, status.as_mut_ptr())?;
        Ok(status[24..32].try_into().expect("8 bytes"))
    }
}

/// The CPU family, model and stepping from CPUID leaf 1, with the extended fields applied.
pub fn cpu_signature() -> (u32, u32, u32) {
    #[cfg(target_arch = "x86_64")]
    #[allow(unused_unsafe)]
    // SAFETY: CPUID leaf 1 exists on every x86_64 CPU.
    let eax = unsafe { core::arch::x86_64::__cpuid(1) }.eax;
    #[cfg(not(target_arch = "x86_64"))]
    let eax = 0;
    signature(eax)
}

fn signature(eax: u32) -> (u32, u32, u32) {
    let stepping = eax & 0xf;
    let base_model = (eax >> 4) & 0xf;
    let base_family = (eax >> 8) & 0xf;
    let (family, model) = if base_family == 0xf {
        (
            base_family + ((eax >> 20) & 0xff),
            (((eax >> 16) & 0xf) << 4) | base_model,
        )
    } else {
        (base_family, base_model)
    };
    (family, model, stepping)
}

/// The SEV-SNP product for a CPU family and model. Unknown models fail, so a new product line
/// never gets another product's VCEK URL or TCB layout.
pub fn product_of(family: u32, model: u32) -> Result<Product> {
    match (family, model) {
        (0x19, 0x00..=0x0f) => Ok(Product::Milan),
        (0x19, 0x10..=0x1f | 0xa0..=0xaf) => Ok(Product::Genoa),
        (0x1a, 0x00..=0x1f) => Ok(Product::Turin),
        _ => Err(err!(
            "unknown SEV-SNP product: CPU family {family:#x} model {model:#x}"
        )),
    }
}

/// This host's product from CPUID.
pub fn detect_product() -> Result<Product> {
    let (family, model, _) = cpu_signature();
    product_of(family, model)
}

pub fn parse_product(name: &str) -> Result<Product> {
    Product::ALL
        .into_iter()
        .find(|p| p.to_string() == name)
        .ok_or_else(|| err!("--product {name}: expected Genoa, Milan or Turin"))
}

/// The KDS hardware ID: the first 8 bytes of CHIP_ID on Turin, all 64 bytes before.
pub fn hw_id(product: Product, chip_id: &[u8]) -> Result<Vec<u8>> {
    if chip_id.len() != 64 {
        return Err(err!("chip ID is {} bytes", chip_id.len()));
    }
    if chip_id.iter().all(|&b| b == 0) {
        return Err(err!(
            "chip ID is all zeros: the host masks it (MASK_CHIP_ID)"
        ));
    }
    Ok(match product {
        Product::Turin => chip_id[..8].to_vec(),
        _ => chip_id.to_vec(),
    })
}

/// Parses a raw TCB_VERSION in the product's layout.
pub fn parse_tcb(raw: [u8; 8], product: Product) -> Result<Tcb> {
    Tcb::from_raw(raw, product.has_fmc()).map_err(|e| err!("{e}"))
}

/// The TCB part of cache paths, as Trustee's offline store names VCEK files.
pub fn tcb_prefix(tcb: &Tcb) -> String {
    let mut s = format!(
        "bl{:02}_tee{:02}_snp{:02}_ucode{:02}",
        tcb.bootloader, tcb.tee, tcb.snp, tcb.microcode
    );
    if let Some(fmc) = tcb.fmc {
        s.push_str(&format!("_fmc{fmc:02}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const CHIP: [u8; 64] = {
        let mut c = [0u8; 64];
        let mut i = 0;
        while i < 64 {
            c[i] = i as u8 + 1;
            i += 1;
        }
        c
    };

    #[test]
    fn layouts_match_the_kernel_structs() {
        assert_eq!(std::mem::size_of::<IssueCmd>(), 16);
        assert_eq!(std::mem::size_of::<GetId2>(), 12);
        // _IOWR('S', 0, 16 bytes)
        assert_eq!(SEV_ISSUE_CMD, (3 << 30) | (16 << 16) | ((b'S' as u32) << 8));
    }

    #[test]
    fn signatures_apply_the_extended_fields() {
        // Milan 19h model 01h, Genoa 19h model 11h, Turin 1Ah model 02h and 11h.
        assert_eq!(signature(0x00a0_0f11), (0x19, 0x01, 1));
        assert_eq!(signature(0x00a1_0f11), (0x19, 0x11, 1));
        assert_eq!(signature(0x00b0_0f21), (0x1a, 0x02, 1));
        assert_eq!(signature(0x00b1_0f10), (0x1a, 0x11, 0));
        assert_eq!(signature(0x0000_0623), (0x6, 0x2, 3));
    }

    #[test]
    fn products() {
        assert_eq!(product_of(0x19, 0x01).unwrap(), Product::Milan);
        assert_eq!(product_of(0x19, 0x11).unwrap(), Product::Genoa);
        assert_eq!(product_of(0x19, 0xa0).unwrap(), Product::Genoa);
        assert_eq!(product_of(0x1a, 0x02).unwrap(), Product::Turin);
        assert_eq!(product_of(0x1a, 0x11).unwrap(), Product::Turin);
        // Not every family 1Ah part is Turin, and other families fail.
        for (family, model) in [(0x1a, 0x24), (0x1a, 0x44), (0x19, 0x21), (0x17, 0x31)] {
            assert!(product_of(family, model).is_err(), "{family:#x} {model:#x}");
        }
        assert_eq!(parse_product("Turin").unwrap(), Product::Turin);
        assert!(parse_product("turin").is_err());
    }

    #[test]
    fn hw_ids() {
        assert_eq!(hw_id(Product::Milan, &CHIP).unwrap(), CHIP.to_vec());
        assert_eq!(hw_id(Product::Turin, &CHIP).unwrap(), CHIP[..8].to_vec());
        assert!(
            hw_id(Product::Milan, &[0; 64])
                .unwrap_err()
                .0
                .contains("MASK_CHIP_ID")
        );
        assert!(hw_id(Product::Milan, &CHIP[..8]).is_err());
    }

    #[test]
    fn tcb_parsing_and_prefix() {
        let milan = parse_tcb([3, 0, 0, 0, 0, 0, 8, 115], Product::Milan).unwrap();
        assert_eq!(tcb_prefix(&milan), "bl03_tee00_snp08_ucode115");
        let turin = parse_tcb([1, 2, 0, 5, 0, 0, 0, 9], Product::Turin).unwrap();
        assert_eq!(tcb_prefix(&turin), "bl02_tee00_snp05_ucode09_fmc01");
        assert!(parse_tcb([3, 0, 1, 0, 0, 0, 8, 115], Product::Milan).is_err());
        assert!(parse_tcb([1, 2, 0, 5, 1, 0, 0, 9], Product::Turin).is_err());
    }

    #[test]
    fn a_missing_device_fails_with_its_path() {
        let e = Platform::open(Path::new("/nonexistent/sev")).err().unwrap();
        assert!(e.0.starts_with("open /nonexistent/sev: "), "{e}");
    }
}
