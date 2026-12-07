//! [`DerivedKeySource`] and [`ReportSource`] over /dev/sev-guest. The derived key uses a
//! direct ioctl, because the `sev` crate cannot set KEY_SEL. Reports use the `sev` crate.

use std::fs::File;
use std::os::fd::AsRawFd as _;
use std::sync::Mutex;

use sev::firmware::guest::Firmware;
use sev::firmware::host::CertType;
use zeroize::Zeroizing;

use crate::snp::{DerivedKeySource, Evidence, KeyRequest, ReportSource};
use crate::{Error, Result};

const DEVICE: &str = "/dev/sev-guest";
/// `_IOWR('S', 0x1, struct snp_guest_request_ioctl)` from linux/sev-guest.h.
const SNP_GET_DERIVED_KEY: libc::Ioctl = 0xc020_5301_u32 as libc::Ioctl;

/// `struct snp_guest_request_ioctl`.
#[repr(C)]
struct GuestRequest {
    msg_version: u8,
    req_data: u64,
    resp_data: u64,
    exitinfo2: u64,
}

/// `struct snp_derived_key_req`, message version 1.
#[repr(C)]
struct DerivedKeyReq {
    root_key_select: u32,
    reserved: u32,
    guest_field_select: u64,
    vmpl: u32,
    guest_svn: u32,
    tcb_version: u64,
}

const _: () = assert!(std::mem::size_of::<GuestRequest>() == 32);
const _: () = assert!(std::mem::size_of::<DerivedKeyReq>() == 32);
// _IOWR = (3 << 30) | (size << 16) | (type << 8) | nr.
const _: () =
    assert!(SNP_GET_DERIVED_KEY as u32 == (3 << 30) | (32 << 16) | ((b'S' as u32) << 8) | 1);

/// The SEV-SNP guest device.
pub struct SevGuest {
    device: File,
    firmware: Mutex<Firmware>,
}

impl SevGuest {
    pub fn open() -> Result<Self> {
        let device = File::options()
            .read(true)
            .write(true)
            .open(DEVICE)
            .map_err(|e| Error::Io(DEVICE.into(), e))?;
        let firmware = Firmware::open().map_err(|e| Error::Io(DEVICE.into(), e))?;
        Ok(Self {
            device,
            firmware: Mutex::new(firmware),
        })
    }
}

impl DerivedKeySource for SevGuest {
    fn derived_key(&self, request: &KeyRequest) -> Result<Zeroizing<[u8; 32]>> {
        let mut req = DerivedKeyReq {
            root_key_select: request.root_key_select,
            reserved: 0,
            guest_field_select: request.guest_field_select,
            vmpl: request.vmpl,
            guest_svn: request.guest_svn,
            tcb_version: u64::from_le_bytes(request.tcb_version),
        };
        // MSG_KEY_RSP: STATUS at 0x0, DERIVED_KEY at 0x20.
        let mut resp = Zeroizing::new([0u8; 64]);
        let mut ioctl = GuestRequest {
            msg_version: 1,
            req_data: &mut req as *mut DerivedKeyReq as u64,
            resp_data: resp.as_mut_ptr() as u64,
            exitinfo2: 0,
        };
        // SAFETY: both buffers outlive the call and match the kernel's struct sizes.
        let rc = unsafe {
            libc::ioctl(
                self.device.as_raw_fd(),
                SNP_GET_DERIVED_KEY,
                &mut ioctl as *mut GuestRequest,
            )
        };
        if rc != 0 {
            return Err(Error::Firmware(format!(
                "SNP_GET_DERIVED_KEY: {}, firmware error {:#x}",
                std::io::Error::last_os_error(),
                ioctl.exitinfo2 as u32
            )));
        }
        let status = u32::from_le_bytes(resp[..4].try_into().expect("4 bytes"));
        if status != 0 {
            return Err(Error::Firmware(format!(
                "SNP_GET_DERIVED_KEY status {status:#x}"
            )));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&resp[0x20..0x40]);
        Ok(key)
    }
}

impl ReportSource for SevGuest {
    fn report(&self, report_data: &[u8; 64]) -> Result<Evidence> {
        let mut fw = self
            .firmware
            .lock()
            .map_err(|_| Error::Firmware("guest device lock poisoned".into()))?;
        let (report, certs) = fw
            .get_ext_report(Some(1), Some(*report_data), Some(0))
            .map_err(|e| Error::Firmware(format!("SNP_GET_EXT_REPORT: {e}")))?;
        // An empty table gives an empty VCEK; `endorse` then reads the fw_cfg copy.
        let vcek = certs
            .into_iter()
            .flatten()
            .find(|c| c.cert_type == CertType::VCEK)
            .map(|c| c.data)
            .unwrap_or_default();
        Ok(Evidence { report, vcek })
    }
}
