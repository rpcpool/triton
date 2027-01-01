//! [`DerivedKeySource`] and [`ReportSource`] over /dev/sev-guest, with direct ioctls.
//! Reports use SNP_GET_REPORT, so no host certificate table is parsed; the VCEK comes from fw_cfg.

use std::fs::File;
use std::os::fd::AsRawFd as _;

use triton_attest::report::REPORT_LEN;
use zeroize::Zeroizing;

use crate::snp::{DerivedKeySource, Evidence, KeyRequest, ReportSource};
use crate::{Error, Result};

/// The guest device. Only root may open it.
pub const DEVICE: &str = "/dev/sev-guest";
/// `_IOWR('S', 0x1, struct snp_guest_request_ioctl)` from linux/sev-guest.h.
const SNP_GET_DERIVED_KEY: libc::Ioctl = 0xc020_5301_u32 as libc::Ioctl;
/// `_IOWR('S', 0x0, struct snp_guest_request_ioctl)` from linux/sev-guest.h.
const SNP_GET_REPORT: libc::Ioctl = 0xc020_5300_u32 as libc::Ioctl;
/// `struct snp_report_resp`: the kernel copies this many bytes of MSG_REPORT_RSP.
const REPORT_RESP_LEN: usize = 4000;
/// MSG_REPORT_RSP: STATUS at 0x0, REPORT_SIZE at 0x4, the report at 0x20.
const REPORT_OFFSET: usize = 0x20;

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
const _: () = assert!(std::mem::size_of::<ReportReq>() == 96);
const _: () = assert!(SNP_GET_REPORT as u32 == (3 << 30) | (32 << 16) | ((b'S' as u32) << 8));
// _IOWR = (3 << 30) | (size << 16) | (type << 8) | nr.
const _: () =
    assert!(SNP_GET_DERIVED_KEY as u32 == (3 << 30) | (32 << 16) | ((b'S' as u32) << 8) | 1);

/// `struct snp_report_req`.
#[repr(C)]
struct ReportReq {
    user_data: [u8; 64],
    vmpl: u32,
    reserved: [u8; 28],
}

/// The SEV-SNP guest device.
pub struct SevGuest {
    device: File,
}

impl SevGuest {
    pub fn open() -> Result<Self> {
        let device = File::options()
            .read(true)
            .write(true)
            .open(DEVICE)
            .map_err(|e| Error::Io(DEVICE.into(), e))?;
        Ok(Self { device })
    }

    /// Sends one guest request and fails on an ioctl or firmware error.
    fn request<Req>(
        &self,
        nr: libc::Ioctl,
        name: &str,
        req: &mut Req,
        resp: &mut [u8],
    ) -> Result<()> {
        let mut ioctl = GuestRequest {
            msg_version: 1,
            req_data: req as *mut Req as u64,
            resp_data: resp.as_mut_ptr() as u64,
            exitinfo2: 0,
        };
        // SAFETY: both buffers outlive the call and are at least the kernel's struct sizes.
        let rc =
            unsafe { libc::ioctl(self.device.as_raw_fd(), nr, &mut ioctl as *mut GuestRequest) };
        if rc != 0 {
            return Err(Error::Firmware(format!(
                "{name}: {}, firmware error {:#x}",
                std::io::Error::last_os_error(),
                ioctl.exitinfo2 as u32
            )));
        }
        let status = u32::from_le_bytes(resp[..4].try_into().expect("4 bytes"));
        if status != 0 {
            return Err(Error::Firmware(format!("{name} status {status:#x}")));
        }
        Ok(())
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
        self.request(
            SNP_GET_DERIVED_KEY,
            "SNP_GET_DERIVED_KEY",
            &mut req,
            resp.as_mut(),
        )?;
        key_from_response(&resp)
    }
}

/// Extracts the 32-byte derived key from a MSG_KEY_RSP, refusing an all-zero key.
pub fn key_from_response(resp: &[u8; 64]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&resp[0x20..0x40]);
    if key.iter().all(|&b| b == 0) {
        return Err(Error::Firmware(
            "SNP_GET_DERIVED_KEY returned an all-zero key".into(),
        ));
    }
    Ok(key)
}

impl ReportSource for SevGuest {
    /// A VMPL 0 report. The VCEK is empty: [`crate::endorse`] takes it from fw_cfg.
    fn report(&self, report_data: &[u8; 64]) -> Result<Evidence> {
        let mut req = ReportReq {
            user_data: *report_data,
            vmpl: 0,
            reserved: [0; 28],
        };
        let mut resp = vec![0u8; REPORT_RESP_LEN];
        self.request(SNP_GET_REPORT, "SNP_GET_REPORT", &mut req, &mut resp)?;
        Ok(Evidence {
            report: report_from_response(&resp)?.to_vec(),
            vcek: Vec::new(),
        })
    }
}

/// The report in a MSG_REPORT_RSP. REPORT_SIZE must be the SNP report length.
pub fn report_from_response(resp: &[u8]) -> Result<&[u8]> {
    let size = resp
        .get(4..8)
        .map(|b| u32::from_le_bytes(b.try_into().expect("4 bytes")) as usize)
        .ok_or_else(|| Error::Firmware("short SNP_GET_REPORT response".into()))?;
    if size != REPORT_LEN {
        return Err(Error::Firmware(format!(
            "SNP_GET_REPORT report size {size}, expected {REPORT_LEN}"
        )));
    }
    resp.get(REPORT_OFFSET..REPORT_OFFSET + REPORT_LEN)
        .ok_or_else(|| Error::Firmware("short SNP_GET_REPORT response".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_responses_are_bounded() {
        let mut resp = vec![0u8; REPORT_RESP_LEN];
        resp[4..8].copy_from_slice(&(REPORT_LEN as u32).to_le_bytes());
        resp[REPORT_OFFSET] = 7;
        let report = report_from_response(&resp).unwrap();
        assert_eq!(report.len(), REPORT_LEN);
        assert_eq!(report[0], 7);
        for size in [0u32, REPORT_LEN as u32 - 1, REPORT_LEN as u32 + 1, u32::MAX] {
            resp[4..8].copy_from_slice(&size.to_le_bytes());
            assert!(report_from_response(&resp).is_err(), "{size}");
        }
        assert!(report_from_response(&resp[..6]).is_err());
        resp[4..8].copy_from_slice(&(REPORT_LEN as u32).to_le_bytes());
        assert!(report_from_response(&resp[..REPORT_OFFSET + REPORT_LEN - 1]).is_err());
    }

    #[test]
    fn all_zero_derived_key_is_refused() {
        let mut resp = [0u8; 64];
        assert!(matches!(key_from_response(&resp), Err(Error::Firmware(_))));
        resp[0x20] = 1;
        assert_eq!(key_from_response(&resp).unwrap()[0], 1);
    }
}
