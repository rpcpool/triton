//! The data disk. The first 1 MiB holds the two sealed TMK header slots. After it comes
//! dm-integrity in journal mode under dm-crypt AEAD. Every parameter is compiled in.

use std::path::Path;

use crate::header::{self, Slot};
use crate::keys::DISK_KEY_LEN;
use crate::{Error, Result};

/// The data area starts at 1 MiB. The header slots use sector 0 and the sector at 4 KiB.
pub const DATA_OFFSET_SECTORS: u64 = 2048;
/// The dm-crypt AEAD tag per block: a 16-byte random IV and a 32-byte HMAC-SHA256.
pub const TAG_SIZE: u32 = 48;
/// The dm-integrity and dm-crypt block size, equal to the ext4 block size.
pub const BLOCK_SIZE: u32 = 4096;
/// XTS-AES-256 with a random IV per write, authenticated with HMAC-SHA256.
pub const CIPHER: &str = "capi:authenc(hmac(sha256),xts(aes))-random";
pub const INTEGRITY_NAME: &str = "triton-kbs-integrity";
pub const CRYPT_NAME: &str = "triton-kbs-data";
/// The logon key that hands the disk key to dm-crypt. Userspace cannot read it back.
pub const KEY_DESCRIPTION: &str = "triton-kbs:disk";
/// The table length that makes the kernel size a new dm-integrity superblock.
const PROBE_SECTORS: u64 = 8;
/// A smaller data area is an error: 16 MiB.
pub const MIN_DATA_SECTORS: u64 = 32768;

/// What boot and genesis need from the data disk. Tests use a fake.
pub trait Storage {
    fn read_slot(&self, slot: Slot) -> Result<[u8; header::SECTOR]>;
    /// Writes a slot and returns once it is durable on the device.
    fn write_slot(&self, slot: Slot, sector: &[u8; header::SECTOR]) -> Result<()>;
    /// Opens the data area with `key` and mounts it on the state dir. With `format` it first
    /// wipes the data area through dm-crypt and creates a new filesystem.
    fn open(&self, key: &[u8; DISK_KEY_LEN], format: bool) -> Result<()>;
    fn state_dir(&self) -> &Path;
}

/// The dm-integrity table: journal mode, tags supplied by dm-crypt, fixed padding.
pub fn integrity_table(device: &str, sectors: u64) -> String {
    format!(
        "0 {sectors} integrity {device} {DATA_OFFSET_SECTORS} {TAG_SIZE} J 2 block_size:{BLOCK_SIZE} fix_padding"
    )
}

/// The dm-crypt table over the dm-integrity device. The key comes from the kernel keyring.
pub fn crypt_table(sectors: u64, integrity_device: &str) -> String {
    format!(
        "0 {sectors} crypt {CIPHER} :{DISK_KEY_LEN}:logon:{KEY_DESCRIPTION} 0 {integrity_device} 0 2 integrity:{TAG_SIZE}:aead sector_size:{BLOCK_SIZE}"
    )
}

/// The usable sectors from `dmsetup status` of a dm-integrity device, in whole blocks.
pub fn provided_sectors(status: &str) -> Result<u64> {
    let bad = || Error::Disk(format!("unexpected dm-integrity status {status:?}"));
    let fields: Vec<&str> = status.split_ascii_whitespace().collect();
    if fields.len() < 5 || fields[2] != "integrity" {
        return Err(bad());
    }
    let sectors: u64 = fields[4].parse().map_err(|_| bad())?;
    let sectors = sectors - sectors % (u64::from(BLOCK_SIZE) / 512);
    if sectors < MIN_DATA_SECTORS {
        return Err(Error::Disk(format!(
            "the data area has {sectors} sectors, below the minimum {MIN_DATA_SECTORS}"
        )));
    }
    Ok(sectors)
}

/// The data disk on a real block device, opened with static `dmsetup` and `mke2fs`.
#[cfg(target_os = "linux")]
pub struct Dm {
    device: String,
    mount: crate::mounts::Mount,
}

#[cfg(target_os = "linux")]
const DMSETUP: &str = "/sbin/dmsetup";
#[cfg(target_os = "linux")]
const MKE2FS: &str = "/sbin/mke2fs";

#[cfg(target_os = "linux")]
impl Dm {
    pub fn new(device: &str, fstype: &str, state_dir: &str) -> Result<Self> {
        let source = format!("/dev/mapper/{CRYPT_NAME}");
        Ok(Self {
            device: device.into(),
            mount: crate::mounts::data_mount(&source, fstype, state_dir)?,
        })
    }

    fn io(&self, e: std::io::Error) -> Error {
        Error::Io(self.device.clone(), e)
    }

    /// Loads a short table so the kernel reads or creates the superblock, then reads the size.
    fn probe(&self) -> Result<u64> {
        dmsetup(
            &["create", INTEGRITY_NAME],
            &integrity_table(&self.device, PROBE_SECTORS),
        )?;
        let status = dmsetup(&["status", INTEGRITY_NAME], "");
        let removed = dmsetup(&["remove", INTEGRITY_NAME], "");
        let sectors = provided_sectors(&status?)?;
        removed?;
        Ok(sectors)
    }

    /// Zeroes the dm-integrity superblock, so the kernel creates a new one.
    fn clear_superblock(&self) -> Result<()> {
        use std::os::unix::fs::FileExt as _;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&self.device)
            .map_err(|e| self.io(e))?;
        file.write_all_at(&[0; 4096], DATA_OFFSET_SECTORS * 512)
            .and_then(|()| file.sync_all())
            .map_err(|e| self.io(e))
    }

    /// Writes zeros over the whole mapped device, so every block has a valid tag.
    fn wipe(&self, mapped: &str, sectors: u64) -> Result<()> {
        use std::io::Write as _;
        let io = |e| Error::Io(mapped.into(), e);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(mapped)
            .map_err(io)?;
        let chunk = vec![0u8; 1 << 20];
        let mut left = sectors
            .checked_mul(512)
            .ok_or_else(|| Error::Disk(format!("sector count {sectors} overflows byte size")))?;
        while left > 0 {
            let n = usize::try_from(left.min(chunk.len() as u64)).unwrap_or(chunk.len());
            file.write_all(&chunk[..n]).map_err(io)?;
            left -= n as u64;
        }
        file.sync_all().map_err(io)
    }
}

#[cfg(target_os = "linux")]
impl Storage for Dm {
    fn read_slot(&self, slot: Slot) -> Result<[u8; header::SECTOR]> {
        use std::os::unix::fs::FileExt as _;
        let mut sector = [0u8; header::SECTOR];
        std::fs::File::open(&self.device)
            .and_then(|f| f.read_exact_at(&mut sector, slot.offset()))
            .map_err(|e| self.io(e))?;
        Ok(sector)
    }

    fn write_slot(&self, slot: Slot, sector: &[u8; header::SECTOR]) -> Result<()> {
        use std::os::unix::fs::FileExt as _;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&self.device)
            .map_err(|e| self.io(e))?;
        // fsync on a block device writes the page cache and flushes the device write cache.
        file.write_all_at(sector, slot.offset())
            .and_then(|()| file.sync_all())
            .map_err(|e| self.io(e))
    }

    fn open(&self, key: &[u8; DISK_KEY_LEN], format: bool) -> Result<()> {
        if format {
            self.clear_superblock()?;
        }
        let sectors = self.probe()?;
        dmsetup(
            &["create", INTEGRITY_NAME],
            &integrity_table(&self.device, sectors),
        )?;
        {
            let _key = keyring::Logon::add(KEY_DESCRIPTION, key)?;
            let integrity = format!("/dev/mapper/{INTEGRITY_NAME}");
            dmsetup(&["create", CRYPT_NAME], &crypt_table(sectors, &integrity))?;
        }
        let mapped = self.mount.source.as_str();
        if format {
            self.wipe(mapped, sectors)?;
            run(
                MKE2FS,
                &[
                    "-q",
                    "-F",
                    "-t",
                    &self.mount.fstype,
                    "-b",
                    "4096",
                    "-m",
                    "0",
                    "-E",
                    "nodiscard,lazy_itable_init=0,lazy_journal_init=0",
                    mapped,
                ],
                "",
            )?;
        }
        crate::mounts::apply(std::slice::from_ref(&self.mount), &crate::mounts::System)
    }

    fn state_dir(&self) -> &Path {
        Path::new(&self.mount.target)
    }
}

#[cfg(target_os = "linux")]
fn dmsetup(args: &[&str], table: &str) -> Result<String> {
    run(DMSETUP, args, table)
}

/// Runs a tool with an empty environment, `stdin` on its stdin, and returns its stdout.
#[cfg(target_os = "linux")]
fn run(path: &str, args: &[&str], stdin: &str) -> Result<String> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let what = format!("{path} {}", args.join(" "));
    let io = |e| Error::Io(what.clone(), e);
    let mut child = Command::new(path)
        .args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(io)?;
    if let Some(mut pipe) = child.stdin.take() {
        pipe.write_all(stdin.as_bytes()).map_err(io)?;
    }
    let out = child.wait_with_output().map_err(io)?;
    if !out.status.success() {
        return Err(Error::Disk(format!(
            "{what}: {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    String::from_utf8(out.stdout).map_err(|_| Error::Disk(format!("{what}: output is not UTF-8")))
}

#[cfg(target_os = "linux")]
mod keyring {
    use std::ffi::CString;

    use crate::{Error, Result};

    const KEY_SPEC_USER_KEYRING: libc::c_long = -4;
    const KEYCTL_INVALIDATE: libc::c_long = 21;

    /// A logon key in the user keyring. Dropping it invalidates the key.
    pub struct Logon(libc::c_long);

    impl Logon {
        pub fn add(description: &str, payload: &[u8]) -> Result<Self> {
            let desc =
                CString::new(description).map_err(|_| Error::Disk("key description".into()))?;
            // SAFETY: the strings are NUL-terminated and the payload pointer and length match.
            let serial = unsafe {
                libc::syscall(
                    libc::SYS_add_key,
                    c"logon".as_ptr(),
                    desc.as_ptr(),
                    payload.as_ptr(),
                    payload.len(),
                    KEY_SPEC_USER_KEYRING,
                )
            };
            if serial < 0 {
                return Err(Error::Io("add_key".into(), std::io::Error::last_os_error()));
            }
            Ok(Self(serial))
        }
    }

    impl Drop for Logon {
        fn drop(&mut self) {
            // SAFETY: KEYCTL_INVALIDATE takes a key serial and no pointers.
            unsafe { libc::syscall(libc::SYS_keyctl, KEYCTL_INVALIDATE, self.0) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_hold_only_compiled_in_parameters() {
        assert_eq!(
            integrity_table("/dev/vda", 8),
            "0 8 integrity /dev/vda 2048 48 J 2 block_size:4096 fix_padding"
        );
        let crypt = crypt_table(65536, "/dev/mapper/triton-kbs-integrity");
        assert_eq!(
            crypt,
            "0 65536 crypt capi:authenc(hmac(sha256),xts(aes))-random :96:logon:triton-kbs:disk 0 \
             /dev/mapper/triton-kbs-integrity 0 2 integrity:48:aead sector_size:4096"
        );
    }

    #[test]
    fn status_parsing_is_strict() {
        assert_eq!(
            provided_sectors("0 8 integrity 0 1048573 -\n").unwrap(),
            1048568
        );
        assert_eq!(
            provided_sectors("0 8 integrity 0 32768 - extra").unwrap(),
            32768
        );
        for bad in [
            "",
            "0 8 integrity 0",
            "0 8 crypt 0 1048576 -",
            "0 8 integrity 0 -5 -",
            "0 8 integrity 0 1e6 -",
            "0 8 integrity 0 99999999999999999999 -",
            "0 8 integrity 0 32767 -",
        ] {
            assert!(provided_sectors(bad).is_err(), "{bad:?}");
        }
    }
}
