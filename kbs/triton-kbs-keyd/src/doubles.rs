//! Deterministic test doubles for the SNP guest services.

use std::sync::Mutex;

use hkdf::Hkdf;
use sha2::Sha256;
use triton_attest::testing::{self, ReportFields};
use zeroize::Zeroizing;

use crate::seal::Identity;
use crate::snp::{DerivedKeySource, Evidence, KeyRequest, ReportSource, field};
use crate::{Error, Result};

/// A PSP that derives keys from a chip secret and the selected guest fields.
/// Like firmware, it refuses a TCB above the committed TCB.
pub struct FakePsp {
    pub chip_secret: [u8; 32],
    pub policy: u64,
    pub measurement: [u8; 48],
    pub committed_tcb: [u8; 8],
}

impl FakePsp {
    pub fn new(chip_secret: [u8; 32], me: &Identity) -> Self {
        Self {
            chip_secret,
            policy: me.policy,
            measurement: me.measurement,
            committed_tcb: me.committed_tcb,
        }
    }
}

impl DerivedKeySource for FakePsp {
    fn derived_key(&self, req: &KeyRequest) -> Result<Zeroizing<[u8; 32]>> {
        if req
            .tcb_version
            .iter()
            .zip(self.committed_tcb)
            .any(|(want, have)| *want > have)
        {
            return Err(Error::Firmware("TCB above COMMITTED_TCB".into()));
        }
        let mut info = Vec::new();
        info.extend_from_slice(&req.root_key_select.to_le_bytes());
        info.extend_from_slice(&req.guest_field_select.to_le_bytes());
        info.extend_from_slice(&req.vmpl.to_le_bytes());
        if req.guest_field_select & field::GUEST_POLICY != 0 {
            info.extend_from_slice(&self.policy.to_le_bytes());
        }
        if req.guest_field_select & field::MEASUREMENT != 0 {
            info.extend_from_slice(&self.measurement);
        }
        if req.guest_field_select & field::TCB_VERSION != 0 {
            info.extend_from_slice(&req.tcb_version);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(b"fake psp"), &self.chip_secret)
            .expand(&info, key.as_mut())
            .expect("32 bytes");
        Ok(key)
    }
}

/// Reports signed by the test VCEK from `triton_attest::testing`.
pub struct FakeReports {
    pub fields: Mutex<ReportFields>,
}

impl FakeReports {
    pub fn new(fields: ReportFields) -> Self {
        Self {
            fields: Mutex::new(fields),
        }
    }
}

impl ReportSource for FakeReports {
    fn report(&self, report_data: &[u8; 64]) -> Result<Evidence> {
        let mut fields = self.fields.lock().expect("lock").clone();
        fields.report_data = *report_data;
        Ok(Evidence {
            report: testing::signed_report(&fields),
            vcek: testing::VCEK_DER.to_vec(),
        })
    }
}

/// A data disk in memory: two header slots and a directory as the data area. Opening it with
/// another key than the one that formatted it fails, as dm-crypt AEAD does.
pub struct FakeDisk {
    pub slots: std::cell::RefCell<[[u8; crate::header::SECTOR]; 2]>,
    /// The next slot write stops after 128 bytes, inside the blob, and fails like a crash.
    pub torn: std::cell::Cell<bool>,
    /// The next slot write lands in full and then fails, like a flush error after the write.
    pub unsynced: std::cell::Cell<bool>,
    /// After the next read of this slot the host replaces it with these bytes.
    pub replaced_after_read:
        std::cell::Cell<Option<(crate::header::Slot, [u8; crate::header::SECTOR])>>,
    /// Every slot write, in order.
    pub writes: std::cell::RefCell<Vec<crate::header::Slot>>,
    /// A slot whose reads fail with an I/O error.
    pub unreadable: std::cell::Cell<Option<crate::header::Slot>>,
    pub dir: std::path::PathBuf,
    key: std::cell::RefCell<Option<Zeroizing<[u8; crate::keys::DISK_KEY_LEN]>>>,
    /// The `format` argument of every open.
    pub opens: std::cell::RefCell<Vec<bool>>,
}

impl FakeDisk {
    pub fn new(dir: std::path::PathBuf) -> Self {
        Self {
            slots: std::cell::RefCell::new([[0; crate::header::SECTOR]; 2]),
            torn: std::cell::Cell::new(false),
            unsynced: std::cell::Cell::new(false),
            replaced_after_read: std::cell::Cell::new(None),
            writes: std::cell::RefCell::new(Vec::new()),
            unreadable: std::cell::Cell::new(None),
            dir,
            key: std::cell::RefCell::new(None),
            opens: std::cell::RefCell::new(Vec::new()),
        }
    }
}

impl crate::disk::Storage for FakeDisk {
    fn read_slot(&self, slot: crate::header::Slot) -> Result<[u8; crate::header::SECTOR]> {
        if self.unreadable.get() == Some(slot) {
            return Err(Error::Io(
                format!("slot {slot}"),
                std::io::Error::from_raw_os_error(5),
            ));
        }
        let sector = self.slots.borrow()[slot as usize];
        match self.replaced_after_read.take() {
            Some((at, bytes)) if at == slot => self.slots.borrow_mut()[slot as usize] = bytes,
            other => self.replaced_after_read.set(other),
        }
        Ok(sector)
    }

    fn write_slot(
        &self,
        slot: crate::header::Slot,
        sector: &[u8; crate::header::SECTOR],
    ) -> Result<()> {
        self.writes.borrow_mut().push(slot);
        let mut slots = self.slots.borrow_mut();
        if self.torn.replace(false) {
            let half = 128;
            slots[slot as usize][..half].copy_from_slice(&sector[..half]);
            return Err(Error::Disk("torn write".into()));
        }
        slots[slot as usize] = *sector;
        if self.unsynced.replace(false) {
            return Err(Error::Disk("flush failed".into()));
        }
        crate::boot::crash_point()
    }

    fn open(&self, key: &[u8; crate::keys::DISK_KEY_LEN], format: bool) -> Result<()> {
        self.opens.borrow_mut().push(format);
        if format {
            std::fs::remove_dir_all(&self.dir).map_err(|e| Error::Io("format".into(), e))?;
            std::fs::create_dir(&self.dir).map_err(|e| Error::Io("format".into(), e))?;
            *self.key.borrow_mut() = Some(Zeroizing::new(*key));
            return Ok(());
        }
        match self.key.borrow().as_deref() {
            Some(k) if k == key => Ok(()),
            _ => Err(Error::Disk("integrity error".into())),
        }
    }

    fn state_dir(&self) -> &std::path::Path {
        &self.dir
    }
}
