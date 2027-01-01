//! Deterministic test doubles for the SNP guest services and shared EAR claim builders.

use std::sync::Mutex;

use triton_attest::testing::{self, ReportFields};

use crate::snp::{Evidence, ReportSource};
use crate::{Error, Result};

/// A PSP that derives keys from a chip secret and the selected guest fields.
/// Like firmware, it refuses a TCB above the committed TCB.
#[cfg(test)]
pub struct FakePsp {
    pub chip_secret: [u8; 32],
    pub policy: u64,
    pub measurement: [u8; 48],
    pub committed_tcb: [u8; 8],
}

#[cfg(test)]
impl FakePsp {
    pub fn new(chip_secret: [u8; 32], me: &crate::seal::Identity) -> Self {
        Self {
            chip_secret,
            policy: me.policy,
            measurement: me.measurement,
            committed_tcb: me.committed_tcb,
        }
    }
}

#[cfg(test)]
impl crate::snp::DerivedKeySource for FakePsp {
    fn derived_key(&self, req: &crate::snp::KeyRequest) -> Result<zeroize::Zeroizing<[u8; 32]>> {
        use crate::snp::field;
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
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        hkdf::Hkdf::<sha2::Sha256>::new(Some(b"fake psp"), &self.chip_secret)
            .expand(&info, key.as_mut())
            .expect("32 bytes");
        Ok(key)
    }
}

/// Reports signed by the test VCEK from `triton_attest::testing` (Milan or Turin),
/// optionally stripping the VCEK to simulate an empty host certificate table.
pub struct FakeReports {
    pub fields: Mutex<ReportFields>,
    pub turin: bool,
    pub strip_vcek: bool,
}

impl FakeReports {
    pub fn new(fields: ReportFields) -> Self {
        Self {
            fields: Mutex::new(fields),
            turin: false,
            strip_vcek: false,
        }
    }

    pub fn turin(mut self, turin: bool) -> Self {
        self.turin = turin;
        self
    }

    pub fn strip_vcek(mut self, strip: bool) -> Self {
        self.strip_vcek = strip;
        self
    }
}

impl ReportSource for FakeReports {
    fn report(&self, report_data: &[u8; 64]) -> Result<Evidence> {
        let mut fields = self.fields.lock().expect("lock").clone();
        fields.report_data = *report_data;
        let (report, vcek) = if self.turin {
            (
                testing::turin::signed_report(&fields),
                testing::turin::VCEK_DER,
            )
        } else {
            (testing::signed_report(&fields), testing::VCEK_DER)
        };
        Ok(Evidence {
            report,
            vcek: if self.strip_vcek {
                Vec::new()
            } else {
                vcek.to_vec()
            },
        })
    }
}

/// EAR claims in Trustee v0.23.0's AS shape for `generation`/`product` at its TCB floor.
pub fn ear_claims(
    generation: &str,
    product: triton_attest::Product,
    owner: &str,
    resources: &str,
    iat: u64,
) -> Result<serde_json::Value> {
    let chips: serde_json::Value = serde_json::from_str(crate::trustee::GUEST_CHIPS)
        .map_err(|e| Error::Config(e.to_string()))?;
    let chip = chips[generation][0]
        .as_str()
        .ok_or_else(|| Error::Config("no chip".into()))?;
    let launches = triton_attest::kata::measurements()?;
    let measurement = launches
        .first()
        .and_then(|(_, t)| t.get(&4).or_else(|| t.values().next()))
        .ok_or_else(|| Error::Config("no measurement".into()))?;
    let f = triton_attest::tcb::floor(product, None);
    Ok(serde_json::json!({
        "eat_profile": "tag:github.com,2023:veraison/ear",
        "iat": iat,
        "exp": iat + 300,
        "ear_verifier_id": {"build": "attestation-service 0.23.0", "developer": "https://confidentialcontainers.org"},
        "submods": {
            "cpu0": {
                "ear_status": "contraindicated",
                "ear_trustworthiness_vector": {"executables": 33, "hardware": 97, "configuration": 36},
                "ear_appraisal_policy_id": "default",
                "ear_attester_claims": {
                    "tee": "snp",
                    "init_data": "11".repeat(32),
                    "report_data": "22".repeat(64),
                    "claims": {
                        "policy_abi_major": 0,
                        "policy_abi_minor": 0,
                        "policy_smt_allowed": true,
                        "policy_migrate_ma": false,
                        "policy_debug_allowed": false,
                        "policy_single_socket": false,
                        "reported_tcb_bootloader": f.bootloader,
                        "reported_tcb_tee": f.tee,
                        "reported_tcb_snp": f.snp,
                        "reported_tcb_microcode": f.microcode,
                        "launch_tcb_bootloader": f.bootloader,
                        "launch_tcb_tee": f.tee,
                        "launch_tcb_snp": f.snp,
                        "launch_tcb_microcode": f.microcode,
                        "cpuid_fam_id": if product == triton_attest::Product::Turin { 0x1a } else { 0x19 },
                        "cpuid_mod_id": if product == triton_attest::Product::Turin { 0x02 } else { 0x11 },
                        "platform_tsme_enabled": false,
                        "platform_smt_enabled": true,
                        "measurement": measurement,
                        "chip_id": chip,
                    }
                },
                "ear_verifier_claims": {
                    "init_data": {"triton.min-kata": "4.5.0", "triton.owner": owner, "triton.resources": resources, "policy.rego": "package agent_policy"},
                    "runtime_data": {"tee-pubkey": {"kty": "EC", "crv": "P-256", "alg": "ECDH-ES", "x": "x", "y": "y"}}
                }
            }
        }
    }))
}

/// A data disk in memory: two header slots and a directory as the data area. Opening it with
/// another key than the one that formatted it fails, as dm-crypt AEAD does.
#[cfg(test)]
pub struct FakeDisk {
    pub slots: std::cell::RefCell<[[u8; crate::header::SECTOR]; 2]>,
    /// The next slot write stops after 128 bytes, inside the blob, and fails like a crash.
    pub torn: std::cell::Cell<bool>,
    /// The next slot write lands in full and then fails, like a flush error after the write.
    pub unsynced: std::cell::Cell<bool>,
    /// Every slot write, in order.
    pub writes: std::cell::RefCell<Vec<crate::header::Slot>>,
    /// A slot whose reads fail with an I/O error.
    pub unreadable: std::cell::Cell<Option<crate::header::Slot>>,
    pub dir: std::path::PathBuf,
    key: std::cell::RefCell<Option<zeroize::Zeroizing<[u8; crate::keys::DISK_KEY_LEN]>>>,
    /// The `format` argument of every open.
    pub opens: std::cell::RefCell<Vec<bool>>,
}

#[cfg(test)]
impl FakeDisk {
    pub fn new(dir: std::path::PathBuf) -> Self {
        Self {
            slots: std::cell::RefCell::new([[0; crate::header::SECTOR]; 2]),
            torn: std::cell::Cell::new(false),
            unsynced: std::cell::Cell::new(false),
            writes: std::cell::RefCell::new(Vec::new()),
            unreadable: std::cell::Cell::new(None),
            dir,
            key: std::cell::RefCell::new(None),
            opens: std::cell::RefCell::new(Vec::new()),
        }
    }
}

#[cfg(test)]
impl crate::disk::Storage for FakeDisk {
    fn read_slot(&self, slot: crate::header::Slot) -> Result<[u8; crate::header::SECTOR]> {
        if self.unreadable.get() == Some(slot) {
            return Err(Error::Io(
                format!("slot {slot}"),
                std::io::Error::from_raw_os_error(5),
            ));
        }
        Ok(self.slots.borrow()[slot as usize])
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
            *self.key.borrow_mut() = Some(zeroize::Zeroizing::new(*key));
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
