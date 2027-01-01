//! The sealed blob of a header slot: `header | AES-256-GCM(SK, contents)`, with the header as AAD.
//! Header: magic, version, root key select, field mask, VMPL, TCB used, policy, measurement,
//! disk slot generation, nonce. SK is the SNP derived key for the TCB used.
//! [`Contents`] is the content: the disk secret and what this disk is.

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use p384::SecretKey;
use rand_core::{OsRng, RngCore as _};
use triton_attest::trust::Release;
use triton_attest::{Cpu, GuestPolicy, Report, Tcb};
use zeroize::Zeroizing;

use crate::snp::{DerivedKeySource, KeyRequest, ROOT_KEY_VCEK, SEAL_FIELDS};
use crate::{Error, Result};

const MAGIC: &[u8; 8] = b"TKBSSEAL";
const VERSION: u16 = 5;
const HEADER_LEN: usize = 8 + 2 + 4 + 8 + 4 + 8 + 8 + 48 + 8 + 12;
const NONCE_LEN: usize = 12;

/// The Triton Master Key: the secret of an identity. A handoff moves it.
pub type Tmk = Zeroizing<[u8; 32]>;

/// What the disk of a seal is.
#[derive(Clone, PartialEq, Eq)]
pub enum Role {
    /// It waits for a handoff. The key opens the one grant for this disk.
    Receiving(SecretKey),
    /// It holds the identity and serves it.
    Holding(Tmk),
    /// It gave the identity away. It takes no write again and may repeat the handoff.
    Granted(Tmk),
}

impl Role {
    /// The TMK of the identity on this disk. A receiving disk has none.
    pub fn tmk(&self) -> Option<&Tmk> {
        match self {
            Self::Receiving(_) => None,
            Self::Holding(tmk) | Self::Granted(tmk) => Some(tmk),
        }
    }
}

/// The content of a seal.
#[derive(Clone, PartialEq, Eq)]
pub struct Contents {
    /// The random secret of this disk. The data area key comes from it.
    pub disk: Zeroizing<[u8; 32]>,
    pub role: Role,
}

const RECEIVING: u8 = 1;
const HOLDING: u8 = 2;
const GRANTED: u8 = 3;

impl std::fmt::Debug for Contents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.role {
            Role::Receiving(_) => "Receiving",
            Role::Holding(_) => "Holding",
            Role::Granted(_) => "Granted",
        })
    }
}

impl Contents {
    /// `disk secret | role u8 | key`.
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        // The capacity covers the longest contents, so no copy of a secret stays behind.
        let mut out = Zeroizing::new(Vec::with_capacity(32 + 1 + 48));
        out.extend_from_slice(self.disk.as_ref());
        match &self.role {
            Role::Receiving(key) => {
                out.push(RECEIVING);
                out.extend_from_slice(&Zeroizing::new(key.to_bytes()));
            }
            Role::Holding(tmk) => {
                out.push(HOLDING);
                out.extend_from_slice(tmk.as_ref());
            }
            Role::Granted(tmk) => {
                out.push(GRANTED);
                out.extend_from_slice(tmk.as_ref());
            }
        }
        out
    }

    fn decode(raw: &[u8]) -> Result<Self> {
        let bad = || Error::Seal("malformed sealed content".into());
        let (secret, rest) = raw.split_first_chunk::<32>().ok_or_else(bad)?;
        let (&role, body) = rest.split_first().ok_or_else(bad)?;
        let role = match role {
            RECEIVING => Role::Receiving(SecretKey::from_slice(body).map_err(|_| bad())?),
            HOLDING => Role::Holding(Zeroizing::new(body.try_into().map_err(|_| bad())?)),
            GRANTED => Role::Granted(Zeroizing::new(body.try_into().map_err(|_| bad())?)),
            _ => return Err(bad()),
        };
        Ok(Self {
            disk: Zeroizing::new(*secret),
            role,
        })
    }
}

/// What this VM is, from a fresh report: the values a seal binds to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub policy: u64,
    pub measurement: [u8; 48],
    pub committed_tcb: [u8; 8],
    pub launch_tcb: Tcb,
    pub reported_tcb: Tcb,
    /// Whether TCB values use the Turin layout.
    pub turin: bool,
    /// The CPU that the report names.
    pub cpu: Option<Cpu>,
}

impl Identity {
    /// Reads the identity from this VM's own raw report. It refuses debug, migratable,
    /// non-VMPL-0, or non-zero HOST_DATA VMs.
    pub fn from_report(raw: &[u8]) -> Result<Self> {
        let report = Report::from_bytes(raw)?;
        report.policy().check_confidential()?;
        if report.vmpl() != 0 {
            return Err(Error::Seal(format!("running at VMPL {}", report.vmpl())));
        }
        if report.host_data() != &[0; 32] {
            return Err(Error::Seal("running with non-zero HOST_DATA".into()));
        }
        report.committed_tcb()?;
        let launch_tcb = report.launch_tcb()?;
        let reported_tcb = report.reported_tcb()?;
        Ok(Self {
            policy: report.policy().0,
            measurement: *report.measurement(),
            committed_tcb: report.committed_tcb_raw(),
            launch_tcb,
            reported_tcb,
            turin: report.turin_tcb_layout(),
            cpu: report.cpu(),
        })
    }

    /// Checks that committed, launch, and reported TCBs all meet `min_tcb`.
    pub fn check_tcb(&self, min_tcb: &Tcb) -> Result<()> {
        let committed = Tcb::from_raw(self.committed_tcb, self.turin)?;
        for (name, tcb) in [
            ("committed", committed),
            ("launch", self.launch_tcb),
            ("reported", self.reported_tcb),
        ] {
            if !tcb.meets(min_tcb) {
                return Err(Error::Seal(format!(
                    "{name} TCB {tcb} is below the minimum {min_tcb}"
                )));
            }
        }
        Ok(())
    }

    /// The build of this VM, as the trust document lists it.
    pub fn build(&self) -> Release {
        Release {
            measurement: self.measurement,
            policy: GuestPolicy(self.policy),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Header {
    root_key_select: u32,
    field_select: u64,
    vmpl: u32,
    tcb: [u8; 8],
    policy: u64,
    measurement: [u8; 48],
    generation: u64,
    nonce: [u8; NONCE_LEN],
}

impl Header {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&self.root_key_select.to_le_bytes());
        out.extend_from_slice(&self.field_select.to_le_bytes());
        out.extend_from_slice(&self.vmpl.to_le_bytes());
        out.extend_from_slice(&self.tcb);
        out.extend_from_slice(&self.policy.to_le_bytes());
        out.extend_from_slice(&self.measurement);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.nonce);
        debug_assert_eq!(out.len(), HEADER_LEN);
        out
    }

    fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < HEADER_LEN || &raw[..8] != MAGIC {
            return Err(Error::Seal("not a sealed blob".into()));
        }
        let mut at = 8;
        let mut take = |n: usize| {
            let s = &raw[at..at + n];
            at += n;
            s
        };
        let version = u16::from_le_bytes(take(2).try_into().expect("2"));
        if version != VERSION {
            return Err(Error::Seal(format!("unknown seal version {version}")));
        }
        Ok(Self {
            root_key_select: u32::from_le_bytes(take(4).try_into().expect("4")),
            field_select: u64::from_le_bytes(take(8).try_into().expect("8")),
            vmpl: u32::from_le_bytes(take(4).try_into().expect("4")),
            tcb: take(8).try_into().expect("8"),
            policy: u64::from_le_bytes(take(8).try_into().expect("8")),
            measurement: take(48).try_into().expect("48"),
            generation: u64::from_le_bytes(take(8).try_into().expect("8")),
            nonce: take(NONCE_LEN).try_into().expect("12"),
        })
    }
}

/// Seals `contents` under the committed TCB of `me`. The AAD binds the disk slot `generation`.
pub fn seal(
    psp: &dyn DerivedKeySource,
    me: &Identity,
    contents: &Contents,
    generation: u64,
) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let header = Header {
        root_key_select: ROOT_KEY_VCEK,
        field_select: SEAL_FIELDS,
        vmpl: 0,
        tcb: me.committed_tcb,
        policy: me.policy,
        measurement: me.measurement,
        generation,
        nonce,
    };
    let key = psp.derived_key(&KeyRequest::seal(header.tcb))?;
    let aad = header.encode();
    let plaintext = contents.encode();
    let ciphertext = Aes256Gcm::new(key.as_ref().into())
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Seal("AES-GCM seal failed".into()))?;
    let mut blob = aad;
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// The result of [`unseal`]. `tcb_moved` is true when the committed TCB differs from the seal's.
#[derive(Debug)]
pub struct Unsealed {
    pub contents: Contents,
    /// The disk slot generation from the authenticated header.
    pub generation: u64,
    pub tcb_moved: bool,
}

/// Opens a blob sealed by this build under a TCB that meets `min_tcb`. Older firmware fails.
/// The caller re-seals the contents under the committed TCB when `tcb_moved` is set.
pub fn unseal(
    psp: &dyn DerivedKeySource,
    me: &Identity,
    min_tcb: &Tcb,
    blob: &[u8],
) -> Result<Unsealed> {
    let header = Header::decode(blob)?;
    if header.root_key_select != ROOT_KEY_VCEK
        || header.field_select != SEAL_FIELDS
        || header.vmpl != 0
    {
        return Err(Error::Seal(format!(
            "unexpected key selection: root {:#x}, fields {:#x}, VMPL {}",
            header.root_key_select, header.field_select, header.vmpl
        )));
    }
    if header.policy != me.policy {
        return Err(Error::OtherBuild(format!(
            "seal policy {:#x}, this VM {:#x}",
            header.policy, me.policy
        )));
    }
    if header.measurement != me.measurement {
        return Err(Error::OtherBuild(format!(
            "seal measurement {}",
            hex::encode(header.measurement)
        )));
    }
    let seal_tcb = Tcb::from_raw(header.tcb, me.turin)?;
    if !seal_tcb.meets(min_tcb) {
        return Err(Error::Seal(format!(
            "seal TCB {seal_tcb} is below the minimum {min_tcb}"
        )));
    }
    // The firmware refuses a TCB above COMMITTED_TCB. Check it here, so a firmware error is
    // never an expected answer and always stops the boot.
    let committed = Tcb::from_raw(me.committed_tcb, me.turin)?;
    if !committed.meets(&seal_tcb) {
        return Err(Error::Seal(format!(
            "seal TCB {seal_tcb} is above the committed TCB {committed}"
        )));
    }
    let key = psp.derived_key(&KeyRequest::seal(header.tcb))?;
    let plaintext = Zeroizing::new(
        Aes256Gcm::new(key.as_ref().into())
            .decrypt(
                Nonce::from_slice(&header.nonce),
                Payload {
                    msg: &blob[HEADER_LEN..],
                    aad: &blob[..HEADER_LEN],
                },
            )
            .map_err(|_| Error::Unseal)?,
    );
    Ok(Unsealed {
        contents: Contents::decode(&plaintext)?,
        generation: header.generation,
        tcb_moved: header.tcb != me.committed_tcb,
    })
}
