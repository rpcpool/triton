//! The sealed blob of a header slot: `header | AES-256-GCM(SK, contents)`, with the header as AAD.
//! Header: magic, version, root key select, field mask, VMPL, TCB used, policy, measurement,
//! disk slot generation, nonce. SK is the SNP derived key for the TCB used.
//! [`Contents`] is the content: the disk secret and what this disk is.

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use p384::SecretKey;
use rand_core::{OsRng, RngCore as _};
use triton_attest::{Cpu, Report, Tcb};
use zeroize::Zeroizing;

use crate::snp::{DerivedKeySource, KeyRequest, ROOT_KEY_VCEK, SEAL_FIELDS};
use crate::{Error, Result};

const MAGIC: &[u8; 8] = b"TKBSSEAL";
const VERSION: u16 = 4;
const HEADER_LEN: usize = 8 + 2 + 4 + 8 + 4 + 8 + 8 + 48 + 8 + 12;
const NONCE_LEN: usize = 12;

/// The secret state of an identity. A handoff moves it.
#[derive(Clone, PartialEq, Eq)]
pub struct State {
    pub tmk: Zeroizing<[u8; 32]>,
    /// It rises at every sealed change and carries over each handoff.
    pub state_version: u64,
    /// The lowest release that may receive TMK. It travels with TMK and only rises.
    pub min_release: String,
    pub ca_epoch: u32,
    /// The count of handoffs from genesis to this instance. Genesis is 0.
    pub generation: u64,
    /// The count of handoffs that this identity granted on the path to this instance and here.
    /// It rises before a grant leaves.
    pub grants: u64,
    /// The hash of the handoff record that made this instance. All zero at generation 0, where
    /// the chain head is the genesis hash.
    pub chain_head: [u8; 64],
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("tmk", &"<redacted>")
            .field("state_version", &self.state_version)
            .field("min_release", &self.min_release)
            .field("ca_epoch", &self.ca_epoch)
            .field("generation", &self.generation)
            .field("grants", &self.grants)
            .finish()
    }
}

/// The state bytes after the tag: ca_epoch, generation, grants and the chain head.
const STATE_TAIL: usize = 4 + 8 + 8 + 64;

impl State {
    /// The state of a new identity under `release`: generation 0 with no grant.
    pub fn genesis(tmk: Zeroizing<[u8; 32]>, release: &str) -> Self {
        Self {
            tmk,
            state_version: 0,
            min_release: release.to_owned(),
            ca_epoch: 0,
            generation: 0,
            grants: 0,
            chain_head: [0; 64],
        }
    }

    /// The bytes in a [`Contents`] and in a handoff payload.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        triton_attest::allowlist::check_release_tag(&self.min_release)?;
        if (self.generation == 0) != (self.chain_head == [0; 64]) {
            return Err(Error::Seal(
                "only generation 0 has no handoff record".into(),
            ));
        }
        let tag = self.min_release.as_bytes();
        if tag.len() > triton_attest::handoff::MAX_TAG_LEN {
            return Err(Error::Seal("min_release too long".into()));
        }
        let len = tag.len() as u8;
        let mut out = Zeroizing::new(Vec::with_capacity(32 + 8 + 1 + tag.len() + STATE_TAIL));
        out.extend_from_slice(self.tmk.as_ref());
        out.extend_from_slice(&self.state_version.to_le_bytes());
        out.push(len);
        out.extend_from_slice(tag);
        out.extend_from_slice(&self.ca_epoch.to_le_bytes());
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.grants.to_le_bytes());
        out.extend_from_slice(&self.chain_head);
        Ok(out)
    }

    /// Parses [`State::encode`]. Any other byte string is an error.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let bad = || Error::Seal("malformed sealed state".into());
        if raw.len() < 32 + 8 + 1 + STATE_TAIL {
            return Err(bad());
        }
        let len = raw[40] as usize;
        if len > triton_attest::handoff::MAX_TAG_LEN || raw.len() != 32 + 8 + 1 + len + STATE_TAIL {
            return Err(bad());
        }
        let mut tmk = Zeroizing::new([0u8; 32]);
        tmk.copy_from_slice(&raw[..32]);
        let min_release = std::str::from_utf8(&raw[41..41 + len])
            .map_err(|_| bad())?
            .to_owned();
        triton_attest::allowlist::check_release_tag(&min_release)?;
        let tail = &raw[41 + len..];
        let u64_at = |at: usize| u64::from_le_bytes(tail[at..at + 8].try_into().expect("8 bytes"));
        let mut chain_head = [0u8; 64];
        chain_head.copy_from_slice(&tail[20..]);
        let state = Self {
            tmk,
            state_version: u64::from_le_bytes(raw[32..40].try_into().expect("8 bytes")),
            min_release,
            ca_epoch: u32::from_le_bytes(tail[..4].try_into().expect("4 bytes")),
            generation: u64_at(4),
            grants: u64_at(12),
            chain_head,
        };
        if (state.generation == 0) != (state.chain_head == [0; 64]) {
            return Err(bad());
        }
        Ok(state)
    }
}

/// What the disk of a seal is.
#[derive(Clone, PartialEq, Eq)]
pub enum Role {
    /// It waits for a handoff. The key opens the one grant for this disk.
    Receiving(SecretKey),
    /// It holds the identity and serves it.
    Holding(State),
    /// It gave the identity away: it takes no write again, unless a void statement ends the grant.
    Granted {
        state: State,
        /// The hash of the handoff record.
        record: [u8; 64],
        /// The receiver proved that it holds the identity. No void statement counts after this.
        accepted: bool,
    },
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
const ACCEPTED: u8 = 4;

impl std::fmt::Debug for Contents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.role {
            Role::Receiving(_) => f.write_str("Receiving"),
            Role::Holding(state) => write!(f, "Holding({state:?})"),
            Role::Granted {
                state, accepted, ..
            } => write!(f, "Granted({state:?}, accepted: {accepted})"),
        }
    }
}

impl Contents {
    /// The state of the identity on this disk. A receiving disk has none.
    pub fn state(&self) -> Option<&State> {
        match &self.role {
            Role::Receiving(_) => None,
            Role::Holding(state) | Role::Granted { state, .. } => Some(state),
        }
    }

    /// `disk secret | role u8 | body`.
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        // The capacity covers the longest contents, so no copy of a secret stays behind.
        let mut out = Zeroizing::new(Vec::with_capacity(512));
        out.extend_from_slice(self.disk.as_ref());
        match &self.role {
            Role::Receiving(key) => {
                out.push(RECEIVING);
                out.extend_from_slice(&Zeroizing::new(key.to_bytes()));
            }
            Role::Holding(state) => {
                out.push(HOLDING);
                out.extend_from_slice(&state.encode()?);
            }
            Role::Granted {
                state,
                record,
                accepted,
            } => {
                out.push(if *accepted { ACCEPTED } else { GRANTED });
                out.extend_from_slice(record);
                out.extend_from_slice(&state.encode()?);
            }
        }
        Ok(out)
    }

    fn decode(raw: &[u8]) -> Result<Self> {
        let bad = || Error::Seal("malformed sealed content".into());
        let (secret, rest) = raw.split_first_chunk::<32>().ok_or_else(bad)?;
        let (&role, body) = rest.split_first().ok_or_else(bad)?;
        let role = match role {
            RECEIVING => Role::Receiving(SecretKey::from_slice(body).map_err(|_| bad())?),
            HOLDING => Role::Holding(State::decode(body)?),
            GRANTED | ACCEPTED => {
                let (record, state) = body.split_first_chunk::<64>().ok_or_else(bad)?;
                Role::Granted {
                    state: State::decode(state)?,
                    record: *record,
                    accepted: role == ACCEPTED,
                }
            }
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
    /// Whether TCB values use the Turin layout.
    pub turin: bool,
    /// The CPU in the report. It selects the TCB floor within a product.
    pub cpu: Option<Cpu>,
}

impl Identity {
    /// Reads the identity from this VM's own raw report. It refuses debug or migratable VMs.
    pub fn from_report(raw: &[u8]) -> Result<Self> {
        let report = Report::from_bytes(raw)?;
        report.policy().check_confidential()?;
        if report.vmpl() != 0 {
            return Err(Error::Seal(format!("running at VMPL {}", report.vmpl())));
        }
        report.committed_tcb()?;
        Ok(Self {
            policy: report.policy().0,
            measurement: *report.measurement(),
            committed_tcb: report.committed_tcb_raw(),
            turin: report.turin_tcb_layout(),
            cpu: report.cpu(),
        })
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
    let plaintext = contents.encode()?;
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
