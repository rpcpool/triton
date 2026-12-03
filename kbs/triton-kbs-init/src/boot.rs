//! Boot: unseal TMK from the newest usable header slot and open the data area. A reseal
//! writes the other slot. No usable slot is fatal. Genesis needs an explicit caller; boot never runs it.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use triton_attest::Tcb;

use crate::disk::Storage;
use crate::header::{self, Slot};
use crate::keys::{disk_key, generate_tmk};
use crate::ratls::Instance;
use crate::seal::{self, Identity, State};
use crate::snp::{DerivedKeySource, ReportSource};
use crate::{Error, Result};

/// The genesis record for the transparency log.
pub const GENESIS_RECORD_FILE: &str = "genesis.json";
/// Written before the genesis slot and removed once `genesis.json` is durable.
pub const GENESIS_PENDING_FILE: &str = "genesis-pending";

/// How this boot obtained TMK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Unsealed; `resealed` is true when the committed TCB moved and the seal was rewritten.
    Unsealed { resealed: bool },
    /// A TMK from genesis whose record is not written yet: this boot's or an interrupted one's.
    Genesis,
}

/// Reads this VM's identity from a fresh report.
pub fn identity(reports: &dyn ReportSource) -> Result<Identity> {
    Identity::from_report(&reports.report(&[0; 64])?.report)
}

/// A header slot as read and parsed before the firmware is touched.
#[derive(Debug, Clone)]
struct ParsedSlot {
    slot: Slot,
    parsed: std::result::Result<Option<(u64, Vec<u8>)>, String>,
}

/// Both header slots. [`read_slots`] returns them only if at least one holds a sealed blob.
#[derive(Debug, Clone)]
pub struct Slots(Vec<ParsedSlot>);

/// A slot that cannot be read counts as unusable, so the other slot can still be tried.
fn parse_slots(disk: &dyn Storage) -> Vec<ParsedSlot> {
    Slot::ALL
        .iter()
        .map(|&slot| {
            let parsed = disk.read_slot(slot).and_then(|raw| {
                header::decode(&raw).map(|s| s.map(|s| (s.generation, s.blob.to_vec())))
            });
            ParsedSlot {
                slot,
                parsed: parsed.map_err(|e| e.to_string()),
            }
        })
        .collect()
}

/// Reads both slots. Two blank slots are [`Error::NoSealedTmk`]; no parseable sealed slot is
/// [`Error::NoUsableSlot`].
pub fn read_slots(disk: &dyn Storage) -> Result<Slots> {
    let slots = parse_slots(disk);
    if slots.iter().all(|s| matches!(s.parsed, Ok(None))) {
        return Err(Error::NoSealedTmk);
    }
    if !slots.iter().any(|s| matches!(s.parsed, Ok(Some(_)))) {
        for s in &slots {
            if let Err(e) = &s.parsed {
                eprintln!("triton-kbs-init: data disk slot {} unusable: {e}", s.slot);
            }
        }
        return Err(Error::NoUsableSlot);
    }
    Ok(Slots(slots))
}

/// The result of [`boot`].
#[derive(Debug)]
pub struct Booted {
    pub state: State,
    pub origin: Origin,
    /// The slot and generation that hold TMK now, after any reseal.
    pub slot: Slot,
    pub generation: u64,
    /// Non-blank slots that boot skipped, with the reason.
    pub ignored: Vec<(Slot, String)>,
}

fn open_slot(
    psp: &dyn DerivedKeySource,
    me: &Identity,
    min_tcb: &Tcb,
    generation: u64,
    blob: &[u8],
) -> Result<seal::Unsealed> {
    let unsealed = seal::unseal(psp, me, min_tcb, blob)?;
    if unsealed.generation != generation {
        return Err(Error::Header(format!(
            "slot generation {generation} does not match the sealed generation {}",
            unsealed.generation
        )));
    }
    Ok(unsealed)
}

/// Unseals the newest slot that opens and meets `min_tcb`, reseals into the other slot if the
/// committed TCB moved, and opens the data area.
pub fn boot(
    disk: &dyn Storage,
    slots: &Slots,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    min_tcb: &Tcb,
) -> Result<Booted> {
    let mut ignored: Vec<(Slot, String)> = Vec::new();
    let mut candidates: Vec<(Slot, u64, &[u8])> = Vec::new();
    for s in &slots.0 {
        match &s.parsed {
            Ok(Some((generation, blob))) => candidates.push((s.slot, *generation, blob)),
            Ok(None) => {}
            Err(e) => ignored.push((s.slot, e.clone())),
        }
    }
    candidates.sort_by_key(|c| std::cmp::Reverse(c.1));
    let mut chosen = None;
    for (slot, generation, blob) in candidates {
        match open_slot(psp, me, min_tcb, generation, blob) {
            Ok(unsealed) => {
                chosen = Some((slot, unsealed));
                break;
            }
            Err(e) => ignored.push((slot, e.to_string())),
        }
    }
    let Some((mut slot, unsealed)) = chosen else {
        for (slot, reason) in &ignored {
            eprintln!("triton-kbs-init: data disk slot {slot} unusable: {reason}");
        }
        return Err(Error::NoUsableSlot);
    };
    for (slot, reason) in &ignored {
        eprintln!("triton-kbs-init: data disk slot {slot} ignored: {reason}");
    }
    let mut generation = unsealed.generation;
    eprintln!("triton-kbs-init: data disk slot {slot} generation {generation}");
    let state = unsealed.state;
    let resealed = unsealed.tcb_moved;
    if resealed {
        (slot, generation) = commit(disk, psp, me, &state, slot, generation)?;
        eprintln!("triton-kbs-init: resealed into data disk slot {slot} generation {generation}");
    }
    disk.open(&disk_key(&state.tmk), false)?;
    let origin = if exists(&disk.state_dir().join(GENESIS_PENDING_FILE))? {
        Origin::Genesis
    } else {
        Origin::Unsealed { resealed }
    };
    Ok(Booted {
        state,
        origin,
        slot,
        generation,
        ignored,
    })
}

/// Seals `state` at `generation + 1` into the slot other than `active` and waits until it is
/// durable. It never writes `active`. Returns the new active slot and generation.
pub fn commit(
    disk: &dyn Storage,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    state: &State,
    active: Slot,
    generation: u64,
) -> Result<(Slot, u64)> {
    let next = generation
        .checked_add(1)
        .ok_or_else(|| Error::Header("generation overflow".into()))?;
    let sector = header::encode(next, &seal::seal(psp, me, state, next)?)?;
    let target = active.other();
    disk.write_slot(target, &sector)?;
    Ok((target, next))
}

/// Creates TMK on a disk whose slots are both blank: formats the data area, clears slot B and
/// writes slot A at generation 1. Only an authenticated genesis request may call this.
pub fn genesis(
    disk: &dyn Storage,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    release: &str,
    min_tcb: &Tcb,
) -> Result<State> {
    let slots = parse_slots(disk);
    if !slots.iter().all(|s| matches!(s.parsed, Ok(None))) {
        return Err(Error::Genesis("a header slot is not blank".into()));
    }
    let committed = Tcb::from_raw(me.committed_tcb, me.turin)?;
    if !committed.meets(min_tcb) {
        return Err(Error::Seal(format!(
            "committed TCB {committed} is below the minimum {min_tcb}"
        )));
    }
    let state = State {
        tmk: generate_tmk(),
        state_version: 0,
        min_release: release.to_owned(),
        ca_epoch: 0,
    };
    let sector = header::encode(1, &seal::seal(psp, me, &state, 1)?)?;
    disk.open(&disk_key(&state.tmk), true)?;
    write_atomic(&disk.state_dir().join(GENESIS_PENDING_FILE), b"", false)?;
    disk.write_slot(Slot::B, &[0; header::SECTOR])?;
    disk.write_slot(Slot::A, &sector)?;
    Ok(state)
}

fn exists(path: &Path) -> Result<bool> {
    path.try_exists()
        .map_err(|e| Error::Io(path.display().to_string(), e))
}

/// `genesis.json`: the CA, the first release and the evidence that binds them.
#[derive(Debug, Serialize)]
pub struct GenesisRecord<'a> {
    pub v: u32,
    pub release: &'a str,
    /// Unpadded base64url of the DER CA certificate.
    pub ca_cert: String,
    /// The canonical binding doc. REPORT_DATA is its hash.
    pub binding: &'a str,
    pub report: String,
    pub vcek: String,
}

/// Writes `genesis.json` for an instance whose origin is genesis, then clears the pending
/// marker. It keeps a record that an interrupted boot already wrote.
pub fn write_genesis_record(dir: &Path, release: &str, instance: &Instance) -> Result<PathBuf> {
    let path = dir.join(GENESIS_RECORD_FILE);
    if !exists(&path)? {
        write_atomic(&path, &genesis_record_json(release, instance)?, false)?;
    }
    let pending = dir.join(GENESIS_PENDING_FILE);
    let io = |e| Error::Io(pending.display().to_string(), e);
    match fs::remove_file(&pending) {
        Ok(()) => sync_dir(dir).map_err(io)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io(e)),
    }
    Ok(path)
}

fn genesis_record_json(release: &str, instance: &Instance) -> Result<Vec<u8>> {
    let binding = std::str::from_utf8(&instance.binding_json)
        .map_err(|e| Error::Seal(format!("binding doc: {e}")))?;
    let record = GenesisRecord {
        v: 1,
        release,
        ca_cert: URL_SAFE_NO_PAD.encode(&instance.ca_der),
        binding,
        report: URL_SAFE_NO_PAD.encode(&instance.report),
        vcek: URL_SAFE_NO_PAD.encode(&instance.vcek),
    };
    serde_json::to_vec(&record).map_err(|e| Error::Seal(e.to_string()))
}

fn tmp_name(name: &str) -> String {
    format!("{name}.tmp")
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    fs::File::open(dir).and_then(|d| d.sync_all())
}

/// Writes through a synced temporary file and a rename. Without `replace`, an existing file
/// is an error.
fn write_atomic(path: &Path, data: &[u8], replace: bool) -> Result<()> {
    let io = |e| Error::Io(path.display().to_string(), e);
    if !replace && path.exists() {
        return Err(io(std::io::ErrorKind::AlreadyExists.into()));
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io(std::io::ErrorKind::InvalidInput.into()))?;
    let tmp = path.with_file_name(tmp_name(name));
    let mut file = fs::File::create(&tmp).map_err(io)?;
    file.write_all(data).map_err(io)?;
    file.sync_all().map_err(io)?;
    fs::rename(&tmp, path).map_err(io)?;
    if let Some(parent) = path.parent() {
        sync_dir(parent).map_err(io)?;
    }
    Ok(())
}
