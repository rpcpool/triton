//! Boot: unseal TMK from the newest usable header slot and open the data area. A reseal
//! writes the other slot. Two blank slots run genesis. Any other header with no usable slot
//! is fatal.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use triton_kbs_sandbox::console;

use triton_attest::genesis::MAX_RECORD_LEN;
use triton_attest::{GenesisDoc, GenesisRecord, Report, Roots, Tcb, Vcek};

use crate::disk::Storage;
use crate::header::{self, Slot};
use crate::keys::{DerivedKeys, disk_key, generate_tmk, genesis_id};
use crate::ratls::spki_b64;
use crate::seal::{self, Identity, State};
use crate::snp::{DerivedKeySource, ReportSource};
use crate::{Error, Result};

/// The genesis record on the encrypted data area. The genesis endpoint serves it.
pub const GENESIS_RECORD_FILE: &str = "genesis.json";
/// Holds the series label. Written before the genesis slot and removed once `genesis.json` is durable.
pub const GENESIS_PENDING_FILE: &str = "genesis-pending";
/// The layout marker on the data area: `{"release":..,"v":..}`, written at genesis.
pub const FORMAT_FILE: &str = "format.json";
/// The data area layout that this build reads and writes.
pub const LAYOUT_VERSION: u32 = 1;
/// The largest layout marker a boot reads.
const MAX_FORMAT_LEN: u64 = 4096;

/// The layout marker. `release` names the build that wrote it. A later minor revision may add
/// fields, so unknown fields are ignored.
#[derive(serde::Serialize, serde::Deserialize)]
struct Format {
    release: String,
    v: u32,
}

fn write_format(dir: &Path, release: &str) -> Result<()> {
    let format = Format {
        release: release.to_owned(),
        v: LAYOUT_VERSION,
    };
    let json = serde_json::to_vec(&format).map_err(|e| Error::Disk(e.to_string()))?;
    write_atomic(&dir.join(FORMAT_FILE), &json, false)
}

/// Checks the layout marker of an open data area and returns its version. A newer version is
/// fatal. A data area without a marker has layout 1, and this writes the marker.
pub fn check_format(dir: &Path, release: &str) -> Result<u32> {
    let path = dir.join(FORMAT_FILE);
    let io = |e| Error::Io(path.display().to_string(), e);
    if !exists(&path)? {
        console!("triton-kbs-keyd: no {FORMAT_FILE}: the data area has layout 1");
        write_format(dir, release)?;
        return Ok(1);
    }
    let mut raw = Vec::new();
    // One byte past the limit shows an oversized marker, which stops the boot.
    fs::File::open(&path)
        .and_then(|f| f.take(MAX_FORMAT_LEN + 1).read_to_end(&mut raw))
        .map_err(io)?;
    if raw.len() as u64 > MAX_FORMAT_LEN {
        return Err(Error::Disk(format!(
            "{FORMAT_FILE} is larger than {MAX_FORMAT_LEN} bytes"
        )));
    }
    let format: Format = serde_json::from_slice(&raw)
        .map_err(|e| Error::Disk(format!("{FORMAT_FILE} is not a layout marker: {e}")))?;
    if format.v == 0 {
        return Err(Error::Disk(format!("{FORMAT_FILE} has layout version 0")));
    }
    if format.v > LAYOUT_VERSION {
        return Err(Error::Disk(format!(
            "data area layout version {} from {:?} is newer than version {LAYOUT_VERSION} of \
             this build; start the release that wrote it",
            format.v, format.release
        )));
    }
    Ok(format.v)
}

/// The highest chain position that this build sealed into a header slot of this disk. It
/// lives on the data area and is written after the slot is durable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Floor {
    pub generation: u64,
    pub grants: u64,
    v: u32,
}

/// The largest floor file a boot reads.
const MAX_FLOOR_LEN: u64 = 256;

fn floor_path(dir: &Path, me: &Identity) -> PathBuf {
    dir.join(format!(
        "seal-floor-{}.json",
        hex::encode(&me.measurement[..16])
    ))
}

/// Reads the floor of this build. A data area without one has none.
pub fn read_floor(dir: &Path, me: &Identity) -> Result<Option<Floor>> {
    let path = floor_path(dir, me);
    if !exists(&path)? {
        return Ok(None);
    }
    let mut raw = Vec::new();
    fs::File::open(&path)
        .and_then(|f| f.take(MAX_FLOOR_LEN + 1).read_to_end(&mut raw))
        .map_err(|e| Error::Io(path.display().to_string(), e))?;
    let floor: Floor = serde_json::from_slice(&raw)
        .map_err(|e| Error::Rollback(format!("the seal floor does not parse: {e}")))?;
    if floor.v != 1 {
        return Err(Error::Rollback(
            "the seal floor has an unknown version".into(),
        ));
    }
    Ok(Some(floor))
}

/// Refuses `state` when its generation or its grant count is below the floor. It writes
/// nothing. Returns whether `state` is the floor.
pub fn check_floor(dir: &Path, me: &Identity, state: &State) -> Result<bool> {
    let at = (state.generation, state.grants);
    let Some(floor) = read_floor(dir, me)? else {
        return Ok(false);
    };
    let held = (floor.generation, floor.grants);
    // The grant count carries over each handoff, so neither value ever falls.
    if at.0 < held.0 || at.1 < held.1 {
        return Err(Error::Rollback(format!(
            "the sealed state holds generation {} with {} grants, and this build sealed \
             generation {} with {} grants on this disk before",
            at.0, at.1, held.0, held.1
        )));
    }
    Ok(at == held)
}

/// [`check_floor`], and then raises the floor to `state`. A floor file that holds `state`
/// already is synced again with its directory: an earlier write may have failed after its rename.
pub fn hold_floor(dir: &Path, me: &Identity, state: &State) -> Result<()> {
    let at = (state.generation, state.grants);
    let path = floor_path(dir, me);
    if check_floor(dir, me, state)? {
        let synced = fs::File::open(&path).and_then(|f| f.sync_all());
        return synced
            .and_then(|()| sync_dir(dir))
            .map_err(|e| Error::Io(path.display().to_string(), e));
    }
    let floor = Floor {
        generation: at.0,
        grants: at.1,
        v: 1,
    };
    let json = serde_json::to_vec(&floor).map_err(|e| Error::Disk(e.to_string()))?;
    write_atomic(&path, &json, true)
}

/// Refuses genesis under a pre-release tag unless the host asked for it by name.
pub fn check_genesis_tag(release: &str, prerelease_ok: bool) -> Result<()> {
    let tag = triton_attest::handoff::ReleaseTag::parse(release)?;
    if !tag.is_stable() && !prerelease_ok {
        return Err(Error::Genesis(format!(
            "{release} is a pre-release; a new identity under it needs boot mode \
             genesis-prerelease"
        )));
    }
    Ok(())
}

/// The fw_cfg file with the series label. Genesis needs it; a later boot only compares it.
pub const FW_CFG_SERIES: &str = "/sys/firmware/qemu_fw_cfg/by_name/opt/one.triton/series/raw";

/// Parses the label file: one label, with or without a line end.
pub fn parse_series(raw: Option<&[u8]>) -> Result<Option<String>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let label = std::str::from_utf8(raw.strip_suffix(b"\n").unwrap_or(raw))
        .map_err(|_| Error::Series("the host passed a label that is not UTF-8".into()))?;
    triton_attest::series::check_label(label).map_err(|e| Error::Series(e.to_string()))?;
    Ok(Some(label.to_owned()))
}

/// Reads the label that the host passed, if any. A malformed label stops the boot.
pub fn read_series() -> Result<Option<String>> {
    parse_series(crate::endorse::read_fw_cfg_bounded(FW_CFG_SERIES, 16)?.as_deref())
}

/// The series of this instance is the one in its genesis record. A host label is a guard
/// only: one that differs from the record stops the boot.
pub fn check_series(doc: &GenesisDoc, host: Option<&str>) -> Result<()> {
    match host {
        Some(label) if label != doc.series => Err(Error::Series(format!(
            "the host passed series {label}, and the genesis record of this disk names series {}",
            doc.series
        ))),
        _ => Ok(()),
    }
}

/// The fw_cfg file with the boot mode. The host picks the mode, and no mode gives it a key.
pub const FW_CFG_BOOT_MODE: &str = "/sys/firmware/qemu_fw_cfg/by_name/opt/one.triton/boot-mode/raw";

/// What this boot does. Without the file the VM serves the identity of its data disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMode {
    /// Unseal or adopt the identity of the data disk, or run genesis on a blank disk.
    Serve,
    /// [`BootMode::Serve`], and genesis may run under a pre-release tag.
    GenesisPrerelease,
    /// Hold no identity and no disk: wait for one handoff grant, seal it and power off.
    Receive,
}

impl BootMode {
    /// Parses the file content: one word, with or without a line end.
    pub fn parse(raw: Option<&[u8]>) -> Result<Self> {
        let Some(raw) = raw else {
            return Ok(Self::Serve);
        };
        match raw.strip_suffix(b"\n").unwrap_or(raw) {
            b"serve" => Ok(Self::Serve),
            b"genesis-prerelease" => Ok(Self::GenesisPrerelease),
            b"receive" => Ok(Self::Receive),
            _ => Err(Error::Config("unknown boot mode".into())),
        }
    }

    /// Reads the mode that the host passed.
    pub fn read() -> Result<Self> {
        Self::parse(crate::endorse::read_fw_cfg_bounded(FW_CFG_BOOT_MODE, 32)?.as_deref())
    }
}

/// How this boot obtained TMK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Unsealed; `resealed` is true when the committed TCB moved and the seal was rewritten.
    Unsealed { resealed: bool },
    /// A TMK from genesis whose record is not written yet: this boot's or an interrupted one's.
    Genesis,
    /// The state of a transfer seal, committed to a header slot by this boot.
    Adopted,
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

/// Both header slots, with at least one parseable sealed blob.
#[derive(Debug, Clone)]
pub struct Slots(Vec<ParsedSlot>);

/// What the data disk header holds.
#[derive(Debug, Clone)]
pub enum Header {
    /// Both slots read back as all zeros: the disk is new, and boot runs genesis.
    Blank,
    Sealed(Slots),
}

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

/// Reads both slots. Only two slots that read back as all zeros are [`Header::Blank`]. An
/// unreadable or malformed slot with no parseable sealed slot beside it is [`Error::NoUsableSlot`].
pub fn read_header(disk: &dyn Storage) -> Result<Header> {
    let slots = parse_slots(disk);
    if slots.iter().all(|s| matches!(s.parsed, Ok(None))) {
        return Ok(Header::Blank);
    }
    if !slots.iter().any(|s| matches!(s.parsed, Ok(Some(_)))) {
        for s in &slots {
            if let Err(e) = &s.parsed {
                console!("triton-kbs-keyd: data disk slot {} unusable: {e}", s.slot);
            }
        }
        return Err(Error::NoUsableSlot);
    }
    Ok(Header::Sealed(Slots(slots)))
}

/// Gets TMK from `header`: genesis on a blank header, otherwise [`boot`]. `series` is the
/// label that the host passed. Genesis needs it and takes no default.
pub fn start(
    disk: &dyn Storage,
    header: &Header,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    release: &str,
    min_tcb: &Tcb,
    series: Option<&str>,
) -> Result<Booted> {
    match header {
        Header::Blank => {
            let Some(series) = series else {
                return Err(Error::Genesis(
                    "a new series needs a label, and the host passed none in \
                     opt/one.triton/series"
                        .into(),
                ));
            };
            console!("triton-kbs-keyd: data disk header is blank: genesis");
            let state = genesis(disk, psp, me, release, min_tcb, series)?;
            Ok(Booted {
                state,
                origin: Origin::Genesis,
                slot: Slot::A,
                generation: 1,
                ignored: Vec::new(),
            })
        }
        Header::Sealed(slots) => boot_checked(disk, slots, psp, me, min_tcb, Some(release)),
    }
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

/// A non-blank slot that did not open, and why.
type Skipped = Vec<(Slot, String)>;

/// The newest slot that opens and meets `min_tcb`, unsealed, and the non-blank slots it skipped.
fn newest(
    slots: &Slots,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    min_tcb: &Tcb,
) -> Result<(Slot, seal::Unsealed, Skipped)> {
    let mut ignored: Skipped = Vec::new();
    let mut candidates: Vec<(Slot, u64, &[u8])> = Vec::new();
    for s in &slots.0 {
        match &s.parsed {
            Ok(Some((generation, blob))) => candidates.push((s.slot, *generation, blob)),
            Ok(None) => {}
            Err(e) => ignored.push((s.slot, e.clone())),
        }
    }
    candidates.sort_by_key(|c| std::cmp::Reverse(c.1));
    for (slot, generation, blob) in candidates {
        match open_slot(psp, me, min_tcb, generation, blob) {
            Ok(unsealed) => return Ok((slot, unsealed, ignored)),
            // A firmware failure says nothing about the slot, so it never falls back.
            Err(e @ Error::Firmware(_)) => return Err(e),
            Err(e) => ignored.push((slot, e.to_string())),
        }
    }
    for (slot, reason) in &ignored {
        console!("triton-kbs-keyd: data disk slot {slot} unusable: {reason}");
    }
    Err(Error::NoUsableSlot)
}

/// Raises the grant counter of a running instance: unseals the newest slot that opens, adds
/// one grant and seals the result into the other slot. Returns the state with the new count.
/// `held` is the identity and the chain position that the instance holds in memory.
pub fn count_grant(
    disk: &dyn Storage,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    min_tcb: &Tcb,
    held: &crate::handoff::Held,
) -> Result<State> {
    let Header::Sealed(slots) = read_header(disk)? else {
        return Err(Error::NoUsableSlot);
    };
    let (slot, unsealed, _) = newest(&slots, psp, me, min_tcb)?;
    let mut state = unsealed.state;
    // A header that moved under a running instance gets no new count and no ciphertext.
    held.check(&state)?;
    // A slot below the floor is a fallback from a lost newer slot. It gets no new count.
    hold_floor(disk.state_dir(), me, &state)?;
    state.grants = state
        .grants
        .checked_add(1)
        .ok_or_else(|| Error::Handoff("grant counter overflow".into()))?;
    commit(disk, psp, me, &state, slot, unsealed.generation)?;
    // The floor follows the durable slot, and the caller makes the ciphertext after both.
    hold_floor(disk.state_dir(), me, &state)?;
    Ok(state)
}

/// Makes a count that landed with a failure durable. The newest slot that opens must hold
/// `landed`. Its checked bytes are written again, and the floor rises to it after that write.
pub fn hold_landed(
    disk: &dyn Storage,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    min_tcb: &Tcb,
    landed: &crate::handoff::Held,
) -> Result<()> {
    let Header::Sealed(slots) = read_header(disk)? else {
        return Err(Error::NoUsableSlot);
    };
    let (slot, unsealed, _) = newest(&slots, psp, me, min_tcb)?;
    landed.check(&unsealed.state)?;
    // The first write may be in memory alone, and the floor must never pass the durable slot.
    // The sector is built from the blob that opened: the host can change the disk meanwhile.
    let blob = slots.0.iter().find_map(|s| match &s.parsed {
        Ok(Some((_, blob))) if s.slot == slot => Some(blob),
        _ => None,
    });
    let sector = header::encode(unsealed.generation, blob.ok_or(Error::NoUsableSlot)?)?;
    disk.write_slot(slot, &sector)?;
    hold_floor(disk.state_dir(), me, &unsealed.state)
}

/// The state in the newest header slot that opens, with no write.
#[cfg(test)]
pub fn sealed_state(
    disk: &dyn Storage,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    min_tcb: &Tcb,
) -> Result<State> {
    let Header::Sealed(slots) = read_header(disk)? else {
        return Err(Error::NoUsableSlot);
    };
    Ok(newest(&slots, psp, me, min_tcb)?.1.state)
}

/// Unseals the newest slot that opens and meets `min_tcb`, opens the data area, and reseals into
/// the other slot if the committed TCB moved.
pub fn boot(
    disk: &dyn Storage,
    slots: &Slots,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    min_tcb: &Tcb,
) -> Result<Booted> {
    boot_checked(disk, slots, psp, me, min_tcb, None)
}

/// [`boot`], with the layout check for `release` before any slot write.
fn boot_checked(
    disk: &dyn Storage,
    slots: &Slots,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    min_tcb: &Tcb,
    release: Option<&str>,
) -> Result<Booted> {
    let (mut slot, unsealed, ignored) = newest(slots, psp, me, min_tcb)?;
    for (slot, reason) in &ignored {
        console!("triton-kbs-keyd: data disk slot {slot} ignored: {reason}");
    }
    let mut generation = unsealed.generation;
    console!("triton-kbs-keyd: data disk slot {slot} generation {generation}");
    let state = unsealed.state;
    let resealed = unsealed.tcb_moved;
    // A data area that this build refuses keeps both header slots as they are.
    disk.open(&disk_key(&state.tmk), false)?;
    if let Some(release) = release {
        check_format(disk.state_dir(), release)?;
    }
    hold_floor(disk.state_dir(), me, &state)?;
    if resealed {
        (slot, generation) = commit(disk, psp, me, &state, slot, generation)?;
        console!("triton-kbs-keyd: resealed into data disk slot {slot} generation {generation}");
    }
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

/// The highest generation that a slot without a valid seal may set for the next commit. Any
/// host can write such a slot, and every later commit needs a generation above the last.
pub const UNSEALED_GENERATION_MAX: u64 = u64::MAX / 2;

/// Boots a disk with the adoption file `adopt` of a receiver. A slot at the generation of its
/// record boots as usual. Otherwise the seal must open, and the chain on the disk must lead to it.
#[allow(clippy::too_many_arguments)]
pub fn start_adopting(
    disk: &dyn Storage,
    header: &Header,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    release: &str,
    min_tcb: &Tcb,
    adopt: &crate::handoff::adopt::Adopt,
    roots: &Roots,
    known: &[triton_attest::authority::Descriptor],
    series: Option<&str>,
) -> Result<Booted> {
    use crate::handoff::receive::TRANSFER_GENERATION;
    let Header::Sealed(slots) = header else {
        return Err(Error::Handoff(
            "a transfer seal needs the data disk of the identity, and the header is blank".into(),
        ));
    };
    let record = adopt.link.record()?;
    let (generation, head) = (record.generation, record.hash()?);
    let opened = match newest(slots, psp, me, min_tcb) {
        Ok((slot, unsealed, _)) => Some((slot, unsealed.state, unsealed.generation)),
        Err(e @ Error::Firmware(_)) => return Err(e),
        Err(_) => None,
    };
    if let Some((_, held, _)) = &opened {
        if held.generation > generation {
            return Err(Error::Handoff(format!(
                "the header is at generation {}, newer than generation {generation} of the \
                 adoption file; start without the file",
                held.generation
            )));
        }
        if held.generation == generation {
            if held.chain_head != head {
                return Err(Error::Handoff(format!(
                    "the header holds another generation {generation} than the adoption file"
                )));
            }
            console!("triton-kbs-keyd: generation {generation} is in the header already");
            return boot_checked(disk, slots, psp, me, min_tcb, Some(release));
        }
    }
    let state = match seal::unseal(psp, me, min_tcb, &adopt.seal) {
        Ok(unsealed) if unsealed.generation == TRANSFER_GENERATION => unsealed.state,
        Ok(_) => {
            return Err(Error::Handoff(
                "the seal in the adoption file is no transfer seal".into(),
            ));
        }
        Err(e @ Error::Firmware(_)) => return Err(e),
        Err(e) => {
            return Err(Error::Handoff(format!(
                "the transfer seal does not open: the adoption file is damaged, or it is for \
                 another chip or build ({e})"
            )));
        }
    };
    if (state.generation, state.chain_head) != (generation, head) {
        return Err(Error::Handoff(
            "the transfer seal is for another record than the one in the adoption file".into(),
        ));
    }
    if let Some((_, held, _)) = &opened
        && genesis_id(&state.tmk) != genesis_id(&held.tmk)
    {
        return Err(Error::Handoff(
            "the transfer seal holds another identity than the header".into(),
        ));
    }
    disk.open(&disk_key(&state.tmk), false)?;
    let dir = disk.state_dir();
    check_format(dir, release)?;
    // A transfer seal below the floor or below the count of the slot that opens writes no
    // chain and no slot.
    check_floor(dir, me, &state)?;
    if let Some((_, held, _)) = &opened
        && state.grants < held.grants
    {
        return Err(Error::Rollback(format!(
            "the transfer seal holds {} grants, and the newest header slot that opens holds {}",
            state.grants, held.grants
        )));
    }
    let record = load_genesis_record(dir, &state.tmk)?;
    // The adopted series is the one in the record. A host label for another one writes nothing.
    check_series(&record.doc, series)?;
    let approvers = crate::handoff::adopt::Approvers {
        genesis: record.doc.handoff_authority.clone(),
        known: known.to_vec(),
    };
    let genesis_hash = record.hash()?;
    let chain = crate::handoff::adopt::join_chain(dir, &genesis_hash, &adopt.link)?;
    let chain =
        crate::handoff::adopt::check_chain(&chain, &genesis_hash, &state, roots, &approvers)?;
    // The stored chain stays until the slot is durable.
    crate::handoff::adopt::stage_chain(dir, &chain)?;
    // The slot that opens stays. Otherwise the slot with the older generation goes.
    let generations: Vec<(Slot, u64)> = slots
        .0
        .iter()
        .map(|s| match &s.parsed {
            Ok(Some((generation, _))) => (s.slot, *generation),
            _ => (s.slot, 0),
        })
        .collect();
    let target = match &opened {
        Some((slot, _, _)) => slot.other(),
        None => generations
            .iter()
            .min_by_key(|(_, generation)| *generation)
            .map_or(Slot::A, |(slot, _)| *slot),
    };
    // The seal authenticates the generation of the slot that opened. A slot that did not
    // open sets the next generation only when no slot opened and its value leaves room.
    let top = match &opened {
        Some((_, _, generation)) => *generation,
        None => generations
            .iter()
            .map(|(_, g)| *g)
            .filter(|g| *g <= UNSEALED_GENERATION_MAX)
            .max()
            .unwrap_or(0),
    };
    let (slot, generation) = commit(disk, psp, me, &state, target.other(), top)?;
    crate::handoff::adopt::promote_chain(dir, &chain)?;
    hold_floor(dir, me, &state)?;
    console!(
        "triton-kbs-keyd: adopted generation {} into data disk slot {slot} generation {generation}",
        state.generation
    );
    Ok(Booted {
        state,
        origin: Origin::Adopted,
        slot,
        generation,
        ignored: Vec::new(),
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

/// Creates TMK and stores the series label on a disk whose slots are both blank. The slot A
/// write comes last, so a failure before it leaves a blank header.
pub fn genesis(
    disk: &dyn Storage,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    release: &str,
    min_tcb: &Tcb,
    series: &str,
) -> Result<State> {
    triton_attest::series::check_label(series).map_err(|e| Error::Genesis(e.to_string()))?;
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
    let state = State::genesis(generate_tmk()?, release);
    let sector = header::encode(1, &seal::seal(psp, me, &state, 1)?)?;
    disk.open(&disk_key(&state.tmk), true)?;
    write_format(disk.state_dir(), release)?;
    hold_floor(disk.state_dir(), me, &state)?;
    let pending = disk.state_dir().join(GENESIS_PENDING_FILE);
    write_atomic(&pending, series.as_bytes(), false)?;
    disk.write_slot(Slot::B, &[0; header::SECTOR])?;
    disk.write_slot(Slot::A, &sector)?;
    Ok(state)
}

pub(crate) fn exists(path: &Path) -> Result<bool> {
    path.try_exists()
        .map_err(|e| Error::Io(path.display().to_string(), e))
}

/// The series label that [`genesis`] stored for the record that is not written yet.
pub fn pending_series(dir: &Path) -> Result<String> {
    let path = dir.join(GENESIS_PENDING_FILE);
    let mut raw = Vec::new();
    fs::File::open(&path)
        .and_then(|f| f.take(17).read_to_end(&mut raw))
        .map_err(|e| Error::Io(path.display().to_string(), e))?;
    let label = String::from_utf8(raw)
        .map_err(|_| Error::Genesis("the stored series label is not UTF-8".into()))?;
    triton_attest::series::check_label(&label).map_err(|e| Error::Genesis(e.to_string()))?;
    Ok(label)
}

/// The genesis doc for TMK: the series label, the genesis ID, the epoch 0 CA, token and
/// registry keys, and the hash of this build's handoff authority descriptor.
pub fn genesis_doc(tmk: &[u8; 32], release: &str, series: &str) -> Result<GenesisDoc> {
    let keys = DerivedKeys::derive(tmk, 0);
    let doc = GenesisDoc {
        v: triton_attest::genesis::VERSION,
        genesis_id: genesis_id(tmk),
        release: release.to_owned(),
        series: series.to_owned(),
        ca_epoch: 0,
        ca_pub: spki_b64(&keys.ca)?,
        token_pub: spki_b64(&keys.token)?,
        reg_pub: spki_b64(&keys.registry)?,
        handoff_authority: hex::encode(triton_attest::authority::descriptor().hash()?),
    };
    doc.validate()?;
    Ok(doc)
}

/// Writes `genesis.json` and clears the pending marker. The report binds the doc hash, which
/// covers the series label. It keeps a record that an interrupted boot already wrote.
pub fn write_genesis_record(
    dir: &Path,
    tmk: &[u8; 32],
    release: &str,
    series: &str,
    reports: &dyn ReportSource,
    roots: &Roots,
) -> Result<PathBuf> {
    let path = dir.join(GENESIS_RECORD_FILE);
    if !exists(&path)? {
        let doc = genesis_doc(tmk, release, series)?;
        let hash = doc.hash()?;
        let evidence = reports.report(&hash)?;
        // Check our own evidence before it is stored: VCEK chain, signature and REPORT_DATA.
        let report = Report::from_bytes(&evidence.report)?;
        let vcek = Vcek::from_der(&evidence.vcek)?;
        vcek.chain_to(roots)?;
        report.verify_signature(&vcek)?;
        if report.report_data() != &hash {
            return Err(Error::Record(
                "the report does not bind the genesis doc".into(),
            ));
        }
        let record = GenesisRecord {
            doc,
            report: evidence.report,
            vcek: Some(evidence.vcek),
        };
        write_atomic(&path, &record.to_json()?, false)?;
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

/// Reads `genesis.json` and checks that it names the keys of this TMK. The record keeps the
/// series label and the handoff authority of genesis; the genesis hash covers both.
pub fn load_genesis_record(dir: &Path, tmk: &[u8; 32]) -> Result<GenesisRecord> {
    let path = dir.join(GENESIS_RECORD_FILE);
    let io = |e| Error::Io(path.display().to_string(), e);
    let mut raw = Vec::new();
    fs::File::open(&path)
        .and_then(|f| f.take(MAX_RECORD_LEN as u64 + 1).read_to_end(&mut raw))
        .map_err(io)?;
    let record = GenesisRecord::from_json(&raw)?;
    let expected = GenesisDoc {
        handoff_authority: record.doc.handoff_authority.clone(),
        ..genesis_doc(tmk, &record.doc.release, &record.doc.series)?
    };
    if record.doc != expected {
        return Err(Error::Record("the stored record names other keys".into()));
    }
    Ok(record)
}

/// Checks the genesis record against the generation that this instance serves. Generation 0
/// runs on a build with the authority that the genesis doc names. A later generation got the
/// identity through a handoff that an earlier authority approved, and its build may name another.
pub fn check_authority(doc: &GenesisDoc, generation: u64) -> Result<()> {
    let own = hex::encode(triton_attest::authority::descriptor().hash()?);
    if generation == 0 && doc.handoff_authority != own {
        return Err(Error::Record(format!(
            "the genesis record names handoff authority {} and this build has {own}; \
             generation 0 runs only on a build with the genesis authority",
            doc.handoff_authority
        )));
    }
    Ok(())
}

fn tmp_name(name: &str) -> String {
    format!("{name}.tmp")
}

#[cfg(test)]
thread_local! {
    /// The directory syncs that this thread still fails, and the ones that it made.
    pub(crate) static FAIL_DIR_SYNCS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    pub(crate) static DIR_SYNCS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if FAIL_DIR_SYNCS.get() > 0 {
        FAIL_DIR_SYNCS.set(FAIL_DIR_SYNCS.get() - 1);
        return Err(std::io::Error::from_raw_os_error(5));
    }
    fs::File::open(dir).and_then(|d| d.sync_all())?;
    #[cfg(test)]
    DIR_SYNCS.set(DIR_SYNCS.get() + 1);
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// The boot stops after this many more writes, like a power loss.
    pub(crate) static WRITES_LEFT: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn crash_point() -> Result<()> {
    match WRITES_LEFT.get() {
        Some(0) => Err(Error::Disk("stopped after a write".into())),
        left => {
            WRITES_LEFT.set(left.map(|n| n - 1));
            Ok(())
        }
    }
}

/// Writes through a synced temporary file and a rename. Without `replace`, an existing file
/// is an error.
pub(crate) fn write_atomic(path: &Path, data: &[u8], replace: bool) -> Result<()> {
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
    #[cfg(test)]
    crash_point()?;
    fs::rename(&tmp, path).map_err(io)?;
    #[cfg(test)]
    crash_point()?;
    if let Some(parent) = path.parent() {
        sync_dir(parent).map_err(io)?;
    }
    Ok(())
}
