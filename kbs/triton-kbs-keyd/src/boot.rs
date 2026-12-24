//! Boot: open the newest usable header slot and the data area. Two blank slots are a new disk:
//! boot runs genesis on it, or makes it the disk of a receiver. Any other header with no usable
//! slot is fatal. Each later change of the sealed content writes the other slot.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use triton_kbs_sandbox::console;

use triton_attest::genesis::MAX_RECORD_LEN;
use triton_attest::{GenesisDoc, GenesisRecord, Report, Roots, Tcb, Vcek};

use crate::disk::Storage;
use crate::header::{self, Slot};
use crate::keys::{DerivedKeys, disk_key, generate_secret, genesis_id};
use crate::ratls::{random_key, spki_b64};
use crate::seal::{self, Contents, Identity, Role, State};
use crate::snp::{DerivedKeySource, ReportSource};
use crate::{Error, Result};

/// The genesis record on the encrypted data area. The genesis endpoint serves it.
pub const GENESIS_RECORD_FILE: &str = "genesis.json";
/// Holds the series label. Written before the genesis slot and removed once `genesis.json` is durable.
pub const GENESIS_PENDING_FILE: &str = "genesis-pending";
/// The highest chain position that a header slot of this disk held. It lives on the data area
/// and is written after the slot is durable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Floor {
    pub generation: u64,
    pub state_version: u64,
    v: u32,
}

pub const FLOOR_FILE: &str = "seal-floor.json";
/// The largest floor file a boot reads.
const MAX_FLOOR_LEN: u64 = 256;

/// Reads the floor. A data area without an identity has none.
pub fn read_floor(dir: &Path) -> Result<Option<Floor>> {
    let path = dir.join(FLOOR_FILE);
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

/// Refuses `contents` when it is older than the floor. It writes nothing. Returns whether the
/// floor is at `contents`.
fn check_floor(dir: &Path, contents: &Contents) -> Result<bool> {
    let Some(floor) = read_floor(dir)? else {
        return Ok(false);
    };
    let Some(state) = contents.state() else {
        return Err(Error::Rollback(
            "the sealed slot waits for a handoff, and this disk held an identity before".into(),
        ));
    };
    // Both values carry over each handoff, so neither ever falls.
    if state.generation < floor.generation || state.state_version < floor.state_version {
        return Err(Error::Rollback(format!(
            "the sealed state is generation {} version {}, and this disk held generation {} \
             version {} before",
            state.generation, state.state_version, floor.generation, floor.state_version
        )));
    }
    Ok((state.generation, state.state_version) == (floor.generation, floor.state_version))
}

/// [`check_floor`], and then raises the floor to `contents`. A floor file that is there already is
/// synced again with its directory: an earlier write may have failed after its rename.
pub fn hold_floor(dir: &Path, contents: &Contents) -> Result<()> {
    let path = dir.join(FLOOR_FILE);
    if check_floor(dir, contents)? {
        let synced = fs::File::open(&path).and_then(|f| f.sync_all());
        return synced
            .and_then(|()| sync_dir(dir))
            .map_err(|e| Error::Io(path.display().to_string(), e));
    }
    let Some(state) = contents.state() else {
        return Ok(());
    };
    let floor = Floor {
        generation: state.generation,
        state_version: state.state_version,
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

/// What this boot does with a blank disk. A disk that is in use decides for itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMode {
    /// Serve the identity of the data disk, or run genesis on a blank disk.
    Serve,
    /// [`BootMode::Serve`], and genesis may run under a pre-release tag.
    GenesisPrerelease,
    /// Make a blank disk the disk of a receiver. A disk that is in use boots as in `Serve`.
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

/// Where the content of the disk comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Unsealed; `resealed` is true when the committed TCB moved and the seal was rewritten.
    Unsealed { resealed: bool },
    /// A TMK from genesis whose record is not written yet: this boot's or an interrupted one's.
    Genesis,
    /// This boot made a blank disk the disk of a receiver.
    Receiver,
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

/// What boot does with a blank disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blank<'a> {
    /// Genesis of a new series with the label that the host passed. It takes no default.
    Genesis(Option<&'a str>),
    Receive,
}

/// Opens the disk with `header`: [`boot`], or for a blank header what `blank` says.
pub fn start(
    disk: &dyn Storage,
    header: &Header,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    release: &str,
    min_tcb: &Tcb,
    blank: Blank<'_>,
) -> Result<Booted> {
    let (contents, origin) = match (header, blank) {
        (Header::Sealed(slots), _) => return boot(disk, slots, psp, me, min_tcb),
        (Header::Blank, Blank::Genesis(None)) => {
            return Err(Error::Genesis(
                "a new series needs a label, and the host passed none in opt/one.triton/series"
                    .into(),
            ));
        }
        (Header::Blank, Blank::Genesis(Some(series))) => {
            console!("triton-kbs-keyd: data disk header is blank: genesis");
            let contents = genesis(disk, psp, me, release, min_tcb, series)?;
            (contents, Origin::Genesis)
        }
        (Header::Blank, Blank::Receive) => {
            console!("triton-kbs-keyd: data disk header is blank: a new receiver");
            let contents = Contents {
                disk: generate_secret()?,
                role: Role::Receiving(random_key()?),
            };
            format(disk, psp, me, min_tcb, &contents, |_| Ok(()))?;
            (contents, Origin::Receiver)
        }
    };
    Ok(Booted {
        contents,
        origin,
        slot: Slot::A,
        generation: 1,
        ignored: Vec::new(),
    })
}

/// The result of [`boot`].
#[derive(Debug)]
pub struct Booted {
    pub contents: Contents,
    pub origin: Origin,
    /// The slot and generation that hold the contents now, after any reseal.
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

/// Why [`change`] gives no new contents.
#[derive(Debug)]
pub enum NoChange {
    /// The sealed content is as it was.
    Refused(Error),
    /// A write failed. The disk holds the old or the new content, and the next boot takes
    /// what is there. The caller must stop.
    Unknown(Error),
}

/// Changes the sealed content of a running instance: opens the newest slot, applies `apply` to
/// it, seals the result into the other slot and raises the floor.
pub fn change(
    disk: &dyn Storage,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    min_tcb: &Tcb,
    apply: &mut dyn FnMut(&Contents) -> Result<Role>,
) -> std::result::Result<Contents, NoChange> {
    let refused = |e| NoChange::Refused(e);
    let Header::Sealed(slots) = read_header(disk).map_err(refused)? else {
        return Err(NoChange::Refused(Error::NoUsableSlot));
    };
    let (slot, unsealed, _) = newest(&slots, psp, me, min_tcb).map_err(refused)?;
    let old = unsealed.contents;
    // A slot below the floor is a fallback from a lost newer slot. It gets no successor.
    check_floor(disk.state_dir(), &old).map_err(refused)?;
    let new = Contents {
        role: apply(&old).map_err(refused)?,
        disk: old.disk.clone(),
    };
    let version = |v: &Contents| v.state().map(|s| s.state_version);
    if version(&new).is_none() || version(&new) <= version(&old) {
        return Err(NoChange::Refused(Error::Seal(
            "a change must raise the state version".into(),
        )));
    }
    commit(disk, psp, me, &new, slot, unsealed.generation).map_err(NoChange::Unknown)?;
    // The floor follows the durable slot, and the caller acts on the change after both.
    hold_floor(disk.state_dir(), &new).map_err(NoChange::Unknown)?;
    Ok(new)
}

/// The content of the newest header slot that opens, with no write.
#[cfg(test)]
pub fn sealed_contents(
    disk: &dyn Storage,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    min_tcb: &Tcb,
) -> Result<Contents> {
    let Header::Sealed(slots) = read_header(disk)? else {
        return Err(Error::NoUsableSlot);
    };
    Ok(newest(&slots, psp, me, min_tcb)?.1.contents)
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
    let (mut slot, unsealed, ignored) = newest(slots, psp, me, min_tcb)?;
    for (slot, reason) in &ignored {
        console!("triton-kbs-keyd: data disk slot {slot} ignored: {reason}");
    }
    let mut generation = unsealed.generation;
    console!("triton-kbs-keyd: data disk slot {slot} generation {generation}");
    let contents = unsealed.contents;
    let resealed = unsealed.tcb_moved;
    disk.open(&disk_key(&contents.disk), false)?;
    hold_floor(disk.state_dir(), &contents)?;
    if resealed {
        (slot, generation) = commit(disk, psp, me, &contents, slot, generation)?;
        console!("triton-kbs-keyd: resealed into data disk slot {slot} generation {generation}");
    }
    let origin = if exists(&disk.state_dir().join(GENESIS_PENDING_FILE))? {
        Origin::Genesis
    } else {
        Origin::Unsealed { resealed }
    };
    Ok(Booted {
        contents,
        origin,
        slot,
        generation,
        ignored,
    })
}

/// Seals `contents` at `generation + 1` into the slot other than `active` and waits until it is
/// durable. It never writes `active`. Returns the new active slot and generation.
pub fn commit(
    disk: &dyn Storage,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    contents: &Contents,
    active: Slot,
    generation: u64,
) -> Result<(Slot, u64)> {
    let next = generation
        .checked_add(1)
        .ok_or_else(|| Error::Header("generation overflow".into()))?;
    let sector = header::encode(next, &seal::seal(psp, me, contents, next)?)?;
    let target = active.other();
    disk.write_slot(target, &sector)?;
    Ok((target, next))
}

/// Formats a disk whose slots are both blank for `contents`. `fill` writes the first files. The
/// slot A write comes last, so a failure before it leaves a blank header.
fn format(
    disk: &dyn Storage,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    min_tcb: &Tcb,
    contents: &Contents,
    fill: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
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
    let sector = header::encode(1, &seal::seal(psp, me, contents, 1)?)?;
    disk.open(&disk_key(&contents.disk), true)?;
    fill(disk.state_dir())?;
    hold_floor(disk.state_dir(), contents)?;
    disk.write_slot(Slot::B, &[0; header::SECTOR])?;
    disk.write_slot(Slot::A, &sector)
}

/// Creates TMK and stores the series label on a disk whose slots are both blank.
pub fn genesis(
    disk: &dyn Storage,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    release: &str,
    min_tcb: &Tcb,
    series: &str,
) -> Result<Contents> {
    triton_attest::series::check_label(series).map_err(|e| Error::Genesis(e.to_string()))?;
    let contents = Contents {
        disk: generate_secret()?,
        role: Role::Holding(State::genesis(generate_secret()?, release)),
    };
    format(disk, psp, me, min_tcb, &contents, |dir| {
        write_atomic(&dir.join(GENESIS_PENDING_FILE), series.as_bytes(), false)
    })?;
    Ok(contents)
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
    /// This thread stops after this many more writes, like a VM that loses power.
    pub(crate) static WRITES_LEFT: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// Counts one write of this thread and stops it there when no write is left.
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

#[cfg(not(test))]
#[inline(always)]
pub(crate) fn crash_point() -> Result<()> {
    Ok(())
}

pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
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
    crash_point()?;
    fs::rename(&tmp, path).map_err(io)?;
    crash_point()?;
    if let Some(parent) = path.parent() {
        sync_dir(parent).map_err(io)?;
    }
    Ok(())
}
