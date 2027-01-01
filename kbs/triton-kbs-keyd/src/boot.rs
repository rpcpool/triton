//! Boot: open the newest usable header slot and the data area. Two blank slots are a new disk:
//! boot runs genesis on it, or makes it the disk of a receiver. Any other header with no usable
//! slot is fatal. A reseal writes the other slot, and a change of the role writes both.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::Path;
use triton_kbs_sandbox::console;

use triton_attest::genesis::MAX_DOC_LEN;
use triton_attest::{GenesisDoc, Tcb};

use crate::disk::Storage;
use crate::header::{self, Slot};
use crate::keys::{DerivedKeys, disk_key, generate_secret};
use crate::lines;
use crate::ratls::{random_key, spki_b64};
use crate::seal::{self, Contents, Identity, Role};
use crate::snp::{DerivedKeySource, ReportSource};
use crate::{Error, Result};

/// The genesis doc on the encrypted data area. The genesis endpoint serves it.
pub const GENESIS_FILE: &str = "genesis.json";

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

/// The fw_cfg file with the series label. Genesis needs it. Every other
/// boot takes the series from the genesis doc.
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
    /// This boot ran genesis.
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

/// Opens the disk with `header`: [`boot`], or for a blank header what `blank` says. It prints what
/// the disk is.
pub fn start(
    disk: &dyn Storage,
    header: &Header,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    release: &str,
    min_tcb: &Tcb,
    blank: Blank<'_>,
) -> Result<Booted> {
    let booted = open(disk, header, psp, me, release, min_tcb, blank)?;
    console!(
        "{}",
        lines::opened(release, &booted.contents, booted.origin)
    );
    Ok(booted)
}

fn open(
    disk: &dyn Storage,
    header: &Header,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    release: &str,
    min_tcb: &Tcb,
    blank: Blank<'_>,
) -> Result<Booted> {
    me.check_tcb(min_tcb)?;
    let (contents, origin) = match (header, blank) {
        (Header::Sealed(slots), _) => return boot(disk, slots, psp, me, min_tcb),
        (Header::Blank, Blank::Genesis(None)) => {
            return Err(Error::Genesis(
                "a new series needs a label, and the host passed none in opt/one.triton/series"
                    .into(),
            ));
        }
        (Header::Blank, Blank::Genesis(Some(series))) => {
            console!("{}", lines::GENESIS);
            let contents = genesis(disk, psp, me, release, min_tcb, series)?;
            (contents, Origin::Genesis)
        }
        (Header::Blank, Blank::Receive) => {
            console!("triton-kbs-keyd: data disk header is blank: a new receiver");
            let contents = Contents {
                disk: generate_secret()?,
                role: Role::Receiving(random_key()?),
            };
            format(disk, psp, me, min_tcb, &contents, None)?;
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

/// Why [`change`] did not finish.
#[derive(Debug)]
pub enum NoChange {
    /// The sealed content is as it was.
    Refused(Error),
    /// A write failed. The disk holds the old or the new content, and the next boot takes
    /// what is there. The caller must stop.
    Unknown(Error),
}

/// Changes the role of a running instance: opens the newest slot, applies `apply` to its role and
/// seals the result into both slots. No slot with the old role stays behind.
pub fn change(
    disk: &dyn Storage,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    min_tcb: &Tcb,
    apply: &mut dyn FnMut(&Role) -> Result<Role>,
) -> std::result::Result<(), NoChange> {
    let refused = NoChange::Refused;
    me.check_tcb(min_tcb).map_err(refused)?;
    let Header::Sealed(slots) = read_header(disk).map_err(refused)? else {
        return Err(NoChange::Refused(Error::NoUsableSlot));
    };
    let (slot, unsealed, _) = newest(&slots, psp, me, min_tcb).map_err(refused)?;
    let contents = Contents {
        role: apply(&unsealed.contents.role).map_err(refused)?,
        disk: unsealed.contents.disk.clone(),
    };
    commit(disk, psp, me, &contents, slot, unsealed.generation)
        .and_then(|(slot, generation)| commit(disk, psp, me, &contents, slot, generation))
        .map(drop)
        .map_err(NoChange::Unknown)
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
    me.check_tcb(min_tcb)?;
    let (mut slot, unsealed, ignored) = newest(slots, psp, me, min_tcb)?;
    for (slot, reason) in &ignored {
        console!("triton-kbs-keyd: data disk slot {slot} ignored: {reason}");
    }
    let mut generation = unsealed.generation;
    console!("triton-kbs-keyd: data disk slot {slot} generation {generation}");
    let contents = unsealed.contents;
    let resealed = unsealed.tcb_moved;
    disk.open(&disk_key(&contents.disk), false)?;
    if resealed {
        (slot, generation) = commit(disk, psp, me, &contents, slot, generation)?;
        console!("triton-kbs-keyd: resealed into data disk slot {slot} generation {generation}");
    }
    let origin = Origin::Unsealed { resealed };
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

/// Formats a disk whose slots are both blank for `contents`, with the genesis doc of a new
/// identity. The slot A write comes last, so a failure before it leaves a blank header.
fn format(
    disk: &dyn Storage,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    min_tcb: &Tcb,
    contents: &Contents,
    genesis: Option<&GenesisDoc>,
) -> Result<()> {
    let slots = parse_slots(disk);
    if !slots.iter().all(|s| matches!(s.parsed, Ok(None))) {
        return Err(Error::Genesis("a header slot is not blank".into()));
    }
    me.check_tcb(min_tcb)?;
    let sector = header::encode(1, &seal::seal(psp, me, contents, 1)?)?;
    disk.open(&disk_key(&contents.disk), true)?;
    if let Some(doc) = genesis {
        let path = disk.state_dir().join(GENESIS_FILE);
        write_atomic(&path, &doc.canonical_json()?, true)?;
    }
    disk.write_slot(Slot::B, &[0; header::SECTOR])?;
    disk.write_slot(Slot::A, &sector)
}

/// Creates TMK and stores its genesis doc on a disk whose slots are both blank.
pub fn genesis(
    disk: &dyn Storage,
    psp: &dyn DerivedKeySource,
    me: &Identity,
    release: &str,
    min_tcb: &Tcb,
    series: &str,
) -> Result<Contents> {
    triton_attest::series::check_label(series).map_err(|e| Error::Genesis(e.to_string()))?;
    let tmk = generate_secret()?;
    let doc = genesis_doc(&tmk, release, series)?;
    let contents = Contents {
        disk: generate_secret()?,
        role: Role::Holding(tmk),
    };
    format(disk, psp, me, min_tcb, &contents, Some(&doc))?;
    Ok(contents)
}

pub(crate) fn exists(path: &Path) -> Result<bool> {
    path.try_exists()
        .map_err(|e| Error::Io(path.display().to_string(), e))
}

/// The genesis doc for TMK: the series label, the release and the CA, token and registry keys.
pub fn genesis_doc(tmk: &[u8; 32], release: &str, series: &str) -> Result<GenesisDoc> {
    let keys = DerivedKeys::derive(tmk);
    let doc = GenesisDoc {
        v: triton_attest::genesis::VERSION,
        release: release.to_owned(),
        series: series.to_owned(),
        ca_pub: spki_b64(&keys.ca)?,
        token_pub: spki_b64(&keys.token)?,
        reg_pub: spki_b64(&keys.registry)?,
    };
    doc.validate()?;
    Ok(doc)
}

/// Reads the genesis doc and checks that it names the keys of this TMK.
pub fn load_genesis(dir: &Path, tmk: &[u8; 32]) -> Result<GenesisDoc> {
    let path = dir.join(GENESIS_FILE);
    let mut raw = Vec::new();
    fs::File::open(&path)
        .and_then(|f| f.take(MAX_DOC_LEN as u64 + 1).read_to_end(&mut raw))
        .map_err(|e| Error::Io(path.display().to_string(), e))?;
    let doc = GenesisDoc::from_canonical_json(&raw)?;
    if doc != genesis_doc(tmk, &doc.release, &doc.series)? {
        return Err(Error::Record("the stored doc names other keys".into()));
    }
    Ok(doc)
}

fn tmp_name(name: &str) -> String {
    format!("{name}.tmp")
}

#[cfg(test)]
thread_local! {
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
    fs::File::open(dir).and_then(|d| d.sync_all())
}

/// Writes through a synced temporary file and a rename. Without `replace`, an existing file
/// is an error.
pub(crate) fn write_atomic(path: &Path, data: &[u8], replace: bool) -> Result<()> {
    write_atomic_mode(path, data, replace, None)
}

/// Like [`write_atomic`], setting the file mode when `mode` is `Some`.
pub(crate) fn write_atomic_mode(
    path: &Path,
    data: &[u8],
    replace: bool,
    mode: Option<u32>,
) -> Result<()> {
    let io = |e| Error::Io(path.display().to_string(), e);
    if !replace && path.exists() {
        return Err(io(std::io::ErrorKind::AlreadyExists.into()));
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io(std::io::ErrorKind::InvalidInput.into()))?;
    let tmp = path.with_file_name(tmp_name(name));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(m);
    }
    let mut file = opts.open(&tmp).map_err(io)?;
    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(m))
            .map_err(io)?;
    }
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
