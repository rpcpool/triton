//! Trustee's state on the data disk. Before each start the init writes the measured resource
//! policy into Trustee's policy storage, so a stored copy never outlives a restart.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use triton_attest::{Cpu, Product, Roots, Tcb, Vcek, guestvceks, kata, tcb};

use crate::{Error, Result};

/// The policy rules. [`resource_policy`] appends the data they read.
pub const POLICY_RULES: &str = include_str!("../../trustee/resource-policy.rego");
/// CHIP_IDs as the SNP claims carry them (128 hex characters), by generation.
pub const GUEST_CHIPS: &str = include_str!("../../trustee/guest-chips.json");

/// The KBS resource policy from the image. Trustee keeps a stored policy and never replaces it.
pub static RESOURCE_POLICY: LazyLock<String> =
    LazyLock::new(|| resource_policy().expect("the built-in policy data is valid"));

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The policy rules followed by `chips`, `min_tcb` and `measurements` as Rego literals.
pub fn resource_policy() -> Result<String> {
    let bad = |why: String| Error::Config(format!("resource policy data: {why}"));
    let chips: BTreeMap<String, Vec<String>> =
        serde_json::from_str(GUEST_CHIPS).map_err(|e| bad(e.to_string()))?;
    let mut by_chip = BTreeMap::new();
    let mut floors = BTreeMap::new();
    for (generation, ids) in &chips {
        let product = Product::ALL
            .into_iter()
            .find(|p| p.to_string().to_lowercase() == *generation)
            .ok_or_else(|| bad(format!("unknown generation {generation:?}")))?;
        floors.insert(generation.as_str(), svns(tcb::floor(product, None)));
        for id in ids {
            if !is_hex(id, 128) || by_chip.insert(id, generation).is_some() {
                return Err(bad(format!("bad or repeated CHIP_ID {id:?}")));
            }
        }
    }
    floors.insert("zen4c", svns(tcb::floor(Product::Genoa, Some(ZEN4C))));
    let mut launches = BTreeMap::new();
    for (version, table) in kata::measurements().map_err(|e| bad(e.to_string()))? {
        for m in table.into_values() {
            if !is_hex(&m, 96) || launches.contains_key(&m) {
                return Err(bad(format!("bad or repeated MEASUREMENT {m:?}")));
            }
            launches.insert(m, version);
        }
    }
    if by_chip.is_empty() || launches.is_empty() {
        return Err(bad("no chips or no MEASUREMENTs".into()));
    }
    let mut policy = POLICY_RULES.to_owned();
    // Regorus rejects lines over 1024 columns. The pretty JSON gives each value its own line.
    let _ = write!(
        policy,
        "\nchips := {}\n\nmin_tcb := {}\n\nmeasurements := {}\n",
        json(&by_chip),
        json(&floors),
        json(&launches)
    );
    Ok(policy)
}

/// A Zen 4c CPU: the policy takes the row `zen4c` for its models.
const ZEN4C: Cpu = Cpu {
    family: 0x19,
    model: 0xa0,
};

/// A minimum as the policy reads it.
fn svns(f: Tcb) -> serde_json::Value {
    serde_json::json!({"bootloader": f.bootloader, "tee": f.tee, "snp": f.snp, "microcode": f.microcode})
}

/// A JSON value as a Rego literal. Maps of strings and numbers always serialize.
fn json(v: &impl serde::Serialize) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

/// Claims that the SNP signature check does not cover. No shipped policy may read them.
pub const UNSIGNED_CLAIMS: [&str; 4] =
    ["fmc", "launch_mit_vector", "current_mit_vector", "reserved"];

/// Trustee's LocalFs storage root, `dir_path` in `kbs.toml`.
pub fn storage_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("trustee")
}

/// Trustee's resource repository directory, the only directory writable by the KBS identity.
pub fn repository_dir(state_dir: &Path) -> PathBuf {
    storage_dir(state_dir).join("repository")
}

/// The file that holds the KBS resource policy: namespace `kbs`, key `resource-policy.rego`.
pub fn resource_policy_path(state_dir: &Path) -> PathBuf {
    storage_dir(state_dir)
        .join("kbs")
        .join("resource-policy.rego")
}

/// Prepares Trustee's storage: `trustee/` (`root:kbs 0750`), `trustee/kbs/` (`root:kbs 0550`)
/// and `resource-policy.rego` (`root:kbs 0440`) stay read-only to the KBS identity, while
/// `trustee/repository/` is owned by `kbs:kbs 0700`. No step here follows a link inside that tree.
#[cfg(target_os = "linux")]
pub fn prepare(state_dir: &Path, uid: u32, gid: u32) -> Result<()> {
    let path = resource_policy_path(state_dir);
    fs::create_dir_all(state_dir).map_err(|e| Error::Io(state_dir.display().to_string(), e))?;
    crate::confine::share_with(state_dir, gid, 0o750)?;
    storage::prepare(state_dir, uid, gid, RESOURCE_POLICY.as_bytes())
        .map_err(|e| Error::Io(path.display().to_string(), e.into()))
}

#[cfg(target_os = "linux")]
mod storage {
    use std::io::Write as _;
    use std::os::fd::{AsFd, OwnedFd};
    use std::path::Path;

    use rustix::fs::{
        AtFlags, Dir, FileType, Gid, Mode, OFlags, Uid, chownat, fchmod, fchown, fstat, fsync,
        mkdirat, open, openat, renameat, statat, unlinkat,
    };
    use rustix::io::{Errno, Result};

    const POLICY: &str = "resource-policy.rego";
    const POLICY_TMP: &str = "resource-policy.rego.tmp";

    fn dir_flags() -> OFlags {
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
    }

    /// Opens the directory `name` in `parent`, creating it when missing. A link fails.
    fn subdir(parent: &impl AsFd, name: &str) -> Result<OwnedFd> {
        match mkdirat(parent, name, Mode::RWXU) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => return Err(e),
        }
        openat(parent, name, dir_flags(), Mode::empty())
    }

    /// Gives every entry under `dir` to `uid` and `gid`. It changes a link itself, never its target.
    fn give_tree(dir: &impl AsFd, uid: Uid, gid: Gid) -> Result<()> {
        for entry in Dir::read_from(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            chownat(dir, name, Some(uid), Some(gid), AtFlags::SYMLINK_NOFOLLOW)?;
            let stat = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
            if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
                give_tree(&openat(dir, name, dir_flags(), Mode::empty())?, uid, gid)?;
            }
        }
        Ok(())
    }

    /// Removes a directory entry (file, symlink, or directory tree) without following symlinks.
    fn remove_entry(parent: &impl AsFd, name: &std::ffi::CStr) -> Result<()> {
        match unlinkat(parent, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(Errno::ISDIR) => {
                let dir = openat(parent, name, dir_flags(), Mode::empty())?;
                for entry in Dir::read_from(&dir)? {
                    let entry = entry?;
                    let child = entry.file_name();
                    if child == c"." || child == c".." {
                        continue;
                    }
                    remove_entry(&dir, child)?;
                }
                unlinkat(parent, name, AtFlags::REMOVEDIR)
            }
            Err(e) => Err(e),
        }
    }

    pub fn prepare(state_dir: &Path, uid: u32, gid: u32, policy: &[u8]) -> Result<()> {
        let (uid, gid) = (Uid::from_raw(uid), Gid::from_raw(gid));
        let owner = rustix::process::geteuid();
        let state = open(state_dir, dir_flags(), Mode::empty())?;
        let storage = subdir(&state, "trustee")?;
        // Ensure `trustee/` is writable by `owner` while creating subdirectories on repeat boots.
        fchown(&storage, Some(owner), Some(gid))?;
        fchmod(&storage, Mode::from_raw_mode(0o750))?;
        let namespace = subdir(&storage, "kbs")?;
        // Temporarily allow `owner` write access on `trustee/kbs/` to replace the policy file,
        // then lock it down to 0550 below.
        fchown(&namespace, Some(owner), Some(gid))?;
        fchmod(&namespace, Mode::from_raw_mode(0o750))?;
        // Trustee syncs this directory after each write. It is on the disk before the first one.
        let repository = subdir(&storage, "repository")?;
        // A tree from a build that ran the KBS as root, or unpacked by handoff as root.
        if fstat(&repository)?.st_uid != uid.as_raw() {
            give_tree(&repository, uid, gid)?;
        }
        fchown(&repository, Some(uid), Some(gid))?;
        fchmod(&repository, Mode::RWXU)?;
        for dir in [&repository, &storage, &state] {
            fsync(dir)?;
        }
        remove_entry(&namespace, c"resource-policy.rego.tmp")?;
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let policy_mode = Mode::from_raw_mode(0o440);
        let mut file = std::fs::File::from(openat(&namespace, POLICY_TMP, flags, policy_mode)?);
        let io = |e: std::io::Error| Errno::from_io_error(&e).unwrap_or(Errno::IO);
        file.write_all(policy).map_err(io)?;
        fchown(&file, Some(owner), Some(gid))?;
        fchmod(&file, policy_mode)?;
        file.sync_all().map_err(io)?;
        renameat(&namespace, POLICY_TMP, &namespace, POLICY)?;
        fchmod(&namespace, Mode::from_raw_mode(0o550))?;
        fsync(&namespace)
    }
}

/// The VCEK file names in Trustee's offline store: `vcek/<hwid>/<tcb>_vcek.der` and the
/// flat `vcek/<hwid>/vcek.der` that Trustee tries next.
pub fn vcek_paths(store: &Path, vcek: &Vcek) -> [PathBuf; 2] {
    let tcb = vcek.tcb();
    let mut prefix = format!(
        "bl{:02}_tee{:02}_snp{:02}_ucode{:02}",
        tcb.bootloader, tcb.tee, tcb.snp, tcb.microcode
    );
    if let Some(fmc) = tcb.fmc {
        prefix.push_str(&format!("_fmc{fmc:02}"));
    }
    let dir = store.join("vcek").join(hex::encode(vcek.hw_id()));
    [dir.join(format!("{prefix}_vcek.der")), dir.join("vcek.der")]
}

/// Writes the verified VCEK into Trustee's offline store, so the AS verifies reports from
/// guests on this chip and TCB without AMD KDS.
pub fn stage_vcek(store: &Path, vcek: &Vcek, der: &[u8]) -> Result<()> {
    for path in vcek_paths(store, vcek) {
        let io = |e| Error::Io(path.display().to_string(), e);
        fs::create_dir_all(
            path.parent()
                .ok_or_else(|| Error::Config("vcek path".into()))?,
        )
        .map_err(io)?;
        fs::write(&path, der).map_err(io)?;
    }
    Ok(())
}

/// Verifies the guest VCEK list from fw_cfg against `roots`. No list gives no VCEKs.
pub fn guest_vceks(raw: Option<&[u8]>, roots: &Roots) -> Result<Vec<(Vcek, Vec<u8>)>> {
    match raw {
        None => Ok(Vec::new()),
        Some(raw) => Ok(guestvceks::parse_and_verify(raw, roots)?),
    }
}

/// Writes verified guest VCEKs under their TCB file names only. The flat `vcek.der` of each
/// chip stays the KBS's own, so a guest entry never replaces it.
pub fn stage_guest_vceks(store: &Path, vceks: &[(Vcek, Vec<u8>)]) -> Result<()> {
    for (vcek, der) in vceks {
        let [path, _] = vcek_paths(store, vcek);
        let io = |e| Error::Io(path.display().to_string(), e);
        fs::create_dir_all(
            path.parent()
                .ok_or_else(|| Error::Config("vcek path".into()))?,
        )
        .map_err(io)?;
        fs::write(&path, der).map_err(io)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn prepare_replaces_a_modified_policy() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let dir = std::env::temp_dir().join(format!("trustee-prepare-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let me = fs::metadata(&dir).unwrap();
        let prepare = |dir: &Path| prepare(dir, me.uid(), me.gid());
        prepare(&dir).unwrap();
        let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(dir.clone()), 0o750);
        assert_eq!(mode(storage_dir(&dir)), 0o750);
        assert_eq!(mode(storage_dir(&dir).join("kbs")), 0o550);
        assert_eq!(mode(repository_dir(&dir)), 0o700);
        assert_eq!(mode(resource_policy_path(&dir)), 0o440);
        assert_eq!(
            fs::read_to_string(resource_policy_path(&dir)).unwrap(),
            *RESOURCE_POLICY
        );
        // Simulate tampered policy and a stray directory at POLICY_TMP.
        fs::set_permissions(
            storage_dir(&dir).join("kbs"),
            fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        fs::remove_file(resource_policy_path(&dir)).unwrap();
        fs::write(
            resource_policy_path(&dir),
            "package policy\ndefault allow := true\n",
        )
        .unwrap();
        let tmp_dir = storage_dir(&dir).join("kbs/resource-policy.rego.tmp");
        fs::create_dir(&tmp_dir).unwrap();
        fs::write(tmp_dir.join("nested"), "junk").unwrap();
        prepare(&dir).unwrap();
        assert_eq!(mode(storage_dir(&dir).join("kbs")), 0o550);
        assert_eq!(mode(resource_policy_path(&dir)), 0o440);
        assert_eq!(
            fs::read_to_string(resource_policy_path(&dir)).unwrap(),
            *RESOURCE_POLICY
        );
        fs::set_permissions(
            storage_dir(&dir).join("kbs"),
            fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The KBS owns the storage across boots. A link that it leaves there is never followed.
    #[cfg(target_os = "linux")]
    #[test]
    fn prepare_follows_no_link_in_the_storage() {
        use std::os::unix::fs::{MetadataExt as _, symlink};

        let dir = std::env::temp_dir().join(format!("trustee-links-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let me = fs::metadata(&dir).unwrap();
        let state = dir.join("state");
        let prepare = |state: &Path| prepare(state, me.uid(), me.gid());

        // The namespace directory as a link.
        fs::create_dir_all(storage_dir(&state)).unwrap();
        symlink(&outside, storage_dir(&state).join("kbs")).unwrap();
        assert!(prepare(&state).is_err());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        fs::remove_file(storage_dir(&state).join("kbs")).unwrap();

        // The storage directory as a link.
        fs::remove_dir_all(storage_dir(&state)).unwrap();
        symlink(&outside, storage_dir(&state)).unwrap();
        assert!(prepare(&state).is_err());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        fs::remove_file(storage_dir(&state)).unwrap();

        // The policy and its temporary file as links: the rename replaces the links themselves.
        prepare(&state).unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(
                storage_dir(&state).join("kbs"),
                fs::Permissions::from_mode(0o750),
            )
            .unwrap();
        }
        let target = outside.join("target");
        fs::write(&target, "untouched").unwrap();
        fs::remove_file(resource_policy_path(&state)).unwrap();
        symlink(&target, resource_policy_path(&state)).unwrap();
        symlink(
            &target,
            storage_dir(&state).join("kbs/resource-policy.rego.tmp"),
        )
        .unwrap();
        prepare(&state).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");
        let policy = fs::symlink_metadata(resource_policy_path(&state)).unwrap();
        assert!(policy.is_file());
        assert_eq!(
            fs::read_to_string(resource_policy_path(&state)).unwrap(),
            *RESOURCE_POLICY
        );
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(
                storage_dir(&state).join("kbs"),
                fs::Permissions::from_mode(0o750),
            )
            .unwrap();
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn staged_vceks_use_trustee_file_names() {
        let milan = include_bytes!("../../../crates/triton-attest/tests/data/vcek_milan.der");
        let vcek = Vcek::from_der(milan).unwrap();
        let [tcb, flat] = vcek_paths(Path::new("/s"), &vcek);
        let dir = format!("/s/vcek/{}", hex::encode(vcek.hw_id()));
        assert_eq!(
            tcb,
            Path::new(&format!("{dir}/bl03_tee00_snp08_ucode115_vcek.der"))
        );
        assert_eq!(flat, Path::new(&format!("{dir}/vcek.der")));
        let turin = include_bytes!("../../../crates/triton-attest/tests/data/vcek_turin.der");
        let [tcb, _] = vcek_paths(Path::new("/s"), &Vcek::from_der(turin).unwrap());
        assert!(
            tcb.starts_with("/s/vcek/1e550a8ee5cf9f4d"),
            "{}",
            tcb.display()
        );
        assert!(tcb.to_str().unwrap().ends_with("_ucode09_fmc00_vcek.der"));

        let dir = std::env::temp_dir().join(format!("trustee-vcek-{}", std::process::id()));
        stage_vcek(&dir, &vcek, milan).unwrap();
        for path in vcek_paths(&dir, &vcek) {
            assert_eq!(fs::read(path).unwrap(), milan);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_policy_data_comes_from_the_shared_tables() {
        let policy = resource_policy().unwrap();
        assert!(policy.starts_with(POLICY_RULES));
        assert!(policy.lines().any(|l| l == "default allow := false"));
        let chips: BTreeMap<String, Vec<String>> = serde_json::from_str(GUEST_CHIPS).unwrap();
        assert!(chips.keys().eq(["genoa", "turin"]));
        for id in &chips["turin"] {
            // A Turin CHIP_ID has 8 bytes; the report pads it with zeros.
            assert!(id[16..].bytes().all(|b| b == b'0'), "{id}");
        }
        // Each literal runs from `<name> := ` to the next blank line.
        let line = |name: &str| {
            let start = policy.find(&format!("\n{name} := ")).unwrap() + name.len() + 5;
            let rest = &policy[start..];
            rest[..rest.find("\n\n").unwrap_or(rest.len())]
                .trim()
                .to_owned()
        };
        let floors: serde_json::Value = serde_json::from_str(&line("min_tcb")).unwrap();
        for (name, product, cpu) in [
            ("genoa", Product::Genoa, None),
            ("zen4c", Product::Genoa, Some(ZEN4C)),
            ("turin", Product::Turin, None),
        ] {
            assert_eq!(floors[name], svns(tcb::floor(product, cpu)), "{name}");
        }
        let by_chip: BTreeMap<String, String> = serde_json::from_str(&line("chips")).unwrap();
        assert_eq!(by_chip.len(), 2);
        let launches: BTreeMap<String, kata::Version> =
            serde_json::from_str(&line("measurements")).unwrap();
        for (version, table) in kata::measurements().unwrap() {
            assert_eq!(table.len(), 16);
            for m in table.values() {
                assert_eq!(launches[m], version, "{m}");
            }
        }
        assert!(policy.lines().all(|l| l.len() <= 1024));
    }

    #[test]
    fn guest_vceks_are_verified_and_staged_by_tcb_name() {
        let roots = Roots::pinned().unwrap();
        assert!(guest_vceks(None, &roots).unwrap().is_empty());
        let milan = include_bytes!("../../../crates/triton-attest/tests/data/vcek_milan.der");
        let turin = include_bytes!("../../../crates/triton-attest/tests/data/vcek_turin.der");
        let entry = |product, der: &[u8]| guestvceks::Entry {
            product,
            der: der.to_vec(),
        };
        let raw = guestvceks::encode(&[entry(Product::Milan, milan), entry(Product::Turin, turin)])
            .unwrap();
        let vceks = guest_vceks(Some(&raw), &roots).unwrap();
        let dir = std::env::temp_dir().join(format!("trustee-guest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        stage_guest_vceks(&dir, &vceks).unwrap();
        for (vcek, der) in &vceks {
            let [tcb, flat] = vcek_paths(&dir, vcek);
            assert_eq!(&fs::read(tcb).unwrap(), der);
            assert!(!flat.exists());
        }
        fs::remove_dir_all(&dir).unwrap();

        // The test chain is not AMD's, and the host cannot relabel a VCEK.
        let golden =
            include_bytes!("../../../crates/triton-attest/tests/data/test-guest-vceks.bin");
        assert!(guest_vceks(Some(golden), &roots).is_err());
        let relabelled = guestvceks::encode(&[entry(Product::Genoa, milan)]).unwrap();
        assert!(guest_vceks(Some(&relabelled), &roots).is_err());
        assert!(guest_vceks(Some(&raw[..raw.len() - 1]), &roots).is_err());
    }

    /// The shipped policies must not read claims that the SNP signature does not cover.
    #[test]
    fn shipped_policies_read_only_signed_claims() {
        for (name, text) in [("resource-policy.rego", RESOURCE_POLICY.as_str())] {
            for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
                for claim in UNSIGNED_CLAIMS {
                    assert!(!line.contains(claim), "{name} reads {claim}: {line}");
                }
            }
        }
    }
}
