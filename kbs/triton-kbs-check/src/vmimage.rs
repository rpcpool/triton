//! The KBS VM image check. It reads the image tarball as the build wrote it: the entrypoint is the
//! static release launcher with the pinned QEMU, the image files equal the kbs-image build, no file
//! holds a test marker, and no shell or interpreter is present.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use std::process::Command;

use flate2::read::GzDecoder;
use memchr::memmem;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

/// The QEMU release that the VM image pins.
const QEMU_VERSION: &str = "QEMU emulator version 10.2.4";

/// The byte strings that the check looks for in every file of an image.
const NEEDLES: [&str; 4] = [
    "INSECURE TEST LAUNCHER",
    "INSECURE TEST BUILD",
    "triton-kbs-writer: listening",
    "triton-kbs-front: serving with a new leaf",
];
/// The first two needles mark a test build.
const MARKERS: usize = 2;
const WRITER: usize = 2;
const FRONT: usize = 3;

const TEST_TOOLS: [&str; 2] = ["triton-kbs-launch-test", "triton-kbs-check"];
const SHELLS: [&str; 6] = ["sh", "bash", "dash", "ash", "zsh", "busybox"];
/// Store path names of shell and interpreter packages: the text, and whether a digit must follow.
const PACKAGES: [(&str, bool); 6] = [
    ("-bash-", true),
    ("-bash-interactive-", false),
    ("-python3-", true),
    ("-perl-", true),
    ("-busybox-", false),
    ("-dash-", true),
];

/// The largest manifest or config that the check reads into memory.
const JSON_LIMIT: u64 = 16 << 20;

type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    File,
    Dir,
    Symlink(String),
    /// A hard link to another path of the image. Only an entry that is not applied yet holds it.
    Link(String),
}

#[derive(Debug, Clone)]
struct Entry {
    kind: Kind,
    mode: u32,
    size: u64,
    sha256: [u8; 32],
    /// One bit per needle that the file holds.
    needles: u8,
}

/// An unpacked image: its config and every path of its layers, keyed by absolute path.
struct Image {
    config: Config,
    /// `.config` of the image config, as compact JSON.
    config_json: String,
    files: BTreeMap<String, Entry>,
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(rename = "Config")]
    config: String,
    #[serde(rename = "Layers")]
    layers: Vec<String>,
}

#[derive(Deserialize, Default)]
struct Config {
    #[serde(rename = "Entrypoint", default)]
    entrypoint: Vec<String>,
    #[serde(rename = "Cmd", default)]
    cmd: Option<Vec<String>>,
    #[serde(rename = "Env", default)]
    env: Vec<String>,
}

/// `/a/b` for the tar path `./a/b`, `a/b` or `/a/b/`.
fn absolute(path: &Path) -> Result<String> {
    let mut out = String::new();
    for part in path.components() {
        match part {
            std::path::Component::Normal(p) => {
                out.push('/');
                out.push_str(p.to_str().ok_or("a path is not UTF-8")?);
            }
            std::path::Component::CurDir | std::path::Component::RootDir => {}
            other => return Err(format!("unsupported path component {other:?}")),
        }
    }
    Ok(if out.is_empty() { "/".into() } else { out })
}

/// Reads a file to its end: its size, its sha256 and the needles it holds.
fn scan(mut reader: impl Read) -> std::io::Result<(u64, [u8; 32], u8)> {
    let finders: Vec<_> = NEEDLES.iter().map(memmem::Finder::new).collect();
    let overlap = NEEDLES.iter().map(|n| n.len()).max().unwrap_or(1) - 1;
    let mut hash = Sha256::new();
    let (mut size, mut needles) = (0u64, 0u8);
    // `buf[..keep]` is the tail of the bytes already searched.
    let mut buf = vec![0u8; overlap + (1 << 16)];
    let mut keep = 0;
    loop {
        let n = reader.read(&mut buf[keep..])?;
        if n == 0 {
            break;
        }
        hash.update(&buf[keep..keep + n]);
        size += n as u64;
        let filled = keep + n;
        for (i, finder) in finders.iter().enumerate() {
            if needles & (1 << i) == 0 && finder.find(&buf[..filled]).is_some() {
                needles |= 1 << i;
            }
        }
        let tail = filled.min(overlap);
        buf.copy_within(filled - tail..filled, 0);
        keep = tail;
    }
    Ok((size, hash.finalize().into(), needles))
}

fn open(tarball: &Path) -> Result<tar::Archive<GzDecoder<std::fs::File>>> {
    let file = std::fs::File::open(tarball).map_err(|e| format!("{}: {e}", tarball.display()))?;
    Ok(tar::Archive::new(GzDecoder::new(file)))
}

/// Reads one layer: its entries in archive order.
fn read_layer(layer: impl Read) -> Result<Vec<(String, Entry)>> {
    let err = |e: std::io::Error| format!("layer: {e}");
    let mut archive = tar::Archive::new(layer);
    let mut entries = Vec::new();
    for entry in archive.entries().map_err(err)? {
        let mut entry = entry.map_err(err)?;
        let path = absolute(&entry.path().map_err(err)?)?;
        if path
            .rsplit('/')
            .next()
            .is_some_and(|n| n.starts_with(".wh."))
        {
            return Err(format!("the layer holds the whiteout {path}"));
        }
        let header = entry.header();
        let mode = header.mode().map_err(err)?;
        let link = || -> Result<String> {
            let target = entry
                .link_name()
                .map_err(err)?
                .ok_or("a link has no target")?;
            Ok(target
                .to_str()
                .ok_or("a link target is not UTF-8")?
                .to_owned())
        };
        let kind = match header.entry_type() {
            tar::EntryType::Regular | tar::EntryType::Continuous => Kind::File,
            tar::EntryType::Directory => Kind::Dir,
            tar::EntryType::Symlink => Kind::Symlink(link()?),
            tar::EntryType::Link => Kind::Link(absolute(Path::new(&link()?))?),
            // Metadata for the entries that follow. It names no path of the image.
            tar::EntryType::XGlobalHeader => continue,
            other => return Err(format!("{path} is a special file: {other:?}")),
        };
        let (size, sha256, needles) = if kind == Kind::File {
            scan(&mut entry).map_err(err)?
        } else {
            (0, [0; 32], 0)
        };
        let entry = Entry {
            kind,
            mode,
            size,
            sha256,
            needles,
        };
        entries.push((path, entry));
    }
    Ok(entries)
}

/// Applies one layer entry to `files` as an extraction does: a hard link takes the file that its
/// target names now, and a path that stops being a folder loses the paths below it.
fn apply(files: &mut BTreeMap<String, Entry>, path: String, mut entry: Entry) -> Result<()> {
    if path == "/" && entry.kind != Kind::Dir {
        return Err("the root of a layer is not a folder".into());
    }
    for (at, _) in path.match_indices('/').skip(1) {
        if files.get(&path[..at]).is_some_and(|e| e.kind != Kind::Dir) {
            return Err(format!(
                "{path} is below {}, which is not a folder",
                &path[..at]
            ));
        }
    }
    if let Kind::Link(target) = &entry.kind {
        entry = files
            .get(target)
            .filter(|e| e.kind == Kind::File && *target != path)
            .ok_or(format!("the hard link {path} names no file"))?
            .clone();
    }
    if entry.kind != Kind::Dir {
        let below = format!("{path}/");
        let has = |files: &BTreeMap<String, Entry>| {
            files
                .range(below.clone()..)
                .next()
                .is_some_and(|(p, _)| p.starts_with(&below))
        };
        if has(files) {
            files.retain(|p, _| !p.starts_with(&below));
        }
    }
    files.insert(path, entry);
    Ok(())
}

/// Reads the image config and every layer of a `docker save` style tarball.
fn unpack(tarball: &Path) -> Result<Image> {
    let err = |e: std::io::Error| format!("{}: {e}", tarball.display());
    // The first pass reads the JSON files, the second reads the layers that the manifest names.
    let mut json = BTreeMap::new();
    for entry in open(tarball)?.entries().map_err(err)? {
        let mut entry = entry.map_err(err)?;
        let path = absolute(&entry.path().map_err(err)?)?;
        if path.ends_with(".json") && entry.header().entry_type().is_file() {
            let mut raw = Vec::new();
            (&mut entry)
                .take(JSON_LIMIT)
                .read_to_end(&mut raw)
                .map_err(err)?;
            if json.insert(path.clone(), raw).is_some() {
                return Err(format!("the tarball holds {path} twice"));
            }
        }
    }
    let manifest = json
        .get("/manifest.json")
        .ok_or("the tarball has no manifest.json")?;
    let manifest: Vec<Manifest> =
        serde_json::from_slice(manifest).map_err(|e| format!("manifest.json: {e}"))?;
    let [manifest] = manifest.as_slice() else {
        return Err(format!(
            "manifest.json lists {} images, not one",
            manifest.len()
        ));
    };
    let config_path = absolute(Path::new(&manifest.config))?;
    let raw = json
        .get(&config_path)
        .ok_or(format!("the tarball has no {config_path}"))?;
    let doc: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| format!("{config_path}: {e}"))?;
    let config = doc.get("config").cloned().unwrap_or_default();
    let config_json = config.to_string();
    let config = serde_json::from_value(config).map_err(|e| format!("{config_path}: {e}"))?;

    let order: Vec<String> = manifest
        .layers
        .iter()
        .map(|l| absolute(Path::new(l)))
        .collect::<Result<_>>()?;
    let mut layers = BTreeMap::new();
    for entry in open(tarball)?.entries().map_err(err)? {
        let entry = entry.map_err(err)?;
        let path = absolute(&entry.path().map_err(err)?)?;
        if let Some(at) = order.iter().position(|l| *l == path) {
            if !entry.header().entry_type().is_file() {
                return Err(format!("{path} is not a regular file"));
            }
            if layers.contains_key(&at) {
                return Err(format!("the tarball holds {path} twice"));
            }
            layers.insert(at, read_layer(entry).map_err(|e| format!("{path}: {e}"))?);
        }
    }
    if layers.len() != order.len() {
        return Err(
            "the tarball lacks a layer that manifest.json names, or names one twice".into(),
        );
    }
    let mut files = BTreeMap::new();
    for (path, entry) in layers.into_values().flatten() {
        apply(&mut files, path, entry)?;
    }
    Ok(Image {
        config,
        config_json,
        files,
    })
}

impl Image {
    /// The entry at `path`, after every symlink on the way.
    fn resolve(&self, path: &str) -> Option<&Entry> {
        let mut todo: Vec<String> = path.split('/').rev().map(str::to_owned).collect();
        let mut at = String::new();
        let mut hops = 0;
        while let Some(part) = todo.pop() {
            // Nothing is below a file, not even `.` or `..`.
            if self.files.get(&at).is_some_and(|e| e.kind == Kind::File) {
                return None;
            }
            match part.as_str() {
                "" | "." => continue,
                ".." => {
                    at.truncate(at.rfind('/').unwrap_or(0));
                    continue;
                }
                _ => {}
            }
            let next = format!("{at}/{part}");
            match self.files.get(&next).map(|e| &e.kind) {
                Some(Kind::Symlink(target)) => {
                    hops += 1;
                    if hops > 40 {
                        return None;
                    }
                    if target.starts_with('/') {
                        at.clear();
                    }
                    todo.extend(target.split('/').rev().map(str::to_owned));
                }
                // A layer may leave out the folders above its files.
                _ => at = next,
            }
        }
        self.files.get(&at)
    }

    fn file(&self, path: &str) -> Option<&Entry> {
        self.resolve(path).filter(|e| e.kind == Kind::File)
    }

    fn holds(&self, path: &str, needle: usize) -> bool {
        self.file(path)
            .is_some_and(|e| e.needles & (1 << needle) != 0)
    }
}

fn run(program: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("{}: {e}", program.display()))?;
    if !out.status.success() {
        return Err(format!(
            "{} {}: {}",
            program.display(),
            args.join(" "),
            out.status
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The records of a `SHA256SUMS` text: the sha256 by file name. Refuses an empty list, a line that
/// is not `<sha256>  <name>`, a second record for a name and a name outside the folder.
fn sums(text: &str) -> Result<BTreeMap<String, String>> {
    let mut records = BTreeMap::new();
    for line in text.lines() {
        let (hash, name) = line.split_once("  ").unwrap_or_default();
        let hex = hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !hex || name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Err(format!("the line {line:?} is not '<sha256>  <file name>'"));
        }
        if records.insert(name.to_owned(), hash.to_owned()).is_some() {
            return Err(format!("{name} has two records"));
        }
    }
    if records.is_empty() {
        return Err("the list has no record".into());
    }
    Ok(records)
}

/// The files under `dir`, as `(path below dir, sha256)`. A symlink gives `-> ` and its target.
fn local_files(dir: &Path, below: &str, out: &mut BTreeMap<String, String>) -> Result<()> {
    let err = |e: std::io::Error| format!("{}: {e}", dir.display());
    for entry in std::fs::read_dir(dir).map_err(err)? {
        let entry = entry.map_err(err)?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "a name is not UTF-8")?;
        let path = format!("{below}/{name}");
        let kind = entry.file_type().map_err(err)?;
        if kind.is_dir() {
            local_files(&entry.path(), &path, out)?;
        } else if kind.is_symlink() {
            let target = std::fs::read_link(entry.path()).map_err(err)?;
            out.insert(path, format!("-> {}", target.display()));
        } else {
            out.insert(path, crate::measure::sha256_file(&entry.path())?);
        }
    }
    Ok(())
}

/// Checks that the image holds `dir` as the host does: every file with the same bytes, and no
/// other file. Returns the sha256 of each file by its path below `dir`.
fn same_folder(img: &Image, dir: &Path) -> Result<BTreeMap<String, String>> {
    let mut built = BTreeMap::new();
    local_files(dir, "", &mut built)?;
    let prefix = format!("{}/", dir.display());
    let mut shipped = BTreeMap::new();
    for (path, entry) in &img.files {
        let Some(below) = path.strip_prefix(&prefix) else {
            continue;
        };
        if entry.kind == Kind::Dir {
            // A folder that the host lacks differs, as a file does.
            if !dir.join(below).is_dir() {
                shipped.insert(format!("/{below}/"), String::new());
            }
        } else {
            let hash = match &entry.kind {
                Kind::Symlink(target) => format!("-> {target}"),
                _ => hex::encode(entry.sha256),
            };
            shipped.insert(format!("/{below}"), hash);
        }
    }
    if built != shipped {
        let names: BTreeSet<_> = built.keys().chain(shipped.keys()).collect();
        let differ: Vec<_> = names
            .into_iter()
            .filter(|n| built.get(*n) != shipped.get(*n))
            .collect();
        return Err(format!(
            "the image files differ from {}: {differ:?}",
            dir.display()
        ));
    }
    Ok(shipped)
}

/// The checks that the release image and the test image share: the entrypoint argv, the QEMU
/// version, the CA bundle and the image files. `lines` gets what the check read.
fn common(img: &Image, entry: &str, image: &Path, lines: &mut Vec<String>) -> Result<()> {
    let image_dir = image.to_str().ok_or("the image folder is not UTF-8")?;
    lines.push(img.config_json.clone());
    let argv = &img.config.entrypoint;
    let want = [entry, "run", "--image", image_dir, "--qemu"];
    if argv.len() != 6 || argv[..5] != want {
        return Err(format!(
            "the entrypoint is {argv:?}, not {want:?} and a QEMU"
        ));
    }
    if img.config.cmd.as_deref().is_some_and(|c| !c.is_empty()) {
        return Err(format!(
            "the image sets Cmd {:?}, which must be empty",
            img.config.cmd
        ));
    }
    let qemu = &argv[5];
    for program in [entry, qemu] {
        if !img.file(program).is_some_and(|e| e.mode & 0o111 != 0) {
            return Err(format!("the image holds no executable {program}"));
        }
    }
    // The check runs the host's QEMU, so the image must hold the same bytes.
    let host = crate::measure::sha256_file(Path::new(qemu))?;
    if img.file(qemu).map(|e| hex::encode(e.sha256)) != Some(host) {
        return Err(format!("{qemu} in the image differs from the host file"));
    }
    let version = run(Path::new(qemu), &["--version"])?;
    lines.extend(version.lines().map(str::to_owned));
    if !version.contains(QEMU_VERSION) {
        return Err(format!("{qemu} is not {QEMU_VERSION}"));
    }
    let mut cacert = None;
    for entry in &img.config.env {
        let Some((key, value)) = entry.split_once('=') else {
            return Err(format!("the image env {entry:?} is not KEY=VALUE"));
        };
        if key.starts_with("LD_")
            || key.ends_with("_PROXY")
            || key.ends_with("_proxy")
            || key == "SSL_CERT_DIR"
        {
            return Err(format!("the image sets forbidden env {key}"));
        }
        if key == "SSL_CERT_FILE" && cacert.replace(value).is_some() {
            return Err("the image sets SSL_CERT_FILE more than once".into());
        }
    }
    let cacert = cacert.ok_or("the image sets no SSL_CERT_FILE")?;
    if !img.file(cacert).is_some_and(|e| e.size > 0) {
        return Err(format!("the image holds no CA bundle {cacert}"));
    }

    // Every file of the kbs-image build is in the image with the same bytes, and no other file.
    let shipped = same_folder(img, image)?;
    let text = std::fs::read_to_string(image.join("SHA256SUMS"))
        .map_err(|e| format!("{image_dir}/SHA256SUMS: {e}"))?;
    let records = sums(&text).map_err(|e| format!("SHA256SUMS: {e}"))?;
    for (name, hash) in &records {
        if shipped.get(&format!("/{name}")) != Some(hash) {
            return Err(format!("{name} in the image does not match SHA256SUMS"));
        }
    }
    // The list covers every other file of the folder.
    let unlisted = |n: &&String| *n != "/SHA256SUMS" && !records.contains_key(&n[1..]);
    if let Some(name) = shipped.keys().find(unlisted) {
        return Err(format!("SHA256SUMS has no record for {name}"));
    }
    lines.push(format!("image files: {image_dir}"));
    Ok(())
}

/// The name `n` matches `<text><digit>...` when `digit`, or holds `text`.
fn package(name: &str) -> bool {
    PACKAGES.iter().any(|(text, digit)| {
        name.match_indices(text).any(|(at, _)| {
            !digit || name[at + text.len()..].starts_with(|c: char| c.is_ascii_digit())
        })
    })
}

/// A shell, Python or Perl by file name: `python`, `python3`, `perl5.40` and so on.
fn interpreter(name: &str) -> bool {
    let numbered = |stem: &str| {
        name.strip_prefix(stem)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_digit()))
    };
    SHELLS.contains(&name) || numbered("python") || numbered("perl")
}

/// The store paths other than `own` that the files under `dir` name.
fn store_references(dir: &Path, own: &str, out: &mut BTreeSet<String>) -> Result<()> {
    const STORE: &[u8] = b"/nix/store/";
    let err = |e: std::io::Error| format!("{}: {e}", dir.display());
    for entry in std::fs::read_dir(dir).map_err(err)? {
        let entry = entry.map_err(err)?;
        let (path, kind) = (entry.path(), entry.file_type().map_err(err)?);
        if kind.is_dir() {
            store_references(&path, own, out)?;
            continue;
        }
        // A symlink names its target, as a file names the paths in its bytes. No link is followed.
        let bytes = if kind.is_symlink() {
            use std::os::unix::ffi::OsStringExt as _;
            std::fs::read_link(&path)
                .map_err(err)?
                .into_os_string()
                .into_vec()
        } else {
            std::fs::read(&path).map_err(err)?
        };
        for at in memmem::find_iter(&bytes, STORE) {
            let hash = bytes[at + STORE.len()..].iter().take(32);
            let hash: String = hash.map(|b| *b as char).collect();
            let base32 =
                |c: char| c.is_ascii_digit() || (c.is_ascii_lowercase() && !"eotu".contains(c));
            // A scrubbed reference is all `e`, which is outside the store's alphabet.
            if hash.len() == 32 && hash.chars().all(base32) && hash != own {
                out.insert(hash);
            }
        }
    }
    Ok(())
}

/// Checks the release VM image, and the test VM image when given. Returns the lines to print.
pub fn check(vm: &Path, image: &Path, launcher: &Path, lines: &mut Vec<String>) -> Result<()> {
    let binary = launcher.join("bin/triton-kbs-launch");
    let img = unpack(vm)?;
    common(
        &img,
        binary.to_str().ok_or("the launcher path is not UTF-8")?,
        image,
        lines,
    )?;

    let marked: Vec<_> = img
        .files
        .iter()
        .filter(|(_, e)| e.needles & ((1 << MARKERS) - 1) != 0)
        .collect();
    if !marked.is_empty() {
        lines.extend(marked.iter().map(|(path, _)| (*path).clone()));
        return Err("the VM image holds a test marker".into());
    }
    let name = |path: &str| path.rsplit('/').next().unwrap_or_default().to_owned();
    // A folder counts by its name too, also one that its layer has no entry for.
    let tools: Vec<_> = img
        .files
        .keys()
        .filter(|p| p.split('/').any(|part| TEST_TOOLS.contains(&part)))
        .collect();
    if !tools.is_empty() {
        return Err(format!(
            "the VM image holds a test or check tool: {tools:?}"
        ));
    }
    // No interpreter: no shell, Python or Perl binary, and no store path of those packages.
    let mut found: Vec<String> = img
        .files
        .iter()
        .filter(|(p, e)| matches!(e.kind, Kind::File | Kind::Symlink(_)) && interpreter(&name(p)))
        .map(|(p, _)| p.clone())
        .collect();
    // A layer may leave out the folder of a package, so every path names its package.
    let packages: BTreeSet<&str> = img
        .files
        .keys()
        .filter_map(|p| p.strip_prefix("/nix/store/")?.split('/').next())
        .filter(|n| package(n))
        .collect();
    found.extend(packages.iter().map(|n| format!("/nix/store/{n}")));
    if !found.is_empty() {
        return Err(format!(
            "the VM image holds a shell or an interpreter: {found:?}"
        ));
    }

    // The next checks read the host's launcher, so the image must hold the same files.
    same_folder(&img, launcher)?;
    // The launcher is one static binary with no store references.
    let own = launcher
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.get(..32))
        .unwrap_or_default();
    let mut references = BTreeSet::new();
    store_references(launcher, own, &mut references)?;
    if !references.is_empty() {
        return Err(format!(
            "the launcher names other store paths: {references:?}"
        ));
    }
    let bytes = std::fs::read(&binary).map_err(|e| format!("{}: {e}", binary.display()))?;
    if memmem::find(&bytes, b"/lib64/ld-linux").is_some() {
        return Err("the launcher is not static".into());
    }
    let help = run(&binary, &["run", "--help"])?;
    let options: Vec<_> = help
        .lines()
        .filter(|l| l.contains("--certs") || l.contains("tcg"))
        .collect();
    if !options.is_empty() {
        lines.extend(options.iter().map(|l| (*l).to_owned()));
        return Err("the release launcher has a test option".into());
    }
    // The initrd holds the release writer, which trusts no test ticket key, and the front.
    let initrd = format!("{}/initrd.cpio", image.display());
    if !img.holds(&initrd, WRITER) || !img.holds(&initrd, FRONT) {
        return Err("the initrd lacks the release writer or the front".into());
    }
    lines.push("VM image: static release launcher, no test marker, no shell or interpreter".into());
    Ok(())
}

#[cfg(test)]
mod tests;
