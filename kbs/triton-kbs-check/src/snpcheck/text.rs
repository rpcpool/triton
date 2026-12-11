//! The text handling of the SNP hardware check: console log clean-up, bounded printing, the
//! kernel log filter, shell quoting of an argv, and the image folder of a matrix run.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::measure::sha256_file;

/// The lines of `data`. A last line without a newline counts.
pub fn lines(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let body = data.strip_suffix(b"\n").unwrap_or(data);
    body.split(|b| *b == b'\n')
        .take(if data.is_empty() { 0 } else { usize::MAX })
}

pub fn newlines(data: &[u8]) -> usize {
    data.iter().filter(|b| **b == b'\n').count()
}

/// Drops CRs and shows ESC as `^[`.
pub fn debug_log(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for b in raw {
        match b {
            b'\r' => {}
            0x1b => out.extend_from_slice(b"^["),
            _ => out.push(*b),
        }
    }
    out
}

/// The console log: `debug_log`, without the kernel timestamp that starts a line.
pub fn console_log(raw: &[u8]) -> Vec<u8> {
    let clean = debug_log(raw);
    let mut out = Vec::with_capacity(clean.len());
    for line in clean.split_inclusive(|b| *b == b'\n') {
        let stamp = line
            .strip_prefix(b"[")
            .and_then(|rest| rest.iter().position(|b| *b == b']'))
            .filter(|close| line.get(close + 2) == Some(&b' '));
        out.extend_from_slice(stamp.map_or(line, |close| &line[close + 3..]));
    }
    out
}

/// The lines of `data`, or its first `head` and last `tail` lines around a count when it is longer.
pub fn bounded(data: &[u8], head: usize, tail: usize) -> Vec<Vec<u8>> {
    let all: Vec<&[u8]> = lines(data).collect();
    let n = newlines(data);
    if n <= head + tail {
        return all.into_iter().map(<[u8]>::to_vec).collect();
    }
    let mut out: Vec<Vec<u8>> = all[..head].iter().map(|l| l.to_vec()).collect();
    out.push(format!("... {} lines omitted ...", n - head - tail).into_bytes());
    out.extend(all[all.len() - tail..].iter().map(|l| l.to_vec()));
    out
}

fn contains(line: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(line, needle).is_some()
}

/// Whether a firmware debug line is about the kernel hashes, the boot path or SNP.
pub fn debug_key_line(line: &[u8]) -> bool {
    const WORDS: [&str; 19] = [
        "VerifyBlob",
        "Hash",
        "hash",
        "ASSERT",
        "DeadLoop",
        "Fetching blob",
        "QemuKernel",
        "Kernel",
        "kernel",
        "Initrd",
        "initrd",
        "Grub",
        "grub",
        "StartImage",
        "ExitBootServices",
        "Unaccepted",
        "unaccepted",
        "SevSnp",
        "SNP",
    ];
    let hex = |b: &u8| b.is_ascii_digit() || (b'A'..=b'F').contains(b);
    WORDS.iter().any(|w| contains(line, w.as_bytes()))
        || memchr::memmem::find_iter(line, b"Boot")
            .any(|at| line.get(at + 4..at + 8).is_some_and(|d| d.iter().all(hex)))
}

/// The sequence number of a kernel log record line, `priority,sequence,...`.
fn kmsg_seq(line: &[u8]) -> Option<u64> {
    let mut fields = line.split(|b| *b == b',');
    let digits = |f: &[u8]| !f.is_empty() && f.iter().all(u8::is_ascii_digit);
    let (priority, seq) = (fields.next()?, fields.next()?);
    fields.next()?;
    (digits(priority) && digits(seq)).then(|| std::str::from_utf8(seq).ok()?.parse().ok())?
}

/// The sequence number of the last record in `records`, or 0.
pub fn kmsg_last_seq(records: &[u8]) -> u64 {
    lines(records).filter_map(kmsg_seq).last().unwrap_or(0)
}

/// The messages after record `seq` that name KVM, SEV, SNP, the RMP or the PSP.
pub fn kmsg_after(records: &[u8], seq: u64) -> Vec<&[u8]> {
    const WORDS: [&str; 8] = ["kvm", "sev", "snp", "rmp", "ccp", "psp", "SEV", "SNP"];
    lines(records)
        .filter(|l| kmsg_seq(l).is_some_and(|s| s > seq))
        .map(|l| {
            l.iter()
                .position(|b| *b == b';')
                .map_or(l, |at| &l[at + 1..])
        })
        .filter(|m| WORDS.iter().any(|w| contains(m, w.as_bytes())))
        .collect()
}

/// The EPYC CPU model names in QEMU's `-cpu help`, sorted.
pub fn epyc_models(help: &str) -> BTreeSet<&str> {
    help.match_indices("EPYC")
        .map(|(at, _)| {
            let rest = &help[at..];
            let end = rest.find(|c: char| !(c == '-' || c.is_ascii_alphanumeric()));
            &rest[..end.unwrap_or(rest.len())]
        })
        .collect()
}

/// One argument as bash's `printf %q` writes it.
fn quote(arg: &str) -> String {
    if arg.is_empty() {
        return "''".into();
    }
    if arg.bytes().any(|b| b < 0x20 || b == 0x7f) {
        let mut out = String::from("$'");
        for c in arg.chars() {
            match c {
                '\n' => out.push_str("\\n"),
                '\t' => out.push_str("\\t"),
                '\r' => out.push_str("\\r"),
                '\x1b' => out.push_str("\\E"),
                '\'' | '\\' => out.extend(['\\', c]),
                c if (c as u32) < 0x20 || c == '\x7f' => {
                    out.push_str(&format!("\\{:03o}", c as u32))
                }
                c => out.push(c),
            }
        }
        return out + "'";
    }
    let mut out = String::new();
    let mut before = None;
    for c in arg.chars() {
        let tilde = c == '~' && matches!(before, None | Some(':' | '='));
        if " !\"$&'()*,;<>?[\\]^`{|}".contains(c) || (c == '#' && before.is_none()) || tilde {
            out.push('\\');
        }
        out.push(c);
        before = Some(c);
    }
    out
}

/// An argv as one shell line, with a space after every argument.
pub fn quote_all(argv: &[String]) -> String {
    argv.iter().map(|a| quote(a) + " ").collect()
}

/// The records of a `SHA256SUMS` text: the sha256 by file name. Refuses an empty list, a line that
/// is not `<sha256>  <name>`, a second record for a name and a name outside the folder.
pub fn sums(text: &str) -> Result<BTreeMap<String, String>, String> {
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

/// Checks every file that `dir/SHA256SUMS` lists, and that it lists each of `needed`. Returns the names.
pub fn check_sums(dir: &Path, needed: &[&str]) -> Result<BTreeSet<String>, String> {
    let list = dir.join("SHA256SUMS");
    let err = |e: String| format!("{}: {e}", list.display());
    let text = std::fs::read_to_string(&list).map_err(|e| err(e.to_string()))?;
    let records = sums(&text).map_err(err)?;
    if let Some(name) = needed.iter().find(|n| !records.contains_key(**n)) {
        return Err(err(format!("no record for {name}")));
    }
    for (name, hash) in &records {
        if sha256_file(&dir.join(name))? != *hash {
            return Err(format!("{}: sha256 mismatch", dir.join(name).display()));
        }
    }
    Ok(records.into_keys().collect())
}

/// Writes the image folder of a matrix run: links to the firmware, kernel and initrd, the command
/// line, the release `launch.json` with that command line and CPU, and SHA256SUMS.
pub fn matrix_image(dir: &Path, files: [&Path; 4], launch: &Path, cpu: &str) -> Result<(), String> {
    let err = |e: std::io::Error| format!("{}: {e}", dir.display());
    let [fw, kernel, initrd, cmdline] = files;
    std::fs::create_dir_all(dir).map_err(err)?;
    for (name, target) in [
        ("OVMF.fd", fw),
        ("bzImage", kernel),
        ("initrd.cpio", initrd),
    ] {
        let _ = std::fs::remove_file(dir.join(name));
        std::os::unix::fs::symlink(target, dir.join(name)).map_err(err)?;
    }
    let cmd =
        std::fs::read_to_string(cmdline).map_err(|e| format!("{}: {e}", cmdline.display()))?;
    std::fs::write(dir.join("cmdline"), &cmd).map_err(err)?;
    let raw = std::fs::read(launch).map_err(|e| format!("{}: {e}", launch.display()))?;
    let mut doc: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", launch.display()))?;
    if !doc.is_object() {
        return Err(format!("{}: not an object", launch.display()));
    }
    doc["cmdline"] = cmd.into();
    doc["vcpu_types"] = serde_json::json!([cpu]);
    let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())? + "\n";
    std::fs::write(dir.join("launch.json"), text).map_err(err)?;
    let mut sums = String::new();
    for name in [
        "OVMF.fd",
        "bzImage",
        "initrd.cpio",
        "cmdline",
        "launch.json",
    ] {
        sums += &format!("{}  {name}\n", sha256_file(&dir.join(name))?);
    }
    std::fs::write(dir.join("SHA256SUMS"), sums).map_err(err)
}
