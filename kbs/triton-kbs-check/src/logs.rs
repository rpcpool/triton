//! Facts read from the console logs of the check's runs. Each reader matches the exact line
//! format that the diagnostic init, the release init or the launcher prints.

use std::collections::BTreeMap;
use std::path::Path;

/// The last layer a run reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Reached {
    None,
    Ovmf,
    Kernel,
    Init,
    Report,
}

/// Reads a log, or an empty text when it is missing.
pub fn text(path: &Path) -> String {
    std::fs::read(path)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

fn non_empty(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.len() > 0)
}

/// The last layer from the console log, the debug console log and the raw serial file.
pub fn classify(log: &str, dbg: &Path, serial: &Path) -> Reached {
    let has_line = |f: &dyn Fn(&str) -> bool| log.lines().any(|l| f(l.trim_end()));
    if log.contains("triton-kbs-diag: report parse ok") {
        Reached::Report
    } else if has_line(&|l| {
        l.contains("Run /sbin/tini as init process")
            || l.starts_with("triton-kbs-diag:")
            || l.starts_with("triton-kbs-keyd:")
    }) {
        Reached::Init
    } else if [
        "Linux version",
        "Decompressing Linux",
        "Booting the kernel",
        "earlycon: ",
        "bootconsole [",
    ]
    .iter()
    .any(|m| log.contains(m))
    {
        Reached::Kernel
    } else if non_empty(dbg) || non_empty(serial) {
        Reached::Ovmf
    } else {
        Reached::None
    }
}

/// The `key=value` fields of the diagnostic `report` lines. The first value of a key wins.
pub fn report_fields(log: &str) -> BTreeMap<String, String> {
    const TAG: &str = "triton-kbs-diag: report ";
    let mut out = BTreeMap::new();
    for line in log.lines() {
        if let Some(at) = line.find(TAG) {
            for token in line[at + TAG.len()..].split_whitespace() {
                if let Some((k, v)) = token.split_once('=') {
                    out.entry(k.to_owned()).or_insert_with(|| v.to_owned());
                }
            }
        }
    }
    out
}

/// The fingerprint of derived key `id`, as `fp=<hex>`, or `error ...`, or empty when absent.
pub fn key(log: &str, id: &str) -> String {
    let tag = format!("triton-kbs-diag: key {id} ");
    let Some(line) = log.lines().find(|l| l.starts_with(&tag)) else {
        return String::new();
    };
    let rest = &line[tag.len()..];
    if let Some(at) = rest.find("error ") {
        return rest[at..].trim_end().to_owned();
    }
    rest.split_whitespace()
        .find(|t| t.starts_with("fp=") && is_hex(&t[3..], 32))
        .map(str::to_owned)
        .unwrap_or_default()
}

pub fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether the log holds exactly this line.
pub fn has_line(log: &str, want: &str) -> bool {
    log.lines().any(|l| l.trim_end() == want)
}

/// The first line that starts with `prefix`.
pub fn line_with<'a>(log: &'a str, prefix: &str) -> Option<&'a str> {
    log.lines()
        .map(str::trim_end)
        .find(|l| l.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIAG: &str = "\
Linux version 6.12
Run /sbin/tini as init process
triton-kbs-diag: SNP DIAGNOSTIC BUILD: real PSP
triton-kbs-diag: report version=5 guest_svn=0 policy=0x30000 vmpl=0 sig_algo=1 platform_info=0x25 key_info=0x0
triton-kbs-diag: report measurement=aa
triton-kbs-diag: report host_data=0000
triton-kbs-diag: report report_data_matches=true family_id_zero=true
triton-kbs-diag: report reported_tcb=0300000000000873 Tcb { bootloader: 3 }
triton-kbs-diag: report parse ok
triton-kbs-diag: key seal root=0x0 fields=0x1f vmpl=1 tcb=00 fp=0123456789abcdef0123456789abcdef
triton-kbs-diag: key vlek error firmware error 0x16
";

    #[test]
    fn layers() {
        let none = Path::new("/nonexistent");
        assert_eq!(classify(DIAG, none, none), Reached::Report);
        assert_eq!(
            classify("Run /sbin/tini as init process\n", none, none),
            Reached::Init
        );
        assert_eq!(
            classify("triton-kbs-keyd: fatal: x\n", none, none),
            Reached::Init
        );
        assert_eq!(
            classify("[0] Linux version 6\n", none, none),
            Reached::Kernel
        );
        assert_eq!(classify("", none, none), Reached::None);
        let dbg = std::env::temp_dir().join(format!("triton-kbs-check-dbg-{}", std::process::id()));
        std::fs::write(&dbg, "OVMF").unwrap();
        assert_eq!(classify("", &dbg, none), Reached::Ovmf);
        std::fs::remove_file(dbg).unwrap();
        // A report field mentioned in another line is not a parsed report.
        assert_eq!(
            classify("echo report parse ok\n", none, none),
            Reached::None
        );
    }

    #[test]
    fn report_fields_take_the_first_value() {
        let f = report_fields(DIAG);
        assert_eq!(f["policy"], "0x30000");
        assert_eq!(f["vmpl"], "0");
        assert_eq!(f["measurement"], "aa");
        assert_eq!(f["host_data"], "0000");
        assert_eq!(f["report_data_matches"], "true");
    }

    #[test]
    fn keys() {
        assert_eq!(key(DIAG, "seal"), "fp=0123456789abcdef0123456789abcdef");
        assert_eq!(key(DIAG, "vlek"), "error firmware error 0x16");
        assert_eq!(key(DIAG, "seal-again"), "");
        assert_eq!(key("triton-kbs-diag: key seal fp=12\n", "seal"), "");
    }
}
