//! `triton-kbs-check`: the KBS build checks. It is never part of the measured image.
//! `measure` computes launch MEASUREMENTs, and `vm-image` checks a VM image tarball.

mod measure;
mod vmimage;

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage: triton-kbs-check measure --launch FILE --ovmf FILE --kernel FILE --initrd FILE --init LABEL
           --trustee-tag TAG --trustee-commit REV --reference-tool NAME [/INITRD/PATH=FILE]...
       triton-kbs-check vm-image --vm TARBALL --image DIR --launcher DIR";

const MEASURE: [&str; 8] = [
    "launch",
    "ovmf",
    "kernel",
    "initrd",
    "init",
    "trustee-tag",
    "trustee-commit",
    "reference-tool",
];

fn flags(args: &[String], names: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let name = flag
            .strip_prefix("--")
            .filter(|n| names.contains(n))
            .ok_or_else(|| format!("unknown argument {flag}"))?;
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        if out.insert(name.to_owned(), value.clone()).is_some() {
            return Err(format!("{flag} given twice"));
        }
    }
    for n in names {
        if !out.contains_key(*n) {
            return Err(format!("--{n} is required"));
        }
    }
    Ok(out)
}

/// Tests that write a program and start it hold this lock: a concurrent fork keeps the new file
/// open for writing, and the kernel then refuses to run it.
#[cfg(test)]
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Exit 0, or the failure of `command` on stderr and exit 1.
fn finish(command: &str, result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("triton-kbs-check: {command}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let result = match cmd.as_str() {
        "measure" => {
            // The flags come first; every later argument is one measured initrd file.
            let (named, files) = rest.split_at(rest.len().min(2 * MEASURE.len()));
            flags(named, &MEASURE).and_then(|f| {
                let files: Vec<(String, String)> = files
                    .iter()
                    .map(|pair| {
                        let (path, file) =
                            pair.split_once('=').filter(|(p, _)| p.starts_with('/'))?;
                        Some((path.to_owned(), file.to_owned()))
                    })
                    .collect::<Option<_>>()
                    .ok_or("an initrd file is not /INITRD/PATH=FILE")?;
                let text = measure::document(&measure::Inputs {
                    launch: Path::new(&f["launch"]),
                    ovmf: Path::new(&f["ovmf"]),
                    kernel: Path::new(&f["kernel"]),
                    initrd: Path::new(&f["initrd"]),
                    init: &f["init"],
                    trustee_tag: &f["trustee-tag"],
                    trustee_commit: &f["trustee-commit"],
                    reference_tool: &f["reference-tool"],
                    files: &files,
                });
                Ok(finish("measure", text.map(|t| print!("{t}"))))
            })
        }
        "vm-image" => flags(rest, &["vm", "image", "launcher"]).map(|f| {
            let mut lines = Vec::new();
            let result = vmimage::check(
                Path::new(&f["vm"]),
                Path::new(&f["image"]),
                Path::new(&f["launcher"]),
                &mut lines,
            );
            lines.iter().for_each(|l| println!("{l}"));
            finish("vm-image", result)
        }),
        _ => Err(format!("unknown command {cmd}")),
    };
    result.unwrap_or_else(|e| {
        eprintln!("triton-kbs-check: {e}\n{USAGE}");
        ExitCode::from(2)
    })
}
