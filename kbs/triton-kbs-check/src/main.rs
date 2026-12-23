//! `triton-kbs-check`: the KBS build and hardware checks. It is never part of the measured image.
//! `measure` and `launch-digest` compute launch MEASUREMENTs, and `vm-image` checks a VM image tarball.
//! `snp-check` runs the SNP hardware check; `classify`, `verdict` and `verify` decide its items.

mod fetch;
mod logs;
mod measure;
mod release;
mod snpcheck;
mod verdict;
mod vmimage;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: triton-kbs-check measure --launch FILE --ovmf FILE --kernel FILE --initrd FILE --init LABEL
           --trustee-tag TAG --trustee-commit REV --reference-tool NAME --predecessors FILE [/INITRD/PATH=FILE]...
       triton-kbs-check launch-digest --launch FILE --ovmf FILE --kernel FILE --initrd FILE --cmdline FILE
       triton-kbs-check vm-image --vm TARBALL --image DIR --launcher DIR [--test-vm TARBALL]
       triton-kbs-check snp-check --release DIR --diag DIR --matrix DIR --kata DIR --launcher FILE --qemu FILE
           --kata-qemu FILE --host NAME --series LABEL
       triton-kbs-check classify --log FILE --dbg FILE --serial FILE
       triton-kbs-check verdict --input FILE
       triton-kbs-check verify --measurements FILE --genesis FILE --leaf FILE --evidence FILE --nonce HEX --host NAME";

const MEASURE: [&str; 9] = [
    "launch",
    "ovmf",
    "kernel",
    "initrd",
    "init",
    "trustee-tag",
    "trustee-commit",
    "reference-tool",
    "predecessors",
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

fn print(line: &impl serde::Serialize) {
    println!("{}", serde_json::to_string(line).expect("JSON"));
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
                    predecessors: Path::new(&f["predecessors"]),
                    files: &files,
                });
                Ok(finish("measure", text.map(|t| print!("{t}"))))
            })
        }
        "launch-digest" => {
            flags(rest, &["launch", "ovmf", "kernel", "initrd", "cmdline"]).map(|f| {
                let digest =
                    measure::read_launch(Path::new(&f["launch"])).and_then(|(config, _)| {
                        let cmdline = std::fs::read_to_string(&f["cmdline"])
                            .map_err(|e| format!("read {}: {e}", f["cmdline"]))?;
                        measure::digest(
                            &config,
                            &cmdline,
                            Path::new(&f["ovmf"]),
                            Path::new(&f["kernel"]),
                            Path::new(&f["initrd"]),
                        )
                    });
                finish("launch-digest", digest.map(|d| println!("{d}")))
            })
        }
        "vm-image" => {
            // --test-vm is optional and comes last.
            let (named, test_vm) = match rest {
                [named @ .., flag, value] if flag == "--test-vm" => (named, Some(Path::new(value))),
                _ => (rest, None),
            };
            flags(named, &["vm", "image", "launcher"]).map(|f| {
                let mut lines = Vec::new();
                let result = vmimage::check(
                    Path::new(&f["vm"]),
                    Path::new(&f["image"]),
                    Path::new(&f["launcher"]),
                    test_vm,
                    &mut lines,
                );
                lines.iter().for_each(|l| println!("{l}"));
                finish("vm-image", result)
            })
        }
        "snp-check" => flags(
            rest,
            &[
                "release",
                "diag",
                "matrix",
                "kata",
                "launcher",
                "qemu",
                "kata-qemu",
                "host",
                "series",
            ],
        )
        .and_then(|f| {
            let cfg = snpcheck::Config::new(&f, |name| std::env::var(name).ok())?;
            Ok(match snpcheck::run(&cfg, std::io::stdout()) {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => ExitCode::FAILURE,
                Err(snpcheck::Stop(code, _)) => ExitCode::from(code),
            })
        }),
        "classify" => flags(rest, &["log", "dbg", "serial"]).map(|f| {
            let log = logs::text(Path::new(&f["log"]));
            let reached = logs::classify(&log, Path::new(&f["dbg"]), Path::new(&f["serial"]));
            print(&serde_json::json!({ "reached": reached }));
            ExitCode::SUCCESS
        }),
        "verdict" => flags(rest, &["input"]).and_then(|f| {
            let raw =
                std::fs::read(&f["input"]).map_err(|e| format!("read {}: {e}", f["input"]))?;
            let input: verdict::Input =
                serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", f["input"]))?;
            let lines = verdict::decide(&input);
            lines.iter().for_each(print);
            let pass = matches!(
                lines.last(),
                Some(verdict::Line::Verdict { verdict: "PASS" })
            );
            Ok(if pass {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }),
        "verify" => flags(
            rest,
            &[
                "measurements",
                "genesis",
                "leaf",
                "evidence",
                "nonce",
                "host",
            ],
        )
        .map(|f| {
            let path = |k: &str| PathBuf::from(&f[k]);
            let (m, g, l, e) = (
                path("measurements"),
                path("genesis"),
                path("leaf"),
                path("evidence"),
            );
            let out = release::verify(&release::Inputs {
                measurements: &m,
                genesis: &g,
                leaf: &l,
                evidence: &e,
                nonce: &f["nonce"],
                host: &f["host"],
            });
            for line in &out.lines {
                println!("triton-kbs-check: {line}");
            }
            match out.error {
                None if out.evidence => {
                    println!("triton-kbs-check: PASS");
                    ExitCode::SUCCESS
                }
                e => {
                    println!("triton-kbs-check: FAIL {}", e.unwrap_or_default());
                    ExitCode::FAILURE
                }
            }
        }),
        _ => Err(format!("unknown command {cmd}")),
    };
    result.unwrap_or_else(|e| {
        eprintln!("triton-kbs-check: {e}\n{USAGE}");
        ExitCode::from(2)
    })
}
