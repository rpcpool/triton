//! `triton-kbs-check`: the decisions of the SNP hardware check. It is never released.
//!
//! - `classify --log FILE --dbg FILE --serial FILE` prints `{"reached": ...}` for one run.
//! - `verdict --input FILE` reads the runs that `snp-check.sh` wrote and prints one JSON line per
//!   item, informational lines and a final `{"verdict": ...}`. It exits 0 only when every item passes.
//! - `verify --measurements FILE --genesis FILE --leaf FILE --evidence FILE --nonce HEX --host NAME`
//!   verifies a served genesis record, leaf and evidence answer, as `triton kbs verify` does.

mod logs;
mod release;
mod verdict;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: triton-kbs-check classify --log FILE --dbg FILE --serial FILE
       triton-kbs-check verdict --input FILE
       triton-kbs-check verify --measurements FILE --genesis FILE --leaf FILE --evidence FILE --nonce HEX --host NAME";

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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let result = match cmd.as_str() {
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
