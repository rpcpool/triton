//! `triton-kbs-launch`: runs the KBS VM under SEV-SNP. See `kbs/README.md`.

use std::process::ExitCode;

use triton_kbs_launch::args::{self, USAGE, Usage};
use triton_kbs_launch::{app, log};

fn main() -> ExitCode {
    let argv: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect()
    {
        Ok(v) => v,
        Err(a) => {
            log(format!("argument {a:?} is not UTF-8"));
            return ExitCode::from(2);
        }
    };
    let cmd = match args::parse(&argv) {
        Ok(cmd) => cmd,
        Err(Usage::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(Usage::Bad(msg)) => {
            log(&msg);
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            log(format!("fatal: runtime: {e}"));
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(app::run(cmd)) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            log(format!("fatal: {e}"));
            ExitCode::FAILURE
        }
    }
}
