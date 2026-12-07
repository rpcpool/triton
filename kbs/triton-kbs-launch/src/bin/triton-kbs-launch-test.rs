//! `triton-kbs-launch-test`: the INSECURE TEST LAUNCHER for the VM image smoke. It needs the
//! `insecure-tcg` feature; the release image never holds it.

use std::process::ExitCode;

use triton_kbs_launch::args::Usage;
use triton_kbs_launch::{log, tcg};

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let t = match tcg::parse(&argv) {
        Ok(t) => t,
        Err(Usage::Help) => {
            println!("{}", tcg::USAGE);
            return ExitCode::SUCCESS;
        }
        Err(Usage::Bad(msg)) => {
            log(&msg);
            eprintln!("{}", tcg::USAGE);
            return ExitCode::from(2);
        }
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    match runtime.block_on(tcg::run(t)) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            log(format!("fatal: {e}"));
            ExitCode::FAILURE
        }
    }
}
