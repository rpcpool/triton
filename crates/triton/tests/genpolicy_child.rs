//! Starts the built CLI under the name `genpolicy`, as `machine create` does, and under other names.
#![cfg(unix)]

use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

/// The module that `machine create` starts the child with.
#[allow(dead_code)]
#[path = "../src/machine/genpolicy/child.rs"]
mod child;

const RULES: &str = include_str!("../src/machine/kata/rules.rego");
const SETTINGS: &str = include_str!("../src/machine/kata/genpolicy-settings.json");
const FLAGS: [&str; 5] = ["-p", "rules.rego", "-j", "settings.json", "-y"];
const CONFIG_MAP: &str = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  k: v\n";

fn start(arg0: &str, args: &[&str], dir: &Path) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_triton"));
    command.arg0(arg0).args(args).current_dir(dir);
    command.stdin(Stdio::null()).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn only_the_name_genpolicy_starts_genpolicy() {
    let dir = tempfile::tempdir().unwrap();
    let help = |arg0: &str| text(&start(arg0, &["--help"], dir.path()).stdout);
    let child = help("genpolicy");
    assert!(child.contains("--rego-rules-path") && !child.contains("machine"));
    for other in ["triton", "/usr/local/bin/genpolicy", "genpolicy2"] {
        let cli = help(other);
        assert!(cli.contains("machine") && !cli.contains("--rego-rules-path"));
    }
    // The CLI has no genpolicy command, so the entry takes no arguments of the CLI.
    assert!(
        !start("triton", &["genpolicy", "--help"], dir.path())
            .status
            .success()
    );
}

#[test]
fn the_cli_starts_this_binary_as_genpolicy_in_the_work_folder() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("in.yaml"), CONFIG_MAP).unwrap();
    std::fs::write(dir.path().join("rules.rego"), RULES).unwrap();
    std::fs::write(dir.path().join("settings.json"), SETTINGS).unwrap();
    let cli = Path::new(env!("CARGO_BIN_EXE_triton"));
    let mut command = child::command(cli, dir.path(), std::env::vars_os()).unwrap();
    let out = command.args(FLAGS).arg("in.yaml").output().unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    let written = std::fs::read_to_string(dir.path().join("in.yaml")).unwrap();
    assert!(written.starts_with("---"), "{written}");
}

#[test]
fn the_child_runs_genpolicy_over_the_files_of_its_folder() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, data: &str| std::fs::write(dir.path().join(name), data).unwrap();
    write("rules.rego", RULES);
    write("settings.json", SETTINGS);
    write("in.yaml", CONFIG_MAP);
    let flags = FLAGS;
    let out = start(
        "genpolicy",
        &[&flags[..], &["in.yaml"]].concat(),
        dir.path(),
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let written = std::fs::read_to_string(dir.path().join("in.yaml")).unwrap();
    assert!(written.contains("kind: ConfigMap") && written.starts_with("---"));
    // A failure is an error exit with the reason on stderr, as the parent shows it.
    let out = start(
        "genpolicy",
        &[&flags[..], &["none.yaml"]].concat(),
        dir.path(),
    );
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("genpolicy:"),
        "{}",
        text(&out.stderr)
    );
}

/// The stderr of a child that `machine create` starts with `parent_env` and that succeeds.
fn child_log(parent_env: &[(&str, &str)]) -> String {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("in.yaml"), CONFIG_MAP).unwrap();
    std::fs::write(dir.path().join("rules.rego"), RULES).unwrap();
    std::fs::write(dir.path().join("settings.json"), SETTINGS).unwrap();
    let cli = Path::new(env!("CARGO_BIN_EXE_triton"));
    let env = parent_env.iter().map(|(k, v)| (k.into(), v.into()));
    let mut command = child::command(cli, dir.path(), env.collect::<Vec<_>>().into_iter()).unwrap();
    let out = command.args(FLAGS).arg("in.yaml").output().unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    text(&out.stderr)
}

#[test]
fn the_child_logs_what_rust_log_asks_for() {
    // genpolicy logs the settings path at debug level and nothing at error level here.
    let debug = child_log(&[("RUST_LOG", "debug")]);
    assert!(
        debug.contains("Loading settings from: settings.json"),
        "{debug}"
    );
    let scoped = child_log(&[("RUST_LOG", "genpolicy::settings=debug")]);
    assert!(scoped.contains("Loading settings from"), "{scoped}");
    for quiet in [
        &[][..],
        &[("RUST_LOG", "error")],
        &[("RUST_LOG", "other=debug")],
    ] {
        assert_eq!(child_log(quiet), "", "{quiet:?}");
    }
}
