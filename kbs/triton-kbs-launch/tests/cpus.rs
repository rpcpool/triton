//! `--cpus`: the child of the launcher runs on the given CPUs, and an absent CPU stops the start.

use std::collections::BTreeSet;
use std::process::Command;

use triton_kbs_launch::cpus;
use triton_kbs_launch::supervise::{GRACE, Idle, supervise};

fn allowed(status: &str) -> &str {
    let line = status
        .lines()
        .find_map(|l| l.strip_prefix("Cpus_allowed_list:"));
    line.unwrap().trim()
}

#[test]
fn a_child_runs_on_the_given_cpus_only() {
    let own = std::fs::read_to_string("/proc/thread-self/status").unwrap();
    let cpu = *cpus::parse(allowed(&own)).unwrap().last().unwrap();
    let out = std::env::temp_dir().join(format!("triton-kbs-launch-cpus-{}", std::process::id()));
    cpus::pin(&BTreeSet::from([cpu])).unwrap();
    let script = format!("cat /proc/self/status > {}", out.display());
    let argv = ["/bin/sh".into(), "-c".into(), script];
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime
        .block_on(supervise::<Idle>(&argv, None, GRACE))
        .unwrap();
    let child = std::fs::read_to_string(&out).unwrap();
    let _ = std::fs::remove_file(&out);
    assert_eq!(allowed(&child), cpu.to_string());
}

#[test]
fn a_bad_list_or_an_absent_cpu_stops_the_start() {
    let run = |list: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_triton-kbs-launch"))
            .args(["run", "--image", "/nonexistent", "--disk", "/nonexistent"])
            .args(["--cpus", list])
            .output()
            .unwrap();
        (out.status.code(), String::from_utf8(out.stderr).unwrap())
    };
    let (code, stderr) = run("7-4");
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("--cpus"), "{stderr}");
    let own = std::fs::read_to_string("/proc/thread-self/status").unwrap();
    let cpu = *cpus::parse(allowed(&own)).unwrap().first().unwrap();
    // A host with 1024 online CPUs has no absent one to test.
    let stat = std::fs::read_to_string("/proc/stat").unwrap();
    let online = |n: &usize| stat.lines().any(|l| l.starts_with(&format!("cpu{n} ")));
    if let Some(absent) = (0..1024).rev().find(|n| !online(n)) {
        for list in [absent.to_string(), format!("{cpu},{absent}")] {
            let (code, stderr) = run(&list);
            assert_eq!(code, Some(1), "{stderr}");
            assert!(stderr.contains(&format!("no CPU {absent} ")), "{stderr}");
        }
    }
    // An available CPU gets as far as the image check.
    let (code, stderr) = run(&cpu.to_string());
    assert_eq!(code, Some(1), "{stderr}");
    assert!(!stderr.contains("--cpus"), "{stderr}");
}
