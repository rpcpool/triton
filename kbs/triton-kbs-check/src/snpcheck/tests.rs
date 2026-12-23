use std::os::unix::fs::PermissionsExt as _;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// A QEMU that answers the probes. A run writes its firmware name to the serial file and exits 1.
const QEMU: &str = r#"#!/bin/sh
case "$*" in
  *--version) echo 'QEMU emulator version 10.2.4'; echo 'Copyright'; exit 0 ;;
  *'-cpu help') echo 'x86 EPYC-Turin-v1'; echo 'x86 EPYC-Genoa  x86 EPYC'; exit 0 ;;
  *'-device help') echo 'name "isa-debugcon", bus ISA'; exit 0 ;;
esac
while [ $# -gt 0 ]; do
  case "$1" in -bios) fw=$2 ;; -serial) serial=${2#file:} ;; -debugcon) debug=${2#file:} ;; esac
  shift
done
printf 'firmware %s\r\n' "$fw" > "$serial"
printf 'SecCoreStartupWithStack\r\nPlatform \033[1mInit\r\nVerifyBlob(kernel)\r\n' > "$debug"
echo 'qemu: stopped'
exit 1
"#;

/// A launcher whose diagnostic runs reach the report when `$REPORT` names their QEMU. The
/// measurement follows the command line of the image folder. The release run stops at the init.
/// Another program holds port 444 of the host, which the launcher forwards by default.
const LAUNCHER: &str = r#"#!/bin/sh
image=$3
handoff=444
while [ $# -gt 1 ]; do
  if [ "$1" = --handoff-port ]; then handoff=$2; fi
  last=$2
  shift
done
if [ "$handoff" = 444 ]; then
  echo 'qemu: -netdev user: Could not set up host forwarding rule' >&2
  exit 1
fi
echo "triton-kbs-launch: image $image matches SHA256SUMS" >&2
if [ -e "$image/release" ]; then
  echo 'triton-kbs-keyd: fatal: /dev/sev-guest: No such file or directory (os error 2); powering off'
  exit 3
fi
printf '[    0.000000] Linux version 6.18\r\n[    1.5] Run /sbin/tini as init process\r\n'
case "$last" in *"$REPORT") ;; *) exit 0 ;; esac
m=@A@
if grep -q triton.diag=b "$image/cmdline"; then m=@B@; fi
echo "triton-kbs-diag: report measurement=$m"
echo 'triton-kbs-diag: report parse ok'
"#;

fn script(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Writes `files` and their SHA256SUMS into `dir`.
fn image(dir: &Path, files: &[(&str, &str)]) {
    std::fs::create_dir_all(dir).unwrap();
    let mut sums = String::new();
    for (name, text) in files {
        std::fs::write(dir.join(name), text).unwrap();
        sums += &format!("{}  {name}\n", sha256_file(&dir.join(name)).unwrap());
    }
    std::fs::write(dir.join("SHA256SUMS"), sums).unwrap();
}

struct Fixture {
    dir: PathBuf,
    cfg: Config,
}

impl Fixture {
    /// `report` names the QEMU whose diagnostic runs reach the report: `nix-qemu`, `kata-qemu` or none.
    fn new(report: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("triton-kbs-check-snp-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let launch = r#"{"cmdline": "console=ttyS0 rdinit=/sbin/tini", "vcpu_type": "EPYC-Milan", "vcpus": 4}"#;
        let release = [
            ("OVMF.fd", "ovmf"),
            ("bzImage", "kernel"),
            ("initrd.cpio", "initrd"),
            ("release", ""),
        ];
        image(
            &dir.join("release"),
            &[
                &release[..],
                &[
                    ("cmdline", "console=ttyS0"),
                    ("launch.json", launch),
                    ("measurements.json", "{}"),
                ],
            ]
            .concat(),
        );
        image(&dir.join("diag"), &[("OVMF.fd", "ovmf")]);
        let predictions = format!(
            r#"{{"ours/ours/a": "{A}", "ours/ours/b": "{B}", "ours/earlycon/e": "{A}", "ours/earlycon/f": "{B}"}}"#
        );
        image(
            &dir.join("matrix"),
            &[
                ("OVMF-ours.fd", "ovmf"),
                ("OVMF-kata.fd", "kata ovmf"),
                ("bzImage-ours", "kernel"),
                ("bzImage-earlycon", "earlycon kernel"),
                ("bzImage-kata", "kata kernel"),
                ("initrd.cpio", "diag initrd"),
                ("cmdline-a", "console=ttyS0 rdinit=/sbin/tini"),
                ("cmdline-b", "console=ttyS0 triton.diag=b rdinit=/sbin/tini"),
                ("cmdline-e", "console=ttyS0 earlycon rdinit=/sbin/tini"),
                (
                    "cmdline-f",
                    "console=ttyS0 earlycon triton.diag=b rdinit=/sbin/tini",
                ),
                ("measurements.json", &predictions),
            ],
        );
        let kata = dir.join("kata");
        script(&kata.join("bin/qemu-system-x86_64"), QEMU);
        script(&kata.join("share/ovmf/AMDSEV.fd"), "kata ovmf");
        script(
            &kata.join("share/kata-containers/vmlinuz-6.18"),
            "kata kernel",
        );
        script(&dir.join("nix-qemu"), QEMU);
        script(&dir.join("kata-qemu"), QEMU);
        let launcher = LAUNCHER
            .replace("$REPORT", report)
            .replace("@A@", A)
            .replace("@B@", B);
        script(&dir.join("launcher"), &launcher);
        let mut paths: BTreeMap<String, String> =
            ["release", "diag", "matrix", "kata", "launcher", "kata-qemu"]
                .iter()
                .map(|k| ((*k).to_owned(), dir.join(k).display().to_string()))
                .collect();
        paths.insert("qemu".into(), dir.join("nix-qemu").display().to_string());
        paths.insert("host".into(), "kbs-a.ontriton.io".into());
        paths.insert("series".into(), "a".into());
        let work = dir.join("work").display().to_string();
        let cfg = Config::new(&paths, |name| match name {
            "KBS_CHECK_WORK" => Some(work.clone()),
            "KBS_CHECK_RUN_TIMEOUT" => Some("20".into()),
            "KBS_CHECK_RELEASE_TIMEOUT" => Some("5".into()),
            // Nothing listens here, so every fetch fails at once.
            "KBS_CHECK_PORT" => Some("1".into()),
            _ => None,
        })
        .unwrap();
        Self { dir, cfg }
    }

    /// Runs the check. Returns its result and its output lines without the tag.
    fn run(&self) -> (Result<bool>, Vec<String>) {
        let mut out = Vec::new();
        let result = run(&self.cfg, &mut out);
        let text = String::from_utf8(out).unwrap();
        let lines = text.lines().map(|l| {
            l.strip_prefix(TAG)
                .expect("every line has the tag")
                .to_owned()
        });
        (result, lines.collect())
    }

    fn work(&self, name: &str) -> String {
        std::fs::read_to_string(self.cfg.file(name)).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn matrix(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .filter_map(|l| l.strip_prefix("MATRIX "))
        .collect()
}

#[test]
fn a_base_run_that_reaches_the_report_boots_again_and_with_the_b_command_line() {
    let _serial = crate::serial();
    let f = Fixture::new("nix-qemu");
    let (result, lines) = f.run();
    assert!(
        !result.unwrap(),
        "the release items cannot pass without SNP"
    );
    assert_eq!(
        matrix(&lines),
        [
            "base report 0",
            "kata-kernel report 0",
            "release-blank init 3",
            "base-2 report 0",
            "base-b report 0"
        ]
    );
    let has = |want: &str| {
        assert!(
            lines.iter().any(|l| l == want),
            "no line {want:?} in {lines:#?}"
        )
    };
    has("begin release=release diag=diag matrix=matrix kata=kata");
    has(&format!(
        "matrix sha256 {}  OVMF-kata.fd",
        sha256_file(&f.dir.join("matrix/OVMF-kata.fd")).unwrap()
    ));
    has(&format!(
        "kata sha256 {}  share/kata-containers/vmlinuz-6.18",
        sha256_file(&f.dir.join("matrix/bzImage-kata")).unwrap()
    ));
    has(&format!(
        "qemu nix {}: QEMU emulator version 10.2.4",
        f.cfg.qemu.display()
    ));
    has("qemu nix: cpu models EPYC EPYC-Genoa EPYC-Turin-v1 ");
    has("qemu kata: isa-debugcon 1");
    has("run base start launcher qemu=nix image=matrix cpu=EPYC-v4 measurement-key=ours/ours/a");
    has(
        "run kata-kernel start launcher qemu=nix image=matrix cpu=EPYC-v4 measurement-key=ours/kata/e",
    );
    has("run release-blank start launcher qemu=nix image=release cpu=EPYC-v4 measurement-key=none");
    has("run release-blank: no genesis record through the forwarded port");
    has("run base console: Linux version 6.18");
    has("run base console: Run /sbin/tini as init process");
    has("run base debugcon 0 lines; key lines, then the last 200");
    has("run base exit 0 reached report");
    has("items use run base (defaults)");
    has("run base-b start launcher qemu=nix image=matrix cpu=EPYC-v4 measurement-key=ours/ours/b");
    has("RESULT item1-measurement PASS base: two boots and base-b match the prediction");
    has("RESULT item1-release-boot FAIL the release image did not boot through the launcher");
    assert_eq!(lines.last().unwrap(), "VERDICT FAIL");
    let work = f.cfg.work.display();
    let argv = format!(
        "run base argv {} run --image {work}/base.image --disk {work}/base.disk --series a --cache {work}/kds-cache --memory 2048 --host-port 1 --handoff-port 18444 --bind 127.0.0.1 --qemu {} ",
        f.cfg.launcher.display(),
        f.cfg.qemu.display()
    );
    has(&argv);
    // The release run is the genesis run: its launcher gets the series label too.
    let genesis_run = lines
        .iter()
        .find(|l| l.contains("run release-blank argv "))
        .unwrap();
    assert!(genesis_run.contains(" --series a "), "{genesis_run}");

    let runs = f.work("runs.jsonl");
    let first = format!(
        r#"{{"name":"base","mkey":"ours/ours/a","log":"{work}/base.log","dbg":"{work}/base.dbg","serial":"{work}/base.serial","qemu":"{work}/base.qemu"}}"#
    );
    assert_eq!(runs.lines().next().unwrap(), first);
    assert_eq!(runs.lines().count(), 5);
    assert!(runs.contains(r#"{"name":"release-blank","mkey":null,"#));
    // The image folder of a matrix run verifies as the launcher verifies it.
    text::check_sums(&f.cfg.file("base-b.image"), &["OVMF.fd", "launch.json"]).unwrap();
    let launch: serde_json::Value =
        serde_json::from_str(&f.work("base-b.image/launch.json")).unwrap();
    assert_eq!(
        launch["cmdline"],
        "console=ttyS0 triton.diag=b rdinit=/sbin/tini"
    );
    assert_eq!(launch["vcpu_type"], "EPYC-v4");
    assert_eq!(launch["vcpus"], 4);
    assert_eq!(f.cfg.file("base.disk").metadata().unwrap().len(), 1 << 20);
    assert!(!f.cfg.file("scratch.img").exists());
    assert_eq!(
        f.work("base.log"),
        "Linux version 6.18\nRun /sbin/tini as init process\ntriton-kbs-diag: report measurement="
            .to_owned()
            + A
            + "\ntriton-kbs-diag: report parse ok\n"
    );
    let input: serde_json::Value = serde_json::from_str(&f.work("verdict-input.json")).unwrap();
    assert_eq!(input["p"], "base");
    assert_eq!(input["release"]["run"], "release-blank");
    assert_eq!(input["release"]["scratch"], format!("{work}/scratch.img"));
    assert!(
        f.work("verdict.jsonl")
            .ends_with("{\"verdict\":\"FAIL\"}\n")
    );
}

#[test]
fn a_base_run_that_stops_early_changes_one_layer_per_run() {
    let _serial = crate::serial();
    let f = Fixture::new("kata-qemu");
    let (result, lines) = f.run();
    assert!(!result.unwrap());
    assert_eq!(
        matrix(&lines),
        [
            "base init 0",
            "kata-kernel init 0",
            "release-blank init 3",
            "dbg-early init 0",
            "kata-fw ovmf 1",
            "kata-qemu report 0",
            "kata-qemu-2 report 0",
            "kata-qemu-b report 0"
        ]
    );
    let has = |want: &str| {
        assert!(
            lines.iter().any(|l| l == want),
            "no line {want:?} in {lines:#?}"
        )
    };
    has("items use run kata-qemu (qemu=kata kernel=earlycon cmd=e)");
    has(
        "run kata-qemu-b start launcher qemu=kata image=matrix cpu=EPYC-v4 measurement-key=ours/earlycon/f",
    );
    has(
        "run kata-fw start qemu=nix fw=kata kernel=earlycon cmdline=e cpu=EPYC-v4 hashes=on style=ours image=matrix measurement-key=kata/earlycon/e",
    );
    let (work, matrix) = (f.cfg.work.display(), f.cfg.matrix.display());
    let argv = format!(
        "run kata-fw argv {} -enable-kvm -nodefaults -display none -monitor none -no-reboot \
         -machine q35\\,confidential-guest-support=sev0\\,memory-backend=ram0 -cpu EPYC-v4 -smp 4\\,maxcpus=4 -m 1024 \
         -object memory-backend-memfd\\,id=ram0\\,size=1024M\\,share=true\\,prealloc=false \
         -object sev-snp-guest\\,id=sev0\\,cbitpos=51\\,reduced-phys-bits=1\\,policy=0x30000\\,kernel-hashes=on \
         -bios {matrix}/OVMF-kata.fd -kernel {matrix}/bzImage-earlycon -initrd {matrix}/initrd.cpio \
         -append console=ttyS0\\ earlycon\\ rdinit=/sbin/tini -serial file:{work}/kata-fw.serial \
         -debugcon file:{work}/kata-fw.debugcon -global isa-debugcon.iobase=0x402 ",
        f.cfg.qemu.display()
    );
    has(&argv);
    has("run kata-fw qemu: qemu: stopped");
    has(&format!(
        "run kata-fw console: firmware {matrix}/OVMF-kata.fd"
    ));
    has("run kata-fw debugcon 3 lines; key lines, then the last 200");
    has("run kata-fw debugcon key: VerifyBlob(kernel)");
    has("run kata-fw debugcon: Platform ^[[1mInit");
    has("RESULT item1-measurement PASS kata-qemu: two boots and kata-qemu-b match the prediction");
    // The launcher gets Kata's QEMU as one program.
    let kata_argv = lines
        .iter()
        .find(|l| l.starts_with("run kata-qemu argv "))
        .unwrap();
    assert!(kata_argv.ends_with(&format!("--qemu {} ", f.cfg.kata_qemu.display())));
}

#[test]
fn no_report_and_an_unusable_qemu() {
    let _serial = crate::serial();
    let f = Fixture::new("no-qemu");
    script(
        &f.cfg.kata.join("bin/qemu-system-x86_64"),
        "#!/bin/sh\necho 'cannot start'\nexit 1\n",
    );
    let (result, lines) = f.run();
    assert!(!result.unwrap());
    let has = |want: &str| {
        assert!(
            lines.iter().any(|l| l == want),
            "no line {want:?} in {lines:#?}"
        )
    };
    has(&format!(
        "qemu kata {}/bin/qemu-system-x86_64: unusable: cannot start ",
        f.cfg.kata.display()
    ));
    has("run kata-qemu skipped: qemu kata unusable");
    has("items: no run with a predicted measurement reached the report");
    has("no run with a predicted measurement reached the report");
    assert!(matrix(&lines).contains(&"kata-qemu skipped -"));
    assert!(!f.work("runs.jsonl").contains("kata-qemu"));
    assert_eq!(lines.last().unwrap(), "VERDICT FAIL");
}

#[test]
fn an_image_that_fails_its_sums_stops_the_check() {
    let _serial = crate::serial();
    let f = Fixture::new("nix-qemu");
    std::fs::write(f.cfg.matrix.join("bzImage-kata"), "changed").unwrap();
    let (result, lines) = f.run();
    let Err(Stop(1, message)) = result else {
        panic!("the check ran");
    };
    assert!(
        message.ends_with("bzImage-kata: sha256 mismatch"),
        "{message}"
    );
    assert_eq!(lines.last().unwrap(), &message);
    assert!(matrix(&lines).is_empty());
}

/// The message of a check that stops before its first run.
fn stopped(f: &Fixture) -> String {
    let (result, lines) = f.run();
    let Err(Stop(1, message)) = result else {
        panic!("the check ran");
    };
    assert!(matrix(&lines).is_empty());
    message
}

#[test]
fn a_checksum_list_covers_what_the_check_reads() {
    let _serial = crate::serial();
    let hash = "0".repeat(64);
    // No record, a line of another shape, two records for a name and a name outside the folder.
    for (list, problem) in [
        (String::new(), "the list has no record"),
        ("\n".into(), "is not '<sha256>  <file name>'"),
        (
            format!("{hash} OVMF.fd\n"),
            "is not '<sha256>  <file name>'",
        ),
        (format!("{hash}  \n"), "is not '<sha256>  <file name>'"),
        (
            format!("{}  OVMF.fd\n", &hash[1..]),
            "is not '<sha256>  <file name>'",
        ),
        (
            format!("{}  OVMF.fd\n", hash.replace('0', "A")),
            "is not '<sha256>  <file name>'",
        ),
        (
            format!("{hash}  ../release/OVMF.fd\n"),
            "is not '<sha256>  <file name>'",
        ),
        (
            format!("{hash}  /etc/hostname\n"),
            "is not '<sha256>  <file name>'",
        ),
        (format!("{hash}  ..\n"), "is not '<sha256>  <file name>'"),
        (
            format!("{hash}  OVMF.fd\n{hash}  OVMF.fd\n"),
            "OVMF.fd has two records",
        ),
    ] {
        assert!(text::sums(&list).unwrap_err().contains(problem), "{list:?}");
        let f = Fixture::new("nix-qemu");
        std::fs::write(f.cfg.diag.join("SHA256SUMS"), &list).unwrap();
        let message = stopped(&f);
        assert!(
            message.contains("diag/SHA256SUMS: ") && message.contains(problem),
            "{message}"
        );
    }
    // A list that is right for its records lacks a file that the check reads.
    let drop = |dir: &Path, name: &str| {
        let list = std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
        let kept: String = list
            .lines()
            .filter(|l| !l.ends_with(&format!("  {name}")))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_ne!(kept, list);
        std::fs::write(dir.join("SHA256SUMS"), kept).unwrap();
    };
    for name in [
        "OVMF.fd",
        "bzImage",
        "initrd.cpio",
        "cmdline",
        "launch.json",
        "measurements.json",
    ] {
        let f = Fixture::new("nix-qemu");
        drop(&f.cfg.release, name);
        assert!(stopped(&f).ends_with(&format!("release/SHA256SUMS: no record for {name}")));
    }
    for name in [
        "initrd.cpio",
        "measurements.json",
        "OVMF-ours.fd",
        "bzImage-ours",
        "cmdline-a",
    ] {
        let f = Fixture::new("nix-qemu");
        drop(&f.cfg.matrix, name);
        assert!(
            stopped(&f).ends_with(&format!("matrix/SHA256SUMS: no record for {name}")),
            "{name}"
        );
    }
}

#[test]
fn settings_come_from_the_environment() {
    let _serial = crate::serial();
    let paths: BTreeMap<String, String> = [
        "release",
        "diag",
        "matrix",
        "kata",
        "launcher",
        "qemu",
        "kata-qemu",
        "host",
    ]
    .iter()
    .map(|k| ((*k).to_owned(), format!("/{k}")))
    .chain([("series".to_owned(), "b2".to_owned())])
    .collect();
    // A relative path counts from the folder that the check starts in.
    let here = std::env::current_dir().unwrap();
    let relative: BTreeMap<String, String> = paths
        .keys()
        .map(|k| (k.clone(), format!("in/{k}")))
        .chain([("series".to_owned(), "b2".to_owned())])
        .collect();
    // The label goes to the launcher as it is. A malformed one stops the check before any launch.
    for bad in ["", "A", "in/series", "a,file=/x", "a23456789"] {
        let mut named = paths.clone();
        named.insert("series".into(), bad.into());
        let err = Config::new(&named, |_| None).err().unwrap();
        assert!(err.starts_with("--series: "), "{bad}: {err}");
    }
    let cfg = Config::new(&relative, |n| {
        matches!(n, "KBS_CHECK_WORK" | "KBS_CHECK_CERT_CACHE").then(|| format!("in/{n}"))
    })
    .unwrap();
    for (got, name) in [
        (&cfg.release, "release"),
        (&cfg.diag, "diag"),
        (&cfg.matrix, "matrix"),
        (&cfg.kata, "kata"),
        (&cfg.launcher, "launcher"),
        (&cfg.qemu, "qemu"),
        (&cfg.kata_qemu, "kata-qemu"),
        (&cfg.work, "KBS_CHECK_WORK"),
        (&cfg.cert_cache, "KBS_CHECK_CERT_CACHE"),
    ] {
        assert_eq!(*got, here.join("in").join(name));
    }
    let cfg = Config::new(&paths, |_| None).unwrap();
    assert_eq!(cfg.series, "b2");
    assert_eq!(cfg.work, Path::new("/work"));
    assert_eq!(cfg.cert_cache, Path::new("/work/kds-cache"));
    assert_eq!(
        (cfg.run_timeout.as_secs(), cfg.release_timeout.as_secs()),
        (120, 300)
    );
    assert_eq!((cfg.debug_lines, cfg.port), (200, 18443));
    assert_eq!(cfg.handoff_port, 18444);
    let cfg = Config::new(&paths, |name| {
        Some(
            match name {
                "KBS_CHECK_WORK" => "/w",
                "KBS_CHECK_RUN_TIMEOUT" => "7",
                "KBS_CHECK_RELEASE_TIMEOUT" => "9",
                "KBS_CHECK_DEBUGCON_LINES" => "3",
                "KBS_CHECK_CERT_CACHE" => "/cache",
                "KBS_CHECK_PORT" => "443",
                "KBS_CHECK_HANDOFF_PORT" => "8444",
                _ => return None,
            }
            .to_owned(),
        )
    })
    .unwrap();
    assert_eq!(
        (cfg.work.as_path(), cfg.cert_cache.as_path()),
        (Path::new("/w"), Path::new("/cache"))
    );
    assert_eq!(
        (cfg.run_timeout.as_secs(), cfg.release_timeout.as_secs()),
        (7, 9)
    );
    assert_eq!((cfg.debug_lines, cfg.port), (3, 443));
    assert_eq!(cfg.handoff_port, 8444);
    assert!(Config::new(&paths, |n| (n == "KBS_CHECK_PORT").then(|| "https".into())).is_err());
}

#[test]
fn specs() {
    let _serial = crate::serial();
    let words = |s: &str| s.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    let spec = |s: &str| Spec::parse("run", &words(s)).unwrap();
    assert_eq!(spec("").mkey(), "ours/ours/a");
    assert!(spec("").launched());
    assert_eq!(
        spec("fw=kata kernel=earlycon cmd=e").mkey(),
        "kata/earlycon/e"
    );
    assert!(
        !spec("fw=kata").launched()
            && !spec("style=kata").launched()
            && !spec("hashes=off").launched()
    );
    for no_key in [
        "image=release",
        "style=kata",
        "cpu=EPYC-Milan",
        "hashes=off",
    ] {
        assert_eq!(spec(no_key).mkey(), "", "{no_key}");
    }
    assert_eq!(spec("disk=/a=b").disk, "/a=b");
    for bad in ["bios=ours", "kernel", "kernel=other"] {
        let Err(Stop(2, message)) = Spec::parse("run", &words(bad)) else {
            panic!("{bad} parsed");
        };
        assert!(message.starts_with("run run: unknown "), "{message}");
    }
    assert_eq!(b_variant(""), ["cmd=b"]);
    assert_eq!(b_variant("kernel=kata cmd=e"), ["kernel=kata", "cmd=f"]);
    assert_eq!(
        b_variant("qemu=kata kernel=earlycon"),
        ["qemu=kata", "kernel=earlycon", "cmd=b"]
    );
}

#[test]
fn console_text() {
    let _serial = crate::serial();
    let raw = b"[    0.1] Linux\r\n\x1b[2Jclear\n[ no stamp\n[x]y\n[ 1.0] [ 2.0] twice\nlast";
    assert_eq!(
        text::console_log(raw),
        b"Linux\n^[[2Jclear\n[ no stamp\n[x]y\n[ 2.0] twice\nlast"
    );
    assert_eq!(text::debug_log(b"a\r\n\x1bb"), b"a\n^[b");
    assert_eq!(
        text::lines(b"a\n\nb").collect::<Vec<_>>(),
        [&b"a"[..], b"", b"b"]
    );
    assert_eq!(text::lines(b"a\n").count(), 1);
    assert_eq!(text::lines(b"").count(), 0);
    assert_eq!(text::lines(b"\n").count(), 1);

    let numbered: String = (1..=7).map(|n| format!("{n}\n")).collect();
    let show = |head, tail| {
        let lines = text::bounded(numbered.as_bytes(), head, tail);
        lines
            .iter()
            .map(|l| String::from_utf8_lossy(l).into_owned())
            .collect::<Vec<_>>()
            .join("|")
    };
    assert_eq!(show(3, 4), "1|2|3|4|5|6|7");
    assert_eq!(show(2, 3), "1|2|... 2 lines omitted ...|5|6|7");

    for key in [
        "VerifyBlob",
        "the hash",
        "ASSERT",
        "Boot0001",
        "BootF00D",
        "SevSnp",
        "Unaccepted memory",
    ] {
        assert!(text::debug_key_line(key.as_bytes()), "{key}");
    }
    for other in ["Booting", "Boot00g1", "Loading driver", ""] {
        assert!(!text::debug_key_line(other.as_bytes()), "{other}");
    }
}

#[test]
fn kernel_log_filter() {
    let _serial = crate::serial();
    let records = b"6,100,5000,-;kvm: old\n6,101,5001,-;usb 1-1: new device\n SUBSYSTEM=usb\n\
        4,102,5002,-;kvm_amd: SEV-SNP enabled; ASIDs 1\n6,103,5003,c;ccp psp ok\nnot,a,record;sev\n";
    assert_eq!(text::kmsg_last_seq(records), 103);
    assert_eq!(text::kmsg_last_seq(b""), 0);
    let after: Vec<_> = text::kmsg_after(records, 100)
        .into_iter()
        .map(String::from_utf8_lossy)
        .collect();
    assert_eq!(after, ["kvm_amd: SEV-SNP enabled; ASIDs 1", "ccp psp ok"]);
    assert_eq!(text::kmsg_after(records, 103).len(), 0);
}

#[test]
fn an_argv_prints_as_a_shell_line() {
    let _serial = crate::serial();
    let argv = [
        "/bin/qemu",
        "q35,sev=on",
        "a b",
        "",
        "~x",
        "a~b",
        "#x",
        "a#b",
        "it's",
        "tab\there",
        "$HOME",
    ]
    .map(String::from);
    assert_eq!(
        text::quote_all(&argv),
        "/bin/qemu q35\\,sev=on a\\ b '' \\~x a~b \\#x a#b it\\'s $'tab\\there' \\$HOME "
    );
}

fn start(command: &str, deadline: Duration) -> Running {
    let null = || std::fs::File::create("/dev/null").unwrap();
    let argv = ["/bin/sh", "-c", command].map(String::from);
    Running::start(&argv, null(), null(), Instant::now() + deadline).unwrap()
}

#[test]
fn a_child_gets_its_exit_code_a_deadline_or_a_signal() {
    let _serial = crate::serial();
    assert_eq!(start("exit 7", Duration::from_secs(30)).wait(), 7);
    assert_eq!(
        start("exec sleep 30", Duration::from_millis(200)).wait(),
        host::TIMED_OUT
    );
    let mut run = start("exec sleep 30", Duration::from_secs(30));
    assert!(!run.exited());
    run.terminate();
    assert_eq!(run.wait(), 128 + libc::SIGTERM);
    let mut run = start(
        "trap 'exit 0' TERM; sleep 30 & wait",
        Duration::from_secs(30),
    );
    std::thread::sleep(Duration::from_millis(300));
    run.terminate();
    assert_eq!(run.wait(), 0);
    // A fetch gets the time to the deadline at most, and none after it.
    let run = start("exec sleep 30", Duration::from_millis(400));
    assert_eq!(
        run.left(Duration::from_millis(1)),
        Some(Duration::from_millis(1))
    );
    assert!(run.left(Duration::from_secs(60)).unwrap() <= Duration::from_millis(400));
    std::thread::sleep(Duration::from_millis(450));
    assert_eq!(run.left(Duration::from_secs(60)), None);
    assert_eq!(run.wait(), host::TIMED_OUT);
    let missing = ["/nonexistent/qemu".to_owned()];
    let null = || std::fs::File::create("/dev/null").unwrap();
    let error = Running::start(&missing, null(), null(), Instant::now())
        .err()
        .unwrap();
    assert_eq!(host::spawn_failed("/dev/null", &missing[0], &error), 127);
}
