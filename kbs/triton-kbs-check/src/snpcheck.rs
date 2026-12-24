//! The SNP hardware check, `kbs-snp-check`. It boots SNP launches that each change one layer and
//! prints every console log. `verdict` makes every pass/fail decision from the files of the runs.

mod host;
pub(crate) mod text;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::logs;
use crate::measure::sha256_file;
use crate::verdict;
use host::Running;

const TAG: &str = "kbs-snp-check: ";
/// The diagnostic runs, in the order that picks the run the items use.
const CANDIDATES: [&str; 5] = ["base", "dbg-early", "kata-fw", "kata-kernel", "kata-qemu"];
const RELEASE_FETCHES: [&str; 4] = ["genesis.json", "leaf.der", "evidence.json", "nonce"];

/// A failure that ends the check before the verdict, with the exit code.
#[derive(Debug)]
pub struct Stop(pub u8, pub String);

type Result<T> = std::result::Result<T, Stop>;

fn stop<T>(what: impl std::fmt::Display) -> impl FnOnce(std::io::Error) -> Result<T> {
    move |e| Err(Stop(1, format!("{what}: {e}")))
}

/// The images and tools of one check, and the `KBS_CHECK_*` settings.
pub struct Config {
    pub release: PathBuf,
    pub diag: PathBuf,
    pub matrix: PathBuf,
    pub kata: PathBuf,
    pub launcher: PathBuf,
    /// The VM image's QEMU.
    pub qemu: PathBuf,
    /// Kata's QEMU with its data folder, as one program for the launcher.
    pub kata_qemu: PathBuf,
    /// The DNS name of the RA-TLS leaf.
    pub host: String,
    /// The series label that every launch passes. The scratch genesis of the release run binds it.
    pub series: String,
    pub work: PathBuf,
    pub run_timeout: Duration,
    pub release_timeout: Duration,
    pub debug_lines: usize,
    pub cert_cache: PathBuf,
    /// The host port of the public listener.
    pub port: u16,
    /// The host port of the handoff listener.
    pub handoff_port: u16,
}

impl Config {
    fn file(&self, name: impl AsRef<str>) -> PathBuf {
        self.work.join(name.as_ref())
    }

    /// A path under the work folder as the text that `runs.jsonl` and the verdict input hold.
    fn text(&self, name: impl AsRef<str>) -> String {
        format!("{}/{}", self.work.display(), name.as_ref())
    }

    /// Reads `KBS_CHECK_WORK`, `_RUN_TIMEOUT`, `_RELEASE_TIMEOUT`, `_DEBUGCON_LINES`, `_CERT_CACHE`
    /// `_PORT` and `_HANDOFF_PORT` through `env`, with the defaults of the check image.
    pub fn new(
        paths: &BTreeMap<String, String>,
        env: impl Fn(&str) -> Option<String>,
    ) -> std::result::Result<Self, String> {
        fn number<T: std::str::FromStr>(
            env: &impl Fn(&str) -> Option<String>,
            name: &str,
            default: T,
        ) -> std::result::Result<T, String> {
            match env(name).filter(|v| !v.is_empty()) {
                Some(v) => v.parse().map_err(|_| format!("{name}={v} is not a number")),
                None => Ok(default),
            }
        }
        // Every path is absolute: a run's image folder links to these files, and QEMU gets them as arguments.
        let absolute = |p: &str| std::path::absolute(p).map_err(|e| format!("{p}: {e}"));
        let path = |k: &str| absolute(&paths[k]);
        let work = env("KBS_CHECK_WORK").filter(|v| !v.is_empty());
        let work = absolute(work.as_deref().unwrap_or("/work"))?;
        let cert_cache = match env("KBS_CHECK_CERT_CACHE").filter(|v| !v.is_empty()) {
            Some(dir) => absolute(&dir)?,
            None => work.join("kds-cache"),
        };
        Ok(Self {
            release: path("release")?,
            diag: path("diag")?,
            matrix: path("matrix")?,
            kata: path("kata")?,
            launcher: path("launcher")?,
            qemu: path("qemu")?,
            kata_qemu: path("kata-qemu")?,
            host: paths["host"].clone(),
            series: series(&paths["series"])?,
            run_timeout: Duration::from_secs(number(&env, "KBS_CHECK_RUN_TIMEOUT", 120)?),
            release_timeout: Duration::from_secs(number(&env, "KBS_CHECK_RELEASE_TIMEOUT", 300)?),
            debug_lines: number(&env, "KBS_CHECK_DEBUGCON_LINES", 200)?,
            cert_cache,
            port: number(&env, "KBS_CHECK_PORT", 18443)?,
            handoff_port: number(&env, "KBS_CHECK_HANDOFF_PORT", 18444)?,
            work,
        })
    }
}

/// A series label as the launcher takes it. A malformed label stops the check before any launch.
fn series(label: &str) -> std::result::Result<String, String> {
    triton_attest::series::check_label(label).map_err(|e| format!("--series: {e}"))?;
    Ok(label.to_owned())
}

/// One launch: the layer choices of a run, from `key=value` words.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Spec {
    /// `nix` or `kata`.
    qemu: String,
    /// `ours` or `kata`.
    fw: String,
    /// `ours`, `earlycon` or `kata`.
    kernel: String,
    /// The matrix command line: `a`, `b`, `e` or `f`.
    cmd: String,
    cpu: String,
    /// `on` or `off`: whether QEMU fills the kernel hashes table.
    hashes: String,
    /// `ours`, or `kata` for Kata's vCPU, memory and RAM backend.
    style: String,
    /// `matrix`, or `release` for the release OVMF, kernel, initrd and command line.
    image: String,
    disk: String,
}

impl Spec {
    fn parse(name: &str, words: &[String]) -> Result<Self> {
        let mut spec = Self {
            qemu: "nix".into(),
            fw: "ours".into(),
            kernel: "ours".into(),
            cmd: "a".into(),
            cpu: "EPYC-v4".into(),
            hashes: "on".into(),
            style: "ours".into(),
            image: "matrix".into(),
            disk: String::new(),
        };
        for word in words {
            let (key, value) = word.split_once('=').unwrap_or((word, word));
            let (field, allowed): (&mut String, &[&str]) = match key {
                "qemu" => (&mut spec.qemu, &["nix", "kata"]),
                "fw" => (&mut spec.fw, &["ours", "kata"]),
                "kernel" => (&mut spec.kernel, &["ours", "earlycon", "kata"]),
                "cmd" => (&mut spec.cmd, &["a", "b", "e", "f"]),
                "cpu" => (&mut spec.cpu, &[]),
                "hashes" => (&mut spec.hashes, &["on", "off"]),
                "style" => (&mut spec.style, &["ours", "kata"]),
                "image" => (&mut spec.image, &["matrix", "release"]),
                "disk" => (&mut spec.disk, &[]),
                _ => return Err(Stop(2, format!("run {name}: unknown key {word}"))),
            };
            if !allowed.is_empty() && !allowed.contains(&value) {
                return Err(Stop(2, format!("run {name}: unknown value {word}")));
            }
            *field = value.to_owned();
        }
        Ok(spec)
    }

    /// The `firmware/kernel/cmdline` key of the matrix prediction, or empty when there is none.
    fn mkey(&self) -> String {
        if self.image == "matrix"
            && self.style == "ours"
            && self.cpu == "EPYC-v4"
            && self.hashes == "on"
        {
            format!("{}/{}/{}", self.fw, self.kernel, self.cmd)
        } else {
            String::new()
        }
    }

    /// Runs with our firmware, our style and kernel hashes go through the launcher.
    fn launched(&self) -> bool {
        self.fw == "ours" && self.style == "ours" && self.hashes == "on"
    }
}

/// The words of the run that repeats `spec` with `triton.diag=b` on its command line.
fn b_variant(spec: &str) -> Vec<String> {
    let mut words: Vec<String> = spec
        .replacen("cmd=e", "cmd=f", 1)
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    if !words.iter().any(|w| w == "cmd=f") {
        words.push("cmd=b".into());
    }
    words
}

/// A run that booted or was skipped.
struct Run {
    name: String,
    /// The words the run was booted with.
    spec: String,
    mkey: String,
    /// `none`, `ovmf`, `kernel`, `init`, `report` or `skipped`.
    reached: String,
    /// The exit code, or `-` for a skipped run.
    code: String,
}

/// One line of `runs.jsonl`: the files of a run, for the verdict.
#[derive(Serialize)]
struct RunFiles {
    name: String,
    mkey: Option<String>,
    log: String,
    dbg: String,
    serial: String,
    qemu: String,
}

#[derive(Serialize)]
struct ReleaseFiles {
    run: &'static str,
    image: String,
    genesis: String,
    leaf: String,
    evidence: String,
    nonce: String,
    scratch: String,
}

#[derive(Serialize)]
struct VerdictInput {
    p: Option<String>,
    runs: Vec<serde_json::Value>,
    matrix_measurements: String,
    host: String,
    release: ReleaseFiles,
}

/// Which QEMU builds start and which have the debug console device.
#[derive(Default)]
struct Probe {
    usable: bool,
    debugcon: bool,
}

struct Check<'a, W: Write> {
    cfg: &'a Config,
    out: W,
    probes: BTreeMap<&'static str, Probe>,
    kmsg_seq: u64,
    runs: Vec<Run>,
    /// The files that the matrix folder's SHA256SUMS lists.
    matrix_files: BTreeSet<String>,
}

impl<W: Write> Check<'_, W> {
    /// Prints one line with the check's tag, as one write.
    fn say(&mut self, text: impl AsRef<[u8]>) {
        let mut line = TAG.as_bytes().to_vec();
        line.extend_from_slice(text.as_ref());
        line.push(b'\n');
        let _ = self.out.write_all(&line);
    }

    /// Prints every line of `data` after `prefix`.
    fn each(&mut self, prefix: &str, data: &[u8]) {
        for line in text::lines(data) {
            self.say([prefix.as_bytes(), line].concat());
        }
    }

    fn qemu_argv(&self, qemu: &str) -> Vec<String> {
        let kata = &self.cfg.kata;
        match qemu {
            "kata" => vec![
                kata.join("bin/qemu-system-x86_64").display().to_string(),
                "-L".into(),
                kata.join("share/kata-qemu/qemu").display().to_string(),
            ],
            _ => vec![self.cfg.qemu.display().to_string()],
        }
    }

    fn begin(&mut self) -> Result<()> {
        let cfg = self.cfg;
        std::fs::create_dir_all(&cfg.work).or_else(stop(cfg.work.display()))?;
        std::fs::create_dir_all(&cfg.cert_cache).or_else(stop(cfg.cert_cache.display()))?;
        std::fs::write(self.cfg.file("runs.jsonl"), b"").or_else(stop("runs.jsonl"))?;
        let base = |p: &Path| {
            p.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        };
        self.say(format!(
            "begin release={} diag={} matrix={} kata={}",
            base(&cfg.release),
            base(&cfg.diag),
            base(&cfg.matrix),
            base(&cfg.kata)
        ));
        let images = [
            ("release", &cfg.release),
            ("diag", &cfg.diag),
            ("matrix", &cfg.matrix),
        ];
        // Each list covers the files that the check reads from its folder.
        let needed: [&[&str]; 3] = [
            &[
                "OVMF.fd",
                "bzImage",
                "initrd.cpio",
                "cmdline",
                "launch.json",
                "measurements.json",
            ],
            &[],
            &["initrd.cpio", "measurements.json"],
        ];
        for ((_, dir), needed) in images.iter().zip(needed) {
            let listed = text::check_sums(dir, needed).map_err(|e| Stop(1, e))?;
            if *dir == &cfg.matrix {
                self.matrix_files = listed;
            }
        }
        for (label, dir) in images {
            let sums = std::fs::read(dir.join("SHA256SUMS")).or_else(stop("SHA256SUMS"))?;
            self.each(&format!("{label} sha256 "), &sums);
        }
        let mut parts = vec![
            "bin/qemu-system-x86_64".to_owned(),
            "share/ovmf/AMDSEV.fd".to_owned(),
        ];
        let kernels = cfg.kata.join("share/kata-containers");
        let mut found: Vec<String> = std::fs::read_dir(&kernels)
            .or_else(stop(kernels.display()))?
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.starts_with("vmlinuz-"))
            .collect();
        found.sort();
        if found.is_empty() {
            return Err(Stop(1, format!("{}: no vmlinuz-*", kernels.display())));
        }
        parts.extend(found.iter().map(|n| format!("share/kata-containers/{n}")));
        for part in parts {
            let hash = sha256_file(&cfg.kata.join(&part)).map_err(|e| Stop(1, e))?;
            self.say(format!("kata sha256 {hash}  {part}"));
        }
        Ok(())
    }

    /// Read-only host facts. The container shares the host kernel.
    fn host_facts(&mut self) {
        let read = |p: &str| {
            std::fs::read_to_string(p)
                .ok()
                .map(|s| s.trim_end().to_owned())
        };
        self.say(format!(
            "host kernel {}",
            read("/proc/sys/kernel/osrelease").unwrap_or_default()
        ));
        let cpu = read("/proc/cpuinfo").unwrap_or_default();
        let cpu = cpu
            .lines()
            .find(|l| l.starts_with("model name"))
            .and_then(|l| l.split_once(':'));
        self.say(format!(
            "host cpu {}",
            cpu.map_or("", |c| c.1.trim_start_matches(' '))
        ));
        let smt = read("/sys/devices/system/cpu/smt/active").unwrap_or("unknown".into());
        self.say(format!("host smt_active {smt}"));
        for p in [
            "sev",
            "sev_es",
            "sev_snp",
            "debug_swap",
            "ciphertext_hiding_asids",
        ] {
            let value =
                read(&format!("/sys/module/kvm_amd/parameters/{p}")).unwrap_or("absent".into());
            self.say(format!("host kvm_amd.{p} {value}"));
        }
        for d in ["/dev/kvm", "/dev/sev", "/dev/kmsg"] {
            let state = if host::is_char_device(Path::new(d)) {
                "present"
            } else {
                "missing"
            };
            self.say(format!("host {d} {state}"));
        }
    }

    /// Starts each QEMU and reads its version, CPU models and devices.
    fn probe_qemus(&mut self) {
        for q in ["nix", "kata"] {
            let argv = self.qemu_argv(q);
            let capture = |arg: &[&str], file: &str| {
                let out = Command::new(&argv[0])
                    .args(&argv[1..])
                    .args(arg)
                    .stdin(Stdio::null())
                    .output();
                let (ok, mut bytes) = match out {
                    Ok(o) => (o.status.success(), [o.stdout, o.stderr].concat()),
                    Err(e) => (false, format!("{}: {e}\n", argv[0]).into_bytes()),
                };
                let _ = std::fs::write(self.cfg.work.join(format!("qemu-{q}.{file}")), &bytes);
                bytes.retain(|b| *b != 0);
                (ok, String::from_utf8_lossy(&bytes).into_owned())
            };
            let (usable, version) = capture(&["--version"], "version");
            let mut probe = Probe {
                usable,
                debugcon: false,
            };
            if usable {
                let (_, cpus) = capture(&["-cpu", "help"], "cpus");
                let (_, devices) = capture(&["-device", "help"], "devices");
                probe.debugcon = devices.contains("\"isa-debugcon\"");
                let first = version.lines().next().unwrap_or_default().to_owned();
                self.say(format!("qemu {q} {}: {first}", argv[0]));
                let models: String = text::epyc_models(&cpus)
                    .iter()
                    .map(|m| format!("{m} "))
                    .collect();
                self.say(format!("qemu {q}: cpu models {models}"));
                self.say(format!(
                    "qemu {q}: isa-debugcon {}",
                    u8::from(probe.debugcon)
                ));
            } else {
                let head: String = version.lines().take(3).map(|l| format!("{l} ")).collect();
                self.say(format!("qemu {q} {}: unusable: {head}", argv[0]));
            }
            self.probes.insert(q, probe);
        }
    }

    fn kmsg_mark(&mut self) {
        self.kmsg_seq = text::kmsg_last_seq(&host::read_kmsg());
    }

    /// Host kernel messages about KVM and SEV since the mark: the last 200 matches.
    fn kmsg_show(&mut self, name: &str) {
        let records = host::read_kmsg();
        let lines = text::kmsg_after(&records, self.kmsg_seq);
        let from = lines.len().saturating_sub(200);
        for line in &lines[from..] {
            self.say([format!("run {name} host kmsg: ").as_bytes(), line].concat());
        }
    }

    fn mkey_text(mkey: &str) -> &str {
        if mkey.is_empty() { "none" } else { mkey }
    }

    /// One SNP launch of at most the run timeout. `words` are `key=value` pairs; see [`Spec`].
    fn boot(&mut self, name: &str, words: &[String]) -> Result<()> {
        let spec = Spec::parse(name, words)?;
        let mkey = spec.mkey();
        let record = |reached: &str, code: String| Run {
            name: name.to_owned(),
            spec: words.join(" "),
            mkey: mkey.clone(),
            reached: reached.to_owned(),
            code,
        };
        if !self
            .probes
            .get(spec.qemu.as_str())
            .is_some_and(|p| p.usable)
        {
            self.say(format!("run {name} skipped: qemu {} unusable", spec.qemu));
            self.runs.push(record("skipped", "-".into()));
            return Ok(());
        }
        let cfg = self.cfg;
        let [fw, kernel, initrd, cmdline] = if spec.image == "release" {
            ["OVMF.fd", "bzImage", "initrd.cpio", "cmdline"].map(|f| cfg.release.join(f))
        } else {
            let names = [
                format!("OVMF-{}.fd", spec.fw),
                format!("bzImage-{}", spec.kernel),
                "initrd.cpio".into(),
                format!("cmdline-{}", spec.cmd),
            ];
            if let Some(name) = names.iter().find(|n| !self.matrix_files.contains(*n)) {
                let list = cfg.matrix.join("SHA256SUMS");
                return Err(Stop(1, format!("{}: no record for {name}", list.display())));
            }
            names.map(|f| cfg.matrix.join(f))
        };
        let status = if spec.launched() {
            self.launch(name, &spec, &mkey, [&fw, &kernel, &initrd, &cmdline])?
        } else {
            self.direct(name, &spec, &mkey, [&fw, &kernel, &initrd, &cmdline])?
        };
        let reached = self.finish(name, &mkey, status)?;
        self.runs.push(record(&reached, status.to_string()));
        Ok(())
    }

    /// One launch by QEMU itself, for a run that the launcher cannot start.
    fn direct(&mut self, name: &str, spec: &Spec, mkey: &str, files: [&Path; 4]) -> Result<i32> {
        let [fw, kernel, initrd, cmdline] = files;
        let cfg = self.cfg;
        let work = |ext: &str| cfg.text(format!("{name}.{ext}"));
        let program = self.qemu_argv(&spec.qemu);
        let mut argv = vec![program[0].clone()];
        let mut add = |args: &[&str]| argv.extend(args.iter().map(|a| (*a).to_owned()));
        add(&[
            "-enable-kvm",
            "-nodefaults",
            "-display",
            "none",
            "-monitor",
            "none",
            "-no-reboot",
        ]);
        if let [_, flag, data] = program.as_slice() {
            add(&[flag, data]);
        }
        if spec.style == "kata" {
            // Kata's configuration-qemu-snp-runtime-rs.toml: CPU host with pmu=off, 1 vCPU, 2 GiB, default RAM backend.
            add(&[
                "-machine",
                "q35,confidential-guest-support=sev0",
                "-cpu",
                "host,pmu=off",
                "-smp",
                "1",
                "-m",
                "2048",
            ]);
        } else {
            add(&[
                "-machine",
                "q35,confidential-guest-support=sev0,memory-backend=ram0",
            ]);
            add(&["-cpu", &spec.cpu, "-smp", "4,maxcpus=4", "-m", "1024"]);
            add(&[
                "-object",
                "memory-backend-memfd,id=ram0,size=1024M,share=true,prealloc=false",
            ]);
        }
        let append = std::fs::read_to_string(cmdline).or_else(stop(cmdline.display()))?;
        let guest = format!(
            "sev-snp-guest,id=sev0,cbitpos=51,reduced-phys-bits=1,policy=0x30000,kernel-hashes={}",
            spec.hashes
        );
        add(&["-object", &guest]);
        add(&[
            "-bios",
            &fw.display().to_string(),
            "-kernel",
            &kernel.display().to_string(),
        ]);
        add(&[
            "-initrd",
            &initrd.display().to_string(),
            "-append",
            append.trim_end_matches('\n'),
        ]);
        add(&["-serial", &format!("file:{}", work("serial"))]);
        if self
            .probes
            .get(spec.qemu.as_str())
            .is_some_and(|p| p.debugcon)
        {
            add(&[
                "-debugcon",
                &format!("file:{}", work("debugcon")),
                "-global",
                "isa-debugcon.iobase=0x402",
            ]);
        }
        if !spec.disk.is_empty() {
            add(&[
                "-drive",
                &format!("file={},if=none,format=raw,id=data0", spec.disk),
            ]);
            add(&[
                "-device",
                "virtio-blk-pci,drive=data0,disable-legacy=on,iommu_platform=on",
            ]);
        }
        if spec.image == "release" {
            // The release init needs its NIC. User-mode networking with outbound blocked, as the launcher runs it.
            add(&[
                "-netdev",
                "user,id=n0,restrict=on,net=10.0.2.0/24,host=10.0.2.2",
            ]);
            add(&[
                "-device",
                "virtio-net-pci,netdev=n0,disable-legacy=on,iommu_platform=on,romfile=",
            ]);
        }
        self.say(format!(
            "run {name} start qemu={} fw={} kernel={} cmdline={} cpu={} hashes={} style={} image={} measurement-key={}",
            spec.qemu,
            spec.fw,
            spec.kernel,
            spec.cmd,
            spec.cpu,
            spec.hashes,
            spec.style,
            spec.image,
            Self::mkey_text(mkey)
        ));
        self.say(format!("run {name} argv {}", text::quote_all(&argv)));
        self.kmsg_mark();
        let log = std::fs::File::create(work("qemu")).or_else(stop(work("qemu")))?;
        let errors = log.try_clone().or_else(stop(work("qemu")))?;
        let run = Running::start(&argv, log, errors, Instant::now() + self.cfg.run_timeout);
        Ok(run.map_or_else(
            |e| host::spawn_failed(&work("qemu"), &argv[0], &e),
            Running::wait,
        ))
    }

    /// One SNP launch through the launcher, which adds the fw_cfg certificate table from AMD KDS. A matrix
    /// run gets its own image folder. The release run uses the release folder, and the check fetches its genesis record.
    fn launch(&mut self, name: &str, spec: &Spec, mkey: &str, files: [&Path; 4]) -> Result<i32> {
        let cfg = self.cfg;
        let release = spec.image == "release";
        let (dir, timeout) = if release {
            (cfg.release.clone(), cfg.release_timeout)
        } else {
            let dir = self.cfg.file(format!("{name}.image"));
            text::matrix_image(&dir, files, &cfg.release.join("launch.json"), &spec.cpu)
                .map_err(|e| Stop(1, e))?;
            (dir, cfg.run_timeout)
        };
        let disk = if spec.disk.is_empty() {
            let disk = self.cfg.text(format!("{name}.disk"));
            host::truncate(Path::new(&disk), 1 << 20).or_else(stop(&disk))?;
            disk
        } else {
            spec.disk.clone()
        };
        let qemu = if spec.qemu == "kata" {
            &cfg.kata_qemu
        } else {
            &cfg.qemu
        };
        let mut argv = vec![cfg.launcher.display().to_string()];
        argv.extend(["run", "--image"].map(str::to_owned));
        argv.push(dir.display().to_string());
        argv.extend([
            "--disk".to_owned(),
            disk,
            "--series".to_owned(),
            cfg.series.clone(),
            "--cache".to_owned(),
            cfg.cert_cache.display().to_string(),
        ]);
        argv.extend(["--memory", "2048", "--host-port"].map(str::to_owned));
        argv.extend([
            cfg.port.to_string(),
            "--handoff-port".into(),
            cfg.handoff_port.to_string(),
            "--bind".into(),
            "127.0.0.1".into(),
            "--qemu".into(),
        ]);
        argv.push(qemu.display().to_string());
        self.say(format!(
            "run {name} start launcher qemu={} image={} cpu={} measurement-key={}",
            spec.qemu,
            spec.image,
            spec.cpu,
            Self::mkey_text(mkey)
        ));
        self.say(format!("run {name} argv {}", text::quote_all(&argv)));
        // Only the release run fetches these files; the verdict reads them after the later runs.
        if release {
            for file in RELEASE_FETCHES {
                let _ = std::fs::remove_file(self.cfg.file(file));
            }
        }
        self.kmsg_mark();
        let serial = self.cfg.file(format!("{name}.serial"));
        let log = self.cfg.text(format!("{name}.qemu"));
        let console = std::fs::File::create(&serial).or_else(stop(serial.display()))?;
        let errors = std::fs::File::create(&log).or_else(stop(&log))?;
        let mut run = match Running::start(&argv, console, errors, Instant::now() + timeout) {
            Ok(run) => run,
            Err(e) => return Ok(host::spawn_failed(&log, &argv[0], &e)),
        };
        if release {
            if self.release_client(&mut run) {
                self.say(format!("run {name}: fetched the genesis record through the forwarded port; stopping the VM"));
            } else {
                self.say(format!(
                    "run {name}: no genesis record through the forwarded port"
                ));
            }
            run.terminate();
        }
        Ok(run.wait())
    }

    /// While the launcher runs, fetches the genesis record, the live leaf and an evidence answer
    /// for a fresh nonce through the forwarded port. Returns whether the record arrived.
    fn release_client(&mut self, run: &mut Running) -> bool {
        let cfg = self.cfg;
        let base = "/.well-known/triton-kbs";
        for _ in 0..cfg.release_timeout.as_secs() {
            // No fetch outlasts the run: each one ends at the deadline of the VM.
            let Some(max) = run.left(Duration::from_secs(5)).filter(|_| !run.exited()) else {
                return false;
            };
            let genesis = crate::fetch::get(&cfg.host, cfg.port, &format!("{base}/genesis"), max);
            if let Ok(answer) = genesis.as_ref()
                && (200..300).contains(&answer.status)
            {
                let _ = std::fs::write(self.cfg.file("genesis.json"), &answer.body);
                let _ = std::fs::write(self.cfg.file("leaf.der"), &answer.leaf);
                let Ok(nonce) = host::random_hex(32) else {
                    return true;
                };
                let _ = std::fs::write(self.cfg.file("nonce"), &nonce);
                let path = format!("{base}/evidence?nonce={nonce}");
                if let Some(max) = run.left(Duration::from_secs(60))
                    && let Ok(answer) = crate::fetch::get(&cfg.host, cfg.port, &path, max)
                    && (200..300).contains(&answer.status)
                {
                    let _ = std::fs::write(self.cfg.file("evidence.json"), &answer.body);
                }
                return true;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        false
    }

    /// Prints the logs of a run, classifies it and records its files for the verdict.
    fn finish(&mut self, name: &str, mkey: &str, status: i32) -> Result<String> {
        let cfg = self.cfg;
        let file = |ext: &str| cfg.file(format!("{name}.{ext}"));
        let read = |ext: &str| std::fs::read(file(ext)).unwrap_or_default();
        self.each(&format!("run {name} qemu: "), &read("qemu"));
        self.kmsg_show(name);
        let log = text::console_log(&read("serial"));
        let dbg = text::debug_log(&read("debugcon"));
        for (ext, bytes) in [
            ("serial", None),
            ("debugcon", None),
            ("log", Some(&log)),
            ("dbg", Some(&dbg)),
        ] {
            let write = match bytes {
                Some(bytes) => std::fs::write(file(ext), bytes),
                None => std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(file(ext))
                    .map(drop),
            };
            write.or_else(stop(file(ext).display()))?;
        }
        for line in text::bounded(&log, 150, 450) {
            self.say([format!("run {name} console: ").as_bytes(), &line].concat());
        }
        self.say(format!(
            "run {name} debugcon {} lines; key lines, then the last {}",
            text::newlines(&dbg),
            self.cfg.debug_lines
        ));
        let lines: Vec<&[u8]> = text::lines(&dbg).collect();
        for line in lines.iter().filter(|l| text::debug_key_line(l)).take(80) {
            self.say([format!("run {name} debugcon key: ").as_bytes(), line].concat());
        }
        for line in &lines[lines.len().saturating_sub(self.cfg.debug_lines)..] {
            self.say([format!("run {name} debugcon: ").as_bytes(), line].concat());
        }
        let reached = logs::classify(
            &String::from_utf8_lossy(&log),
            &file("dbg"),
            &file("serial"),
        );
        let reached = serde_json::to_value(reached)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned));
        let reached = reached.unwrap_or("error".into());
        self.say(format!("run {name} exit {status} reached {reached}"));
        let files = RunFiles {
            name: name.to_owned(),
            mkey: (!mkey.is_empty()).then(|| mkey.to_owned()),
            log: self.cfg.text(format!("{name}.log")),
            dbg: self.cfg.text(format!("{name}.dbg")),
            serial: self.cfg.text(format!("{name}.serial")),
            qemu: self.cfg.text(format!("{name}.qemu")),
        };
        let line = serde_json::to_string(&files).expect("JSON") + "\n";
        std::fs::OpenOptions::new()
            .append(true)
            .open(self.cfg.file("runs.jsonl"))
            .and_then(|mut f| f.write_all(line.as_bytes()))
            .or_else(stop("runs.jsonl"))?;
        Ok(reached)
    }

    fn reached(&self, name: &str) -> &str {
        self.runs
            .iter()
            .find(|r| r.name == name)
            .map_or("", |r| &r.reached)
    }

    /// The whole check. Returns whether the verdict passes.
    fn run(&mut self) -> Result<bool> {
        self.begin()?;
        self.host_facts();
        self.probe_qemus();
        let words = |spec: &str| {
            spec.split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };

        // base is the release OVMF and kernel with the diagnostic initrd. kata-kernel is Kata's kernel as a control.
        self.boot("base", &[])?;
        self.boot("kata-kernel", &words("kernel=kata cmd=e"))?;
        // The release image on a scratch disk: genesis runs, and the check fetches the record.
        let scratch = self.cfg.text("scratch.img");
        host::truncate(Path::new(&scratch), 128 << 20).or_else(stop(&scratch))?;
        self.boot(
            "release-blank",
            &["image=release".into(), format!("disk={scratch}")],
        )?;
        // Only when base stops before the report, one layer changes per run to find where it stops.
        if self.reached("base") != "report" {
            self.boot("dbg-early", &words("kernel=earlycon cmd=e"))?;
            self.boot("kata-fw", &words("fw=kata kernel=earlycon cmd=e"))?;
            self.boot("kata-qemu", &words("qemu=kata kernel=earlycon cmd=e"))?;
        }

        // The items use P, the first run with a predicted measurement that reached the report. P boots
        // again as P-2, and as P-b with triton.diag=b added, which changes only the measurement.
        let p = CANDIDATES.iter().find_map(|name| {
            let run = self.runs.iter().find(|r| r.name == *name)?;
            (run.reached == "report" && !run.mkey.is_empty())
                .then(|| (run.name.clone(), run.spec.clone()))
        });
        match &p {
            Some((p, spec)) => {
                let shown = if spec.is_empty() { "defaults" } else { spec };
                self.say(format!("items use run {p} ({shown})"));
                self.boot(&format!("{p}-2"), &words(spec))?;
                self.boot(&format!("{p}-b"), &b_variant(spec))?;
            }
            None => self.say("items: no run with a predicted measurement reached the report"),
        }

        let pass = self.verdict(p.map(|p| p.0))?;
        // One line per run: the last layer reached (none, ovmf, kernel, init, report) and the exit code.
        for i in 0..self.runs.len() {
            let line = format!(
                "MATRIX {} {} {}",
                self.runs[i].name, self.runs[i].reached, self.runs[i].code
            );
            self.say(line);
        }
        self.say(if pass { "VERDICT PASS" } else { "VERDICT FAIL" });
        Ok(pass)
    }

    /// Decides every item from the run files and prints the result and information lines.
    fn verdict(&mut self, p: Option<String>) -> Result<bool> {
        let cfg = self.cfg;
        let runs =
            std::fs::read_to_string(self.cfg.file("runs.jsonl")).or_else(stop("runs.jsonl"))?;
        let input = VerdictInput {
            p,
            runs: runs
                .lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect(),
            matrix_measurements: cfg.matrix.join("measurements.json").display().to_string(),
            host: cfg.host.clone(),
            release: ReleaseFiles {
                run: "release-blank",
                image: cfg.release.display().to_string(),
                genesis: self.cfg.text("genesis.json"),
                leaf: self.cfg.text("leaf.der"),
                evidence: self.cfg.text("evidence.json"),
                nonce: self.cfg.text("nonce"),
                scratch: self.cfg.text("scratch.img"),
            },
        };
        let raw = serde_json::to_string_pretty(&input).expect("JSON") + "\n";
        std::fs::write(self.cfg.file("verdict-input.json"), &raw)
            .or_else(stop("verdict-input.json"))?;
        let lines =
            serde_json::from_str::<verdict::Input>(&raw).map(|input| verdict::decide(&input));
        let lines = lines.unwrap_or_default();
        let text: String = lines
            .iter()
            .map(|l| serde_json::to_string(l).expect("JSON") + "\n")
            .collect();
        std::fs::write(self.cfg.file("verdict.jsonl"), text).or_else(stop("verdict.jsonl"))?;
        let _ = std::fs::remove_file(self.cfg.file("scratch.img"));
        for line in &lines {
            match line {
                verdict::Line::Item {
                    item,
                    result,
                    detail,
                } => {
                    let text = format!("RESULT {item} {result} {detail}");
                    text.split('\n').for_each(|l| self.say(l));
                }
                verdict::Line::Info { info } => info.split('\n').for_each(|l| self.say(l)),
                verdict::Line::Verdict { .. } => {}
            }
        }
        let verdicts: Vec<_> = lines
            .iter()
            .filter(|l| matches!(l, verdict::Line::Verdict { .. }))
            .collect();
        Ok(matches!(
            verdicts.as_slice(),
            [verdict::Line::Verdict { verdict: "PASS" }]
        ))
    }
}

/// Runs the check and prints to `out`. Returns whether the verdict passes.
pub fn run(cfg: &Config, out: impl Write) -> Result<bool> {
    let mut check = Check {
        cfg,
        out,
        probes: BTreeMap::new(),
        kmsg_seq: 0,
        runs: Vec::new(),
        matrix_files: BTreeSet::new(),
    };
    let result = check.run();
    if let Err(Stop(_, message)) = &result {
        check.say(message);
    }
    result
}

#[cfg(test)]
mod tests;
