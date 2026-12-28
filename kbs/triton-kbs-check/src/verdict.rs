//! The pass/fail decisions of the SNP hardware check. `snp-check` boots the runs and writes
//! their file paths as JSON; every decision is made here, from the files themselves.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use triton_kbs_keyd::boot::Origin;
use triton_kbs_keyd::config::{GUEST_NET, RELEASE};
use triton_kbs_keyd::lines;
use triton_kbs_keyd::seal::{Contents, Role};

use crate::logs::{self, Reached};
use crate::release;

/// The check items, in report order. The verdict passes only when every one passes.
pub const ITEMS: [&str; 7] = [
    "item1-measurement",
    "item1-release-boot",
    "item4-vcek-fw-cfg",
    "item5-genesis",
    "item6-evidence",
    "item2-report",
    "item3-derived-key",
];

/// The derived-key probes that the diagnostic init prints.
const KEY_IDS: [&str; 12] = [
    "seal",
    "seal-again",
    "default-root",
    "vlek",
    "vmrk",
    "chip-only",
    "policy-only",
    "measurement-only",
    "tcb-zero",
    "tcb-above",
    "mit-vector",
    "vmpl1",
];

/// One boot of the check.
#[derive(Debug, Clone, Deserialize)]
pub struct Run {
    pub name: String,
    /// The `firmware/kernel/cmdline` key into the matrix predictions, when the run has one.
    #[serde(default)]
    pub mkey: Option<String>,
    /// The console log without CRs and kernel timestamps.
    pub log: PathBuf,
    pub dbg: PathBuf,
    pub serial: PathBuf,
    /// The launcher and QEMU stderr.
    pub qemu: PathBuf,
}

/// The release run's files.
#[derive(Debug, Clone, Deserialize)]
pub struct Release {
    pub run: String,
    /// The release image folder.
    pub image: PathBuf,
    pub genesis: PathBuf,
    pub leaf: PathBuf,
    pub evidence: PathBuf,
    pub nonce: PathBuf,
    /// The scratch data disk that genesis formatted.
    pub scratch: PathBuf,
}

/// The input that `snp-check` writes.
#[derive(Debug, Clone, Deserialize)]
pub struct Input {
    /// The first diagnostic run with a predicted measurement that reached the report.
    #[serde(default)]
    pub p: Option<String>,
    pub runs: Vec<Run>,
    /// The matrix `measurements.json`: one MEASUREMENT per `firmware/kernel/cmdline`.
    pub matrix_measurements: PathBuf,
    pub release: Release,
    /// The DNS name the RA-TLS leaf must name.
    pub host: String,
}

/// One output line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Line {
    Item {
        item: &'static str,
        result: &'static str,
        detail: String,
    },
    Info {
        info: String,
    },
    Verdict {
        verdict: &'static str,
    },
}

struct Ctx<'a> {
    input: &'a Input,
    logs: BTreeMap<&'a str, String>,
    out: Vec<Line>,
}

impl<'a> Ctx<'a> {
    fn log(&self, run: &str) -> &str {
        self.logs.get(run).map_or("", String::as_str)
    }

    fn run(&self, name: &str) -> Option<&'a Run> {
        self.input.runs.iter().find(|r| r.name == name)
    }

    fn item(&mut self, item: &'static str, pass: bool, detail: String) {
        let result = if pass { "PASS" } else { "FAIL" };
        self.out.push(Line::Item {
            item,
            result,
            detail,
        });
    }

    fn info(&mut self, info: String) {
        self.out.push(Line::Info { info });
    }
}

fn sha256_file(path: &Path) -> Option<String> {
    std::fs::read(path)
        .ok()
        .map(|b| hex::encode(Sha256::digest(b)))
}

/// The prediction for a matrix key, or empty.
fn expected(matrix: &BTreeMap<String, String>, key: Option<&str>) -> String {
    key.and_then(|k| matrix.get(k)).cloned().unwrap_or_default()
}

/// Decides every item and the verdict.
pub fn decide(input: &Input) -> Vec<Line> {
    decide_with(input, release::verify)
}

/// Checks the files that the release run served: [`release::verify`] outside tests.
type Verify = fn(&release::Inputs<'_>) -> release::Outcome;

fn decide_with(input: &Input, verify: Verify) -> Vec<Line> {
    let mut cx = Ctx {
        input,
        logs: input
            .runs
            .iter()
            .map(|r| (r.name.as_str(), logs::text(&r.log)))
            .collect(),
        out: Vec::new(),
    };
    let matrix: BTreeMap<String, String> = std::fs::read(&input.matrix_measurements)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    // P must have a prediction and must have reached the report by this tool's own reading.
    let p = input.p.as_deref().and_then(|p| {
        let run = cx.run(p)?;
        let reached = logs::classify(cx.log(p), &run.dbg, &run.serial);
        (reached == Reached::Report && run.mkey.as_deref().is_some_and(|k| !k.is_empty()))
            .then_some(run)
    });
    match (input.p.as_deref(), p) {
        (Some(name), None) => cx.info(format!("run {name} has no prediction or no report")),
        (None, _) => cx.info("no run with a predicted measurement reached the report".into()),
        _ => {}
    }

    for r in &input.runs {
        let log = cx.log(&r.name);
        if logs::classify(log, &r.dbg, &r.serial) == Reached::Report {
            let m = logs::report_fields(log)
                .get("measurement")
                .cloned()
                .unwrap_or_default();
            let e = expected(&matrix, r.mkey.as_deref());
            cx.info(format!("measurement {} {m} expected {e}", r.name));
        }
    }

    item1_measurement(&mut cx, p, &matrix);
    release_items(&mut cx, verify);
    item2_report(&mut cx, p);
    item3_derived_key(&mut cx, p);

    let all = ITEMS.iter().all(|want| {
        cx.out
            .iter()
            .any(|l| matches!(l, Line::Item { item, result: "PASS", .. } if item == want))
    });
    let failed = cx
        .out
        .iter()
        .any(|l| matches!(l, Line::Item { result: "FAIL", .. }));
    cx.out.push(Line::Verdict {
        verdict: if all && !failed { "PASS" } else { "FAIL" },
    });
    cx.out
}

fn item1_measurement(cx: &mut Ctx<'_>, p: Option<&Run>, matrix: &BTreeMap<String, String>) {
    let Some(p) = p else {
        return cx.item(
            "item1-measurement",
            false,
            "no run reached the report".into(),
        );
    };
    let (n2, nb) = (format!("{}-2", p.name), format!("{}-b", p.name));
    let m = |run: &str| {
        logs::report_fields(cx.log(run))
            .get("measurement")
            .cloned()
            .unwrap_or_default()
    };
    let (m_1, m_2, m_b) = (m(&p.name), m(&n2), m(&nb));
    let e_a = expected(matrix, p.mkey.as_deref());
    let e_b = expected(matrix, cx.run(&nb).and_then(|r| r.mkey.as_deref()));
    cx.info(format!(
        "measurement item1 {} {m_1} {n2} {m_2} expected {e_a}; {nb} {m_b} expected {e_b}",
        p.name
    ));
    let pass = logs::is_hex(&m_1, 96)
        && m_1 == e_a
        && m_2 == e_a
        && logs::is_hex(&e_b, 96)
        && m_b == e_b
        && e_a != e_b;
    let detail = if pass {
        format!("{}: two boots and {nb} match the prediction", p.name)
    } else {
        format!("{}: see the measurement lines", p.name)
    };
    cx.item("item1-measurement", pass, detail);
}

fn release_items(cx: &mut Ctx<'_>, verify: Verify) {
    let rel = &cx.input.release;
    let run = cx.run(&rel.run);
    let console = cx.log(&rel.run).to_owned();
    let launcher = run.map(|r| logs::text(&r.qemu)).unwrap_or_default();

    // item1-release-boot: the launcher verified this release image, and the init configured its network.
    let sums = sha256_file(&rel.image.join("SHA256SUMS")).unwrap_or_default();
    let verified = format!(
        "triton-kbs-launch: image {} matches SHA256SUMS {sums}",
        rel.image.display()
    );
    let pass = run.is_some()
        && logs::is_hex(&sums, 64)
        && logs::has_line(&launcher, &verified)
        && logs::has_line(&console, &lines::network(&GUEST_NET));
    cx.item(
        "item1-release-boot",
        pass,
        if pass {
            "the launcher verified the release image, which booted under SNP and configured its network".into()
        } else {
            "the release image did not boot through the launcher".into()
        },
    );

    // item4-vcek-fw-cfg: the launcher's verified table reached fw_cfg, and the init verified the VCEK in it.
    let from = logs::line_with(
        &launcher,
        "triton-kbs-launch: certificates from AMD KDS into ",
    )
    .or_else(|| logs::line_with(&launcher, "triton-kbs-launch: certificates from the cache "));
    let vcek = logs::line_with(&console, "triton-kbs-keyd: VCEK from fw_cfg: ").filter(|l| {
        let w: Vec<_> = l.split(' ').collect();
        w.len() >= 9
            && w[4].bytes().all(|b| b.is_ascii_alphabetic())
            && w[5] == "chip"
            && logs::is_hex(w[6], w[6].len())
            && !w[6].is_empty()
            && w[7] == "tcb"
    });
    let pass = from.is_some() && vcek.is_some();
    let detail = match vcek {
        Some(l) if pass => {
            l.trim_start_matches("triton-kbs-keyd: ")
                .chars()
                .take(48)
                .collect::<String>()
                + "..."
        }
        _ => logs::line_with(&console, "triton-kbs-keyd: VCEK")
            .or_else(|| logs::line_with(&console, "triton-kbs-keyd: fatal"))
            .unwrap_or("no VCEK line")
            .to_owned(),
    };
    cx.item("item4-vcek-fw-cfg", pass, detail);

    // item5-genesis and item6-evidence: the served doc, leaf and evidence verify.
    let nonce = std::fs::read_to_string(&rel.nonce).unwrap_or_default();
    let measurements = rel.image.join("measurements.json");
    let v = verify(&release::Inputs {
        measurements: &measurements,
        genesis: &rel.genesis,
        leaf: &rel.leaf,
        evidence: &rel.evidence,
        nonce: &nonce,
        host: &cx.input.host,
    });
    for l in &v.lines {
        cx.info(format!("verify: {l}"));
    }
    if let Some(e) = &v.error {
        cx.info(format!("verify: FAIL {e}"));
    }
    let logged = logs::line_with(&console, "triton-kbs-keyd: genesis ")
        .map(|l| l.trim_start_matches("triton-kbs-keyd: genesis ").to_owned())
        .filter(|h| logs::is_hex(h, 128))
        .unwrap_or_default();
    let served = v.genesis.clone().unwrap_or_default();
    let mut header = [0u8; 8];
    let formatted = std::fs::File::open(&rel.scratch)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut header))
        .is_ok()
        && &header == b"TKBSDISK";
    // The line shows the role and the origin alone, so any key gives the same line.
    let holding = Contents {
        disk: [0; 32].into(),
        role: Role::Holding([0; 32].into()),
    };
    let opened = lines::opened(RELEASE, &holding, Origin::Genesis);
    let pass = logs::has_line(&console, lines::GENESIS)
        && logs::has_line(&console, &opened)
        && formatted
        && logs::is_hex(&served, 128)
        && served == logged
        && v.leaf;
    let detail = if pass {
        format!("genesis on the scratch disk; {served} verified with the live leaf")
    } else {
        format!("served '{served}' logged '{logged}'")
    };
    cx.item("item5-genesis", pass, detail);
    let detail = match (&v.error, v.lines.last()) {
        (None, Some(l)) if v.evidence => l.clone(),
        (Some(e), _) => e.clone(),
        _ => "no evidence answer".into(),
    };
    cx.item("item6-evidence", v.evidence && v.error.is_none(), detail);
}

fn item2_report(cx: &mut Ctx<'_>, p: Option<&Run>) {
    let Some(p) = p else {
        return cx.item("item2-report", false, "no run reached the report".into());
    };
    let log = cx.log(&p.name).to_owned();
    let f = logs::report_fields(&log);
    let get = |k: &str| f.get(k).map_or("", String::as_str);
    let (policy, vmpl, host_data) = (get("policy"), get("vmpl"), get("host_data"));
    let pass = log.contains("triton-kbs-diag: report parse ok")
        && get("report_data_matches") == "true"
        && policy == "0x30000"
        && vmpl == "0"
        && host_data == "0".repeat(64);
    let detail = if pass {
        format!("{}: policy {policy} vmpl {vmpl} host_data zero", p.name)
    } else {
        format!(
            "{}: policy '{policy}' vmpl '{vmpl}' host_data '{host_data}'",
            p.name
        )
    };
    cx.item("item2-report", pass, detail);
    if let Some(l) = logs::line_with(&log, "triton-kbs-diag: vcek ") {
        cx.info(format!(
            "vcek {} (informational)",
            &l["triton-kbs-diag: vcek ".len()..]
        ));
    }
}

fn item3_derived_key(cx: &mut Ctx<'_>, p: Option<&Run>) {
    let Some(p) = p else {
        return cx.item(
            "item3-derived-key",
            false,
            "no run reached the report".into(),
        );
    };
    let (n2, nb) = (format!("{}-2", p.name), format!("{}-b", p.name));
    for id in KEY_IDS {
        let line = format!(
            "key {id} {} {} {n2} {} {nb} {}",
            p.name,
            logs::key(cx.log(&p.name), id),
            logs::key(cx.log(&n2), id),
            logs::key(cx.log(&nb), id)
        );
        cx.info(line);
    }
    let s_1 = logs::key(cx.log(&p.name), "seal");
    let s_1b = logs::key(cx.log(&p.name), "seal-again");
    let s_2 = logs::key(cx.log(&n2), "seal");
    let s_b = logs::key(cx.log(&nb), "seal");
    let pass =
        s_1.starts_with("fp=") && s_1 == s_1b && s_1 == s_2 && s_b.starts_with("fp=") && s_b != s_1;
    let detail = if pass {
        format!("{}: same across two boots, different for {nb}", p.name)
    } else {
        format!(
            "{} '{s_1}' again '{s_1b}' {n2} '{s_2}' {nb} '{s_b}'",
            p.name
        )
    };
    cx.item("item3-derived-key", pass, detail);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Self {
            let d =
                std::env::temp_dir().join(format!("triton-kbs-check-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            Self(d)
        }
        fn file(&self, name: &str, body: &str) -> PathBuf {
            let p = self.0.join(name);
            fs::write(&p, body).unwrap();
            p
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const FP1: &str = "0123456789abcdef0123456789abcdef";
    const FP2: &str = "fedcba9876543210fedcba9876543210";

    fn diag(measurement: &str, seal: &str) -> String {
        format!(
            "Run /sbin/tini as init process\n\
             triton-kbs-diag: report version=5 policy=0x30000 vmpl=0\n\
             triton-kbs-diag: report measurement={measurement}\n\
             triton-kbs-diag: report host_data={}\n\
             triton-kbs-diag: report report_data_matches=true\n\
             triton-kbs-diag: report parse ok\n\
             triton-kbs-diag: key seal root=0x1 fp={seal}\n\
             triton-kbs-diag: key seal-again root=0x1 fp={seal}\n",
            "0".repeat(64)
        )
    }

    fn run(d: &Dir, name: &str, mkey: Option<&str>, log: &str) -> Run {
        Run {
            name: name.into(),
            mkey: mkey.map(String::from),
            log: d.file(&format!("{name}.log"), log),
            dbg: d.0.join(format!("{name}.dbg")),
            serial: d.0.join(format!("{name}.serial")),
            qemu: d.file(&format!("{name}.qemu"), ""),
        }
    }

    fn input(d: &Dir, runs: Vec<Run>, p: Option<&str>) -> Input {
        Input {
            p: p.map(String::from),
            runs,
            matrix_measurements: d.file(
                "matrix.json",
                &format!(r#"{{"ours/ours/a": "{A}", "ours/ours/b": "{B}"}}"#),
            ),
            release: Release {
                run: "release-blank".into(),
                image: d.0.join("release"),
                genesis: d.0.join("genesis.json"),
                leaf: d.0.join("leaf.der"),
                evidence: d.0.join("evidence.json"),
                nonce: d.0.join("nonce"),
                scratch: d.0.join("scratch.img"),
            },
            host: "kbs.example".into(),
        }
    }

    fn result(lines: &[Line], want: &str) -> &'static str {
        lines
            .iter()
            .find_map(|l| match l {
                Line::Item { item, result, .. } if *item == want => Some(*result),
                _ => None,
            })
            .unwrap_or("missing")
    }

    fn verdict(lines: &[Line]) -> &'static str {
        match lines.last() {
            Some(Line::Verdict { verdict }) => verdict,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_diagnostic_items_pass_on_good_logs() {
        let d = Dir::new("good");
        let runs = vec![
            run(&d, "base", Some("ours/ours/a"), &diag(A, FP1)),
            run(&d, "base-2", Some("ours/ours/a"), &diag(A, FP1)),
            run(&d, "base-b", Some("ours/ours/b"), &diag(B, FP2)),
        ];
        let lines = decide(&input(&d, runs, Some("base")));
        for item in ["item1-measurement", "item2-report", "item3-derived-key"] {
            assert_eq!(result(&lines, item), "PASS", "{item}: {lines:?}");
        }
        // The release run is missing, so its items and the verdict fail.
        for item in [
            "item1-release-boot",
            "item4-vcek-fw-cfg",
            "item5-genesis",
            "item6-evidence",
        ] {
            assert_eq!(result(&lines, item), "FAIL", "{item}");
        }
        assert_eq!(verdict(&lines), "FAIL");
    }

    #[test]
    fn nothing_passes_without_runs() {
        let d = Dir::new("empty");
        let lines = decide(&input(&d, vec![], None));
        for item in ITEMS {
            assert_eq!(result(&lines, item), "FAIL", "{item}");
        }
        assert_eq!(verdict(&lines), "FAIL");
        assert_eq!(
            lines
                .iter()
                .filter(|l| matches!(l, Line::Item { .. }))
                .count(),
            ITEMS.len()
        );
    }

    #[test]
    fn a_p_without_a_report_or_prediction_fails() {
        let d = Dir::new("nop");
        let runs = vec![
            run(
                &d,
                "base",
                Some("ours/ours/a"),
                "Run /sbin/tini as init process\n",
            ),
            run(&d, "base-2", Some("ours/ours/a"), &diag(A, FP1)),
            run(&d, "base-b", Some("ours/ours/b"), &diag(B, FP2)),
        ];
        let lines = decide(&input(&d, runs, Some("base")));
        assert_eq!(result(&lines, "item1-measurement"), "FAIL");
        let runs = vec![
            run(&d, "base", None, &diag(A, FP1)),
            run(&d, "base-2", None, &diag(A, FP1)),
            run(&d, "base-b", None, &diag(B, FP2)),
        ];
        let lines = decide(&input(&d, runs, Some("base")));
        assert_eq!(result(&lines, "item2-report"), "FAIL");
    }

    #[test]
    fn mismatches_fail() {
        let d = Dir::new("mismatch");
        // The b image gives the same measurement and key: not a measured change.
        let runs = vec![
            run(&d, "base", Some("ours/ours/a"), &diag(A, FP1)),
            run(&d, "base-2", Some("ours/ours/a"), &diag(A, FP1)),
            run(&d, "base-b", Some("ours/ours/a"), &diag(A, FP1)),
        ];
        let lines = decide(&input(&d, runs, Some("base")));
        assert_eq!(result(&lines, "item1-measurement"), "FAIL");
        assert_eq!(result(&lines, "item3-derived-key"), "FAIL");
        // A wrong policy fails the report item.
        let bad = diag(A, FP1).replace("policy=0x30000", "policy=0x30001");
        let runs = vec![
            run(&d, "base", Some("ours/ours/a"), &bad),
            run(&d, "base-2", Some("ours/ours/a"), &diag(A, FP1)),
            run(&d, "base-b", Some("ours/ours/b"), &diag(B, FP2)),
        ];
        let lines = decide(&input(&d, runs, Some("base")));
        assert_eq!(result(&lines, "item2-report"), "FAIL");
    }

    /// The console holds what the init of this tree prints, and the files come from its issuer.
    #[test]
    fn a_good_release_run_passes_its_items() {
        use triton_attest::{GenesisDoc, Product, testing};
        use triton_kbs_keyd::endorse::Source;

        let d = Dir::new("release-good");
        let image = d.0.join("release");
        fs::create_dir_all(&image).unwrap();
        fs::write(image.join("SHA256SUMS"), "x").unwrap();
        let sums = sha256_file(&image.join("SHA256SUMS")).unwrap();
        let svn = testing::TCB.microcode;
        let files = release::tests::files(&d.0, svn, svn);
        fs::copy(&files.measurements, image.join("measurements.json")).unwrap();
        d.file("scratch.img", "TKBSDISK and the rest");
        let doc = GenesisDoc::from_canonical_json(&fs::read(&files.genesis).unwrap()).unwrap();
        let console = |role: Role, origin: Origin| {
            let contents = Contents {
                disk: [1; 32].into(),
                role,
            };
            [
                lines::network(&GUEST_NET),
                lines::vcek(Source::FwCfg, Product::Genoa, &[7; 64], &testing::TCB),
                lines::GENESIS.into(),
                lines::opened(RELEASE, &contents, origin),
                lines::genesis(&doc.hash().unwrap()),
            ]
            .join("\n")
        };
        let decide = |console: &str| {
            let mut r = run(&d, "release-blank", None, console);
            let launcher = format!(
                "triton-kbs-launch: image {} matches SHA256SUMS {sums}\ntriton-kbs-launch: certificates from the cache /c\n",
                image.display()
            );
            r.qemu = d.file("release-blank.qemu", &launcher);
            let mut input = input(&d, vec![r], None);
            input.host = files.host.clone();
            decide_with(&input, release::tests::verify_test)
        };
        let lines = decide(&console(Role::Holding([2; 32].into()), Origin::Genesis));
        for item in [
            "item1-release-boot",
            "item4-vcek-fw-cfg",
            "item5-genesis",
            "item6-evidence",
        ] {
            assert_eq!(result(&lines, item), "PASS", "{item}: {lines:?}");
        }
        // A disk that held an identity before, or that gave it away, ran no genesis.
        let unsealed = Origin::Unsealed { resealed: false };
        for (role, origin) in [
            (Role::Holding([2; 32].into()), unsealed),
            (Role::Granted([2; 32].into()), Origin::Genesis),
        ] {
            assert_eq!(
                result(&decide(&console(role, origin)), "item5-genesis"),
                "FAIL"
            );
        }
    }

    #[test]
    fn the_release_boot_needs_the_exact_image_line() {
        let d = Dir::new("release");
        let image = d.0.join("release");
        fs::create_dir_all(&image).unwrap();
        fs::write(image.join("SHA256SUMS"), "x").unwrap();
        let sums = sha256_file(&image.join("SHA256SUMS")).unwrap();
        let console = "triton-kbs-keyd: network eth0 10.0.2.15/24 via 10.0.2.2\n\
                       triton-kbs-keyd: VCEK from fw_cfg: Turin chip 0102030405060708 tcb bl=1 tee=0 snp=3 ucode=4 fmc=1\n";
        let mut r = run(&d, "release-blank", None, console);
        let good = format!(
            "triton-kbs-launch: image {} matches SHA256SUMS {sums}\ntriton-kbs-launch: certificates from AMD KDS into /c\n",
            image.display()
        );
        r.qemu = d.file("release-blank.qemu", &good);
        let lines = decide(&input(&d, vec![r.clone()], None));
        assert_eq!(result(&lines, "item1-release-boot"), "PASS");
        assert_eq!(result(&lines, "item4-vcek-fw-cfg"), "PASS");
        // Another image folder's line does not count.
        r.qemu = d.file(
            "release-blank.qemu",
            &good.replace(&*image.to_string_lossy(), "/other"),
        );
        let lines = decide(&input(&d, vec![r], None));
        assert_eq!(result(&lines, "item1-release-boot"), "FAIL");
        assert_eq!(result(&lines, "item5-genesis"), "FAIL");
        assert_eq!(verdict(&lines), "FAIL");
    }
}
