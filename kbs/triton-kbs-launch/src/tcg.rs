//! INSECURE TEST LAUNCHER, feature `insecure-tcg` only: boots the image under QEMU TCG with no
//! SEV-SNP and a given certificate table, for the VM image smoke. The release never enables it.

use std::path::PathBuf;

use triton_attest::{CertTable, Product, guestvceks};

use crate::args::{Usage, flags, role, take_repeated};
use crate::qemu::{self, Options, Role, cpu_model};
use crate::supervise::{self, GRACE, Idle};
use crate::{Result, app, err, log, shell_join};

const _: () = assert!(
    option_env!("TRITON_KBS_RELEASE").is_none(),
    "a release build must not enable insecure-tcg"
);

/// Printed at every test launch. The release image must not contain it.
pub const MARKER: &str = "INSECURE TEST LAUNCHER";

pub const USAGE: &str = "\
usage: triton-kbs-launch-test run --image DIR --certs FILE [--disk FILE] [--memory MIB]
                              [--host-port PORT] [--bind ADDR] [--handoff-port PORT]
                              [--qemu PATH]
                              [--guest-vceks FILE] [--series LABEL] [--adopt FILE]
                              [--receive] [--test-item NAME=FILE]...
--test-item passes FILE as the fw_cfg item opt/one.triton/test-NAME.
INSECURE TEST LAUNCHER: QEMU TCG with no SEV-SNP. Never for production.";

#[derive(Debug, Clone, PartialEq)]
pub struct TestRun {
    pub image: PathBuf,
    pub role: Role,
    pub certs: PathBuf,
    /// Test items: the name after `opt/one.triton/test-`, and the file.
    pub items: Vec<(String, PathBuf)>,
    pub opts: Options,
}

pub fn parse(args: &[String]) -> Result<TestRun, Usage> {
    let (cmd, rest) = args.split_first().ok_or(Usage::Help)?;
    if cmd != "run" {
        return Err(if cmd == "-h" || cmd == "--help" {
            Usage::Help
        } else {
            Usage::Bad(format!("unknown command {cmd}"))
        });
    }
    let (items, rest) = take_repeated(rest, "test-item")?;
    let items = items
        .iter()
        .map(|item| match item.split_once('=') {
            Some((name, file)) if name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') => {
                Ok((name.to_owned(), PathBuf::from(file)))
            }
            _ => Err(Usage::Bad(format!("--test-item {item}: want NAME=FILE"))),
        })
        .collect::<Result<_, _>>()?;
    let f = flags(
        &rest,
        &[
            ("image", true),
            ("disk", true),
            ("adopt", true),
            ("receive", false),
            ("certs", true),
            ("memory", true),
            ("host-port", true),
            ("handoff-port", true),
            ("bind", true),
            ("qemu", true),
            ("guest-vceks", true),
            ("series", true),
        ],
    )?;
    Ok(TestRun {
        image: f.required("image")?.into(),
        role: role(&f)?,
        certs: f.required("certs")?.into(),
        items,
        opts: Options {
            memory: f.number("memory", 512)?,
            host_port: f.number("host-port", 443)?,
            handoff_port: f.number("handoff-port", 444)?,
            bind: f.bind()?,
            qemu: f.get("qemu").unwrap_or("qemu-system-x86_64").into(),
            guest_vceks: f.get("guest-vceks").map(PathBuf::from),
            series: crate::args::series(&f)?,
        },
    })
}

/// Turns the measured SNP command into a TCG command: no KVM, no SEV-SNP object, no OVMF
/// (direct kernel boot) and the `max` vCPU model. Every other argument stays.
pub fn tcg_argv(snp: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(snp.len());
    let mut i = 0;
    while i < snp.len() {
        let arg = snp[i].as_str();
        let value = snp.get(i + 1).map(String::as_str).unwrap_or("");
        match arg {
            "-enable-kvm" => {
                out.extend(["-accel".into(), "tcg".into()]);
                i += 1;
                continue;
            }
            "-machine" => out.extend([arg.into(), "q35,memory-backend=ram0".into()]),
            "-cpu" => out.extend([arg.into(), "max".into()]),
            "-object" if value.starts_with("sev-snp-guest,") => {}
            "-bios" => {}
            _ => {
                out.push(arg.into());
                i += 1;
                continue;
            }
        }
        i += 2;
    }
    out
}

pub async fn run(t: TestRun) -> Result<u8> {
    log(format!(
        "{MARKER}: TCG, no SEV-SNP, certificate table {}",
        t.certs.display()
    ));
    app::check_role(&t.role)?;
    let launch = app::image(&t.image)?;
    let raw = std::fs::read(&t.certs).map_err(|e| err!("read {}: {e}", t.certs.display()))?;
    CertTable::parse(&raw).map_err(|e| err!("{}: {e}", t.certs.display()))?;
    if let Some(path) = &t.opts.guest_vceks {
        let raw = std::fs::read(path).map_err(|e| err!("read {}: {e}", path.display()))?;
        guestvceks::parse(&raw).map_err(|e| err!("{}: {e}", path.display()))?;
    }
    let product = Product::ALL
        .into_iter()
        .find(|p| launch.vcpu_types.iter().any(|t| t == cpu_model(*p)))
        .ok_or_else(|| err!("launch.json lists no known vCPU type"))?;
    let snp = qemu::argv(&launch, &t.image, product, &t.certs, &t.role, &t.opts)?;
    let mut argv = tcg_argv(&snp);
    for (name, file) in &t.items {
        let file = qemu::check_path("test item", file)?;
        argv.extend([
            "-fw_cfg".into(),
            format!("name=opt/one.triton/test-{name},file={file}"),
        ]);
    }
    log(format!("qemu {}", shell_join(&argv)));
    supervise::supervise::<Idle>(&argv, None, GRACE).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snp() -> Vec<String> {
        [
            "qemu",
            "-enable-kvm",
            "-nodefaults",
            "-machine",
            "q35,confidential-guest-support=sev0,memory-backend=ram0",
            "-cpu",
            "EPYC-Turin",
            "-object",
            "memory-backend-memfd,id=ram0",
            "-object",
            "sev-snp-guest,id=sev0,policy=0x30000",
            "-bios",
            "/i/OVMF.fd",
            "-kernel",
            "/i/bzImage",
            "-fw_cfg",
            "name=opt/one.triton/snp-certs,file=/c",
        ]
        .map(String::from)
        .to_vec()
    }

    #[test]
    fn tcg_mode_drops_only_kvm_snp_and_firmware() {
        let tcg = tcg_argv(&snp());
        let want: Vec<String> = [
            "qemu",
            "-accel",
            "tcg",
            "-nodefaults",
            "-machine",
            "q35,memory-backend=ram0",
            "-cpu",
            "max",
            "-object",
            "memory-backend-memfd,id=ram0",
            "-kernel",
            "/i/bzImage",
            "-fw_cfg",
            "name=opt/one.triton/snp-certs,file=/c",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(tcg, want);
    }

    #[test]
    fn the_test_launcher_needs_certs_and_finds_qemu_on_path() {
        let a = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
        let t = parse(&a("run --image /i --disk /d --certs /c")).unwrap();
        assert_eq!(t.opts.qemu, "qemu-system-x86_64");
        assert_eq!(t.opts.memory, 512);
        assert!(t.items.is_empty());
        let t = parse(&a(
            "run --image /i --receive --certs /c --test-item mode=/m --test-item=build=/b",
        ))
        .unwrap();
        assert_eq!(t.role, Role::Receive);
        let items = [("mode", "/m"), ("build", "/b")].map(|(n, f)| (n.to_owned(), f.into()));
        assert_eq!(t.items, items);
        assert!(matches!(
            parse(&a("run --image /i --receive --certs /c --test-item A=/m")),
            Err(Usage::Bad(_))
        ));
        assert!(matches!(
            parse(&a("run --image /i --disk /d")),
            Err(Usage::Bad(_))
        ));
    }
}
