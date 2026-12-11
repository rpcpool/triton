//! INSECURE TEST LAUNCHER, feature `insecure-tcg` only: boots the image under QEMU TCG with no
//! SEV-SNP and a given certificate table, for the VM image smoke. The release never enables it.

use std::path::PathBuf;

use triton_attest::{CertTable, Product, guestvceks};

use crate::args::{Usage, disk, flags};
use crate::qemu::{self, Options, cpu_model};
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
                              [--host-port PORT] [--bind ADDR] [--qemu PATH]
                              [--guest-vceks FILE] [--series LABEL]
INSECURE TEST LAUNCHER: QEMU TCG with no SEV-SNP. Never for production.";

#[derive(Debug, Clone, PartialEq)]
pub struct TestRun {
    pub image: PathBuf,
    pub disk: Option<PathBuf>,
    pub certs: PathBuf,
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
    let f = flags(
        rest,
        &[
            ("image", true),
            ("disk", true),
            ("certs", true),
            ("memory", true),
            ("host-port", true),
            ("bind", true),
            ("qemu", true),
            ("guest-vceks", true),
            ("series", true),
        ],
    )?;
    Ok(TestRun {
        image: f.required("image")?.into(),
        disk: disk(&f),
        certs: f.required("certs")?.into(),
        opts: Options {
            memory: f.number("memory", 512)?,
            host_port: f.number("host-port", 443)?,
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
    let disk = t
        .disk
        .clone()
        .ok_or_else(|| err!("no data disk: pass --disk or set TRITON_KBS_DISK"))?;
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
    let snp = qemu::argv(&launch, &t.image, product, &t.certs, &disk, &t.opts)?;
    let argv = tcg_argv(&snp);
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
        assert!(matches!(
            parse(&a("run --image /i --disk /d")),
            Err(Usage::Bad(_))
        ));
    }
}
