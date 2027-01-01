//! INSECURE TEST LAUNCHER, feature `insecure-tcg` only: boots the image under QEMU TCG with no
//! SEV-SNP and a given certificate table, for the handoff test. The release never enables it.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use triton_attest::{CertTable, guestvceks};

use crate::args::{Usage, from_clap, parse_bind, resolve_role, resolve_series};
use crate::qemu::{self, Options, Role};
use crate::supervise::{self, GRACE, Idle};
use crate::{Result, app, err, log, shell_join};

const _: () = assert!(
    option_env!("TRITON_KBS_RELEASE").is_none(),
    "a release build must not enable insecure-tcg"
);

/// Printed at every test launch. The release image must not contain it.
pub const MARKER: &str = "INSECURE TEST LAUNCHER";

#[derive(Debug, Clone, PartialEq)]
pub struct TestRun {
    pub image: PathBuf,
    pub role: Role,
    pub certs: PathBuf,
    /// Test items: the name after `opt/one.triton/test-`, and the file.
    pub items: Vec<(String, PathBuf)>,
    pub opts: Options,
}

#[derive(Parser)]
#[command(
    name = "triton-kbs-launch-test",
    about = "INSECURE TEST LAUNCHER: QEMU TCG with no SEV-SNP. Never for production.",
    arg_required_else_help = true
)]
struct TcgCli {
    #[command(subcommand)]
    cmd: TcgCmd,
}

#[derive(Subcommand)]
enum TcgCmd {
    Run(Box<TcgRunArgs>),
}

#[derive(Args)]
struct TcgRunArgs {
    #[arg(long)]
    image: PathBuf,
    #[arg(long)]
    certs: PathBuf,
    #[arg(long)]
    disk: Option<PathBuf>,
    #[arg(long)]
    receive: bool,
    #[arg(long, default_value_t = 512)]
    memory: u32,
    #[arg(long, default_value_t = 443)]
    host_port: u16,
    #[arg(long, default_value_t = 444)]
    handoff_port: u16,
    #[arg(long)]
    bind: Option<String>,
    #[arg(long, default_value = "qemu-system-x86_64")]
    qemu: String,
    #[arg(long)]
    guest_vceks: Option<PathBuf>,
    #[arg(long)]
    series: Option<String>,
    /// Passes FILE as the fw_cfg item opt/one.triton/test-NAME (NAME=FILE).
    #[arg(long = "test-item")]
    test_item: Vec<String>,
}

pub fn parse(args: &[String]) -> Result<TestRun, Usage> {
    let cli: TcgCli = from_clap("triton-kbs-launch-test", args)?;
    let TcgCmd::Run(r) = cli.cmd;
    let items = r
        .test_item
        .iter()
        .map(|item| match item.split_once('=') {
            Some((name, file)) if name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') => {
                Ok((name.to_owned(), PathBuf::from(file)))
            }
            _ => Err(Usage::Bad(format!("--test-item {item}: want NAME=FILE"))),
        })
        .collect::<Result<_, _>>()?;
    let disk_env = std::env::var_os("TRITON_KBS_DISK").map(PathBuf::from);
    let series_env = std::env::var("TRITON_KBS_SERIES").ok();
    Ok(TestRun {
        image: r.image,
        role: resolve_role(r.disk, disk_env, r.receive)?,
        certs: r.certs,
        items,
        opts: Options {
            memory: r.memory,
            host_port: r.host_port,
            handoff_port: r.handoff_port,
            bind: parse_bind(r.bind.as_deref())?,
            qemu: r.qemu,
            guest_vceks: r.guest_vceks,
            series: resolve_series(r.series.as_deref(), series_env)?,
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
    let launch = app::image(&t.image)?;
    let raw = std::fs::read(&t.certs).map_err(|e| err!("read {}: {e}", t.certs.display()))?;
    CertTable::parse(&raw).map_err(|e| err!("{}: {e}", t.certs.display()))?;
    if let Some(path) = &t.opts.guest_vceks {
        let raw = std::fs::read(path).map_err(|e| err!("read {}: {e}", path.display()))?;
        guestvceks::parse(&raw).map_err(|e| err!("{}: {e}", path.display()))?;
    }
    let snp = qemu::argv(&launch, &t.image, &t.certs, &t.role, &t.opts)?;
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
            "EPYC-v4",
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
            "run --image /i --disk /d --receive --certs /c --test-item mode=/m --test-item=build=/b",
        ))
        .unwrap();
        assert!(t.role.receive);
        let items = [("mode", "/m"), ("build", "/b")].map(|(n, f)| (n.to_owned(), f.into()));
        assert_eq!(t.items, items);
        assert!(matches!(
            parse(&a("run --image /i --disk /d --certs /c --test-item A=/m")),
            Err(Usage::Bad(_))
        ));
        assert!(matches!(
            parse(&a("run --image /i --disk /d")),
            Err(Usage::Bad(_))
        ));
    }
}
