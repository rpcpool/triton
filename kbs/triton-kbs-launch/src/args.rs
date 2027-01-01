//! Command-line parsing for the launcher.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand};
use triton_attest::{Product, Tcb};

use crate::cache::Want;
use crate::platform::{parse_product, tcb_prefix};
use crate::qemu::Role;

pub const DEFAULT_CACHE: &str = "/var/cache/triton-kbs-launch";
/// Guest chips when no `--guest-chip` is given, separated by commas or white space.
pub const GUEST_CHIPS_ENV: &str = "TRITON_KBS_GUEST_CHIPS";

const EXIT_HELP: &str = "\
Exit codes: 0 clean guest power-off, 1 launcher error, 2 usage, 70 guest failure,
75 REPORTED_TCB changed (the new VCEK is cached), 128+N stopped by signal N,
other values are QEMU's exit code.";

/// A usage problem, or a request for help.
#[derive(Debug, PartialEq, Eq)]
pub enum Usage {
    Help(String),
    Bad(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Common {
    pub cache: PathBuf,
    pub device: PathBuf,
    pub product: Option<Product>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Run {
    pub common: Common,
    pub image: PathBuf,
    pub role: Role,
    pub series: Option<String>,
    pub memory: u32,
    pub host_port: u16,
    pub handoff_port: u16,
    pub bind: Option<Ipv4Addr>,
    pub cpus: Option<BTreeSet<usize>>,
    pub qemu: String,
    pub tcb_interval: Duration,
    pub dry_run: bool,
    pub guest_chips: Vec<Want>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    Blob {
        vcek: PathBuf,
        ask: PathBuf,
        ark: PathBuf,
        output: PathBuf,
    },
    Certs(Common),
    Run(Run),
}

#[derive(Parser)]
#[command(
    name = "triton-kbs-launch",
    about = "Runs the Triton confidential KBS VM under SEV-SNP",
    after_help = EXIT_HELP,
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    cmd: CliCmd,
}

#[derive(Subcommand)]
enum CliCmd {
    /// Run the confidential KBS VM under SEV-SNP.
    Run(Box<RunArgs>),
    /// Print the path of the verified certificate table for this chip and TCB.
    Certs(CommonArgs),
    /// Write a certificate table from DER or PEM files.
    Blob {
        #[arg(long)]
        vcek: PathBuf,
        #[arg(long)]
        ask: PathBuf,
        #[arg(long)]
        ark: PathBuf,
        #[arg(short = 'o', long)]
        output: PathBuf,
    },
}

#[derive(Args)]
struct CommonArgs {
    /// The certificate cache; default $TRITON_KBS_CACHE or /var/cache/triton-kbs-launch.
    #[arg(long)]
    cache: Option<PathBuf>,
    /// The SEV platform device.
    #[arg(long, default_value = "/dev/sev")]
    device: PathBuf,
    /// Milan, Genoa or Turin; default from CPUID.
    #[arg(long)]
    product: Option<String>,
}

#[derive(Args)]
struct RunArgs {
    #[command(flatten)]
    common: CommonArgs,
    /// The kbs-image folder; every file must match its SHA256SUMS.
    #[arg(long)]
    image: PathBuf,
    /// The raw data disk; default $TRITON_KBS_DISK.
    #[arg(long)]
    disk: Option<PathBuf>,
    /// Format a blank disk for a handoff in place of genesis.
    #[arg(long)]
    receive: bool,
    /// The series label, such as a; default $TRITON_KBS_SERIES.
    #[arg(long)]
    series: Option<String>,
    /// Guest memory in MiB.
    #[arg(long, default_value_t = 4096)]
    memory: u32,
    /// The host port forwarded to the public listener.
    #[arg(long, default_value_t = 443)]
    host_port: u16,
    /// The port on 127.0.0.1 forwarded to the handoff listener.
    #[arg(long, default_value_t = 444)]
    handoff_port: u16,
    /// The IPv4 address for --host-port; default all.
    #[arg(long)]
    bind: Option<String>,
    /// The host CPUs for the launcher and QEMU, such as 4-7,12; default all.
    #[arg(long)]
    cpus: Option<String>,
    /// QEMU binary path.
    #[arg(long, default_value = "qemu-system-x86_64")]
    qemu: String,
    /// Seconds between REPORTED_TCB checks.
    #[arg(long, default_value_t = 300.0)]
    tcb_interval: f64,
    /// Print the QEMU command and exit.
    #[arg(long)]
    dry_run: bool,
    /// A chip that guests attest from (PRODUCT:HWID:TCB); repeatable.
    #[arg(long = "guest-chip")]
    guest_chip: Vec<String>,
}

pub fn from_clap<T: Parser>(bin: &str, args: &[String]) -> Result<T, Usage> {
    let argv = std::iter::once(bin).chain(args.iter().map(String::as_str));
    T::try_parse_from(argv).map_err(|e| match e.kind() {
        ErrorKind::DisplayHelp | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            Usage::Help(e.to_string())
        }
        _ => Usage::Bad(e.to_string()),
    })
}

pub fn parse_bind(value: Option<&str>) -> Result<Option<Ipv4Addr>, Usage> {
    match value {
        None | Some("") => Ok(None),
        Some(v) => v
            .parse()
            .map(Some)
            .map_err(|_| Usage::Bad(format!("--bind {v}: not an IPv4 address"))),
    }
}

/// The data disk, `--disk` or else `$TRITON_KBS_DISK`, and whether a blank one receives.
pub fn resolve_role(
    disk: Option<PathBuf>,
    env: Option<PathBuf>,
    receive: bool,
) -> Result<Role, Usage> {
    if let Some(p) = &disk
        && p.as_os_str().is_empty()
    {
        return Err(Usage::Bad("--disk must not be empty".into()));
    }
    let disk = disk
        .or(env)
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| Usage::Bad("no data disk: pass --disk or set TRITON_KBS_DISK".into()))?;
    Ok(Role { disk, receive })
}

/// The series label: `--series`, else `$TRITON_KBS_SERIES`. A malformed label is a usage error.
pub fn resolve_series(flag: Option<&str>, env: Option<String>) -> Result<Option<String>, Usage> {
    let Some(label) = flag.map(str::to_owned).or(env.filter(|l| !l.is_empty())) else {
        return Ok(None);
    };
    triton_attest::series::check_label(&label).map_err(|e| Usage::Bad(format!("--series: {e}")))?;
    Ok(Some(label))
}

fn resolve_common(c: CommonArgs) -> Result<Common, Usage> {
    let product = c
        .product
        .as_deref()
        .map(|p| parse_product(p).map_err(|e| Usage::Bad(e.0)))
        .transpose()?;
    Ok(Common {
        cache: c
            .cache
            .or_else(|| std::env::var_os("TRITON_KBS_CACHE").map(PathBuf::from))
            .unwrap_or_else(|| DEFAULT_CACHE.into()),
        device: c.device,
        product,
    })
}

/// Parses a TCB folder name such as `bl10_tee00_snp30_ucode88`, with `_fmcNN` on Turin only.
pub fn parse_tcb_name(name: &str, product: Product) -> Result<Tcb, Usage> {
    let bad = || {
        Usage::Bad(format!(
            "TCB {name:?}: expected blNN_teeNN_snpNN_ucodeNN for {product}"
        ))
    };
    let mut parts = name.split('_');
    let mut field = |prefix: &str| -> Result<u8, Usage> {
        parts
            .next()
            .and_then(|p| p.strip_prefix(prefix))
            .filter(|v| v.len() >= 2 && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse().ok())
            .ok_or_else(bad)
    };
    let mut tcb = Tcb {
        bootloader: field("bl")?,
        tee: field("tee")?,
        snp: field("snp")?,
        microcode: field("ucode")?,
        fmc: None,
    };
    if product.has_fmc() {
        tcb.fmc = Some(field("fmc")?);
    }
    // Only the canonical name that Trustee's offline store uses.
    if tcb_prefix(&tcb) != name {
        return Err(bad());
    }
    Ok(tcb)
}

/// Parses `<product>:<hwid-hex>:<tcb>`.
pub fn parse_guest_chip(spec: &str) -> Result<Want, Usage> {
    let bad = |why: &str| Usage::Bad(format!("--guest-chip {spec}: {why}"));
    let [product, hw_id, tcb] = spec.split(':').collect::<Vec<_>>()[..] else {
        return Err(bad("expected PRODUCT:HWID:TCB"));
    };
    let product = parse_product(product).map_err(|e| bad(&e.0))?;
    let hw_len = if product == Product::Turin { 8 } else { 64 };
    let hw_id = hex::decode(hw_id)
        .ok()
        .filter(|h| h.len() == hw_len && h.iter().any(|&b| b != 0))
        .filter(|_| hw_id.bytes().all(|b| !b.is_ascii_uppercase()))
        .ok_or_else(|| {
            bad(&format!(
                "the {product} hwID is {} lowercase hex digits, not all zero",
                2 * hw_len
            ))
        })?;
    Ok(Want {
        product,
        hw_id,
        tcb: parse_tcb_name(tcb, product)?,
    })
}

/// The guest chips from the `--guest-chip` values, else from the environment value.
pub fn guest_chips(flags: &[String], env: Option<&str>) -> Result<Vec<Want>, Usage> {
    let specs: Vec<&str> = if flags.is_empty() {
        env.unwrap_or_default()
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        flags.iter().map(String::as_str).collect()
    };
    if specs.len() > triton_attest::guestvceks::MAX_ENTRIES {
        return Err(Usage::Bad(format!(
            "{} guest chips; at most {}",
            specs.len(),
            triton_attest::guestvceks::MAX_ENTRIES
        )));
    }
    let mut out: Vec<Want> = Vec::new();
    for spec in specs {
        let want = parse_guest_chip(spec)?;
        if out.contains(&want) {
            return Err(Usage::Bad(format!("--guest-chip {spec} given twice")));
        }
        out.push(want);
    }
    Ok(out)
}

pub fn parse(args: &[String]) -> Result<Command, Usage> {
    let cli: Cli = from_clap("triton-kbs-launch", args)?;
    match cli.cmd {
        CliCmd::Blob {
            vcek,
            ask,
            ark,
            output,
        } => Ok(Command::Blob {
            vcek,
            ask,
            ark,
            output,
        }),
        CliCmd::Certs(common) => Ok(Command::Certs(resolve_common(common)?)),
        CliCmd::Run(r) => {
            if !(r.tcb_interval.is_finite() && r.tcb_interval > 0.0 && r.tcb_interval < 1e7) {
                return Err(Usage::Bad("--tcb-interval must be positive".into()));
            }
            let disk_env = std::env::var_os("TRITON_KBS_DISK").map(PathBuf::from);
            let series_env = std::env::var("TRITON_KBS_SERIES").ok();
            let chips_env = std::env::var(GUEST_CHIPS_ENV).ok();
            Ok(Command::Run(Run {
                common: resolve_common(r.common)?,
                image: r.image,
                role: resolve_role(r.disk, disk_env, r.receive)?,
                series: resolve_series(r.series.as_deref(), series_env)?,
                memory: r.memory,
                host_port: r.host_port,
                handoff_port: r.handoff_port,
                bind: parse_bind(r.bind.as_deref())?,
                cpus: r
                    .cpus
                    .as_deref()
                    .map(crate::cpus::parse)
                    .transpose()
                    .map_err(|e| Usage::Bad(format!("--cpus {e}")))?,
                qemu: r.qemu,
                tcb_interval: Duration::from_secs_f64(r.tcb_interval),
                dry_run: r.dry_run,
                guest_chips: guest_chips(&r.guest_chip, chips_env.as_deref())?,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory as _;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    fn hold(disk: &str) -> Role {
        Role {
            disk: disk.into(),
            receive: false,
        }
    }

    #[test]
    fn run_and_blob_parse_with_defaults() {
        let Command::Run(r) = parse(&args("run --image /i --disk /d --product Milan")).unwrap()
        else {
            panic!()
        };
        assert_eq!(r.image, PathBuf::from("/i"));
        assert_eq!(r.role, hold("/d"));
        assert_eq!((r.memory, r.host_port, r.handoff_port), (4096, 443, 444));
        assert_eq!(r.tcb_interval, Duration::from_secs(300));
        assert_eq!(r.common.product, Some(Product::Milan));
        assert_eq!(r.common.device, PathBuf::from("/dev/sev"));
        assert!(!r.dry_run);

        let Command::Run(r) = parse(&args(
            "run --image=/i --disk /d --bind 127.0.0.1 --host-port 8443 --tcb-interval 0.5 --dry-run",
        ))
        .unwrap() else {
            panic!()
        };
        assert_eq!(r.bind, Some(Ipv4Addr::LOCALHOST));
        assert_eq!(r.host_port, 8443);
        assert_eq!(r.tcb_interval, Duration::from_millis(500));
        assert!(r.dry_run);

        assert_eq!(
            parse(&args("blob --vcek v --ask s --ark r -o out")).unwrap(),
            Command::Blob {
                vcek: "v".into(),
                ask: "s".into(),
                ark: "r".into(),
                output: "out".into()
            }
        );
    }

    #[test]
    fn role_and_series_fall_back_to_environment_and_validate() {
        assert_eq!(
            resolve_role(None, Some("/e".into()), false).unwrap(),
            hold("/e")
        );
        assert_eq!(
            resolve_role(Some("/d".into()), Some("/e".into()), false).unwrap(),
            hold("/d")
        );
        assert!(resolve_role(Some("".into()), Some("/e".into()), false).is_err());
        assert!(resolve_role(None, None, true).is_err());
        assert!(resolve_role(None, Some("".into()), false).is_err());

        assert_eq!(resolve_series(None, None).unwrap(), None);
        assert_eq!(resolve_series(None, Some("".into())).unwrap(), None);
        assert_eq!(
            resolve_series(None, Some("a".into())).unwrap().as_deref(),
            Some("a")
        );
        assert_eq!(
            resolve_series(Some("b"), Some("a".into()))
                .unwrap()
                .as_deref(),
            Some("b")
        );
        for bad in ["A", "a b", "a,file=/etc/passwd", "kbs-a"] {
            assert!(matches!(
                resolve_series(Some(bad), None),
                Err(Usage::Bad(_))
            ));
        }
    }

    #[test]
    fn bad_usage_fails() {
        for bad in [
            "run --image /i --disk /d --certs /x",
            "run --image /i --disk /d --series A",
            "run --image /i --disk /d --series=",
            "run --image /i --disk=",
            "run --image /i --disk /d --bind ::1",
            "run --image /i --disk /d --tcb-interval 0",
            "run --image /i --disk /d --product Rome",
            "frob",
        ] {
            assert!(matches!(parse(&args(bad)), Err(Usage::Bad(_))), "{bad}");
        }
        assert!(matches!(parse(&args("run --help")), Err(Usage::Help(_))));
        assert!(matches!(parse(&[]), Err(Usage::Help(_))));
    }

    fn genoa() -> String {
        format!("Genoa:{}:bl10_tee00_snp30_ucode88", "ab".repeat(64))
    }

    #[test]
    fn guest_chips_parse_repeat_and_reject_invalid() {
        let turin = "Turin:1e550a8ee5cf9f4d:bl02_tee02_snp08_ucode123_fmc01";
        let Command::Run(r) = parse(&args(&format!(
            "run --image /i --disk /d --guest-chip {} --guest-chip={turin}",
            genoa()
        )))
        .unwrap() else {
            panic!()
        };
        assert_eq!(r.guest_chips.len(), 2);
        assert_eq!(r.guest_chips[0].product, Product::Genoa);
        assert_eq!(r.guest_chips[0].hw_id, vec![0xab; 64]);
        assert_eq!(r.guest_chips[1].hw_id.len(), 8);
        assert_eq!(r.guest_chips[1].tcb.fmc, Some(1));

        let env = format!(" {},\n{} ", genoa(), genoa().replace("snp30", "snp31"));
        assert_eq!(guest_chips(&[], Some(&env)).unwrap().len(), 2);
        assert_eq!(guest_chips(&[genoa()], Some("junk")).unwrap().len(), 1);

        let hw = "ab".repeat(64);
        for bad in [
            format!("Genoa:{hw}"),
            format!("Rome:{hw}:bl10_tee00_snp30_ucode88"),
            format!("Genoa:{}:bl10_tee00_snp30_ucode88", "00".repeat(64)),
            format!("Genoa:{}:bl10_tee00_snp30_ucode88", "AB".repeat(64)),
            format!("Genoa:{hw}:bl10_tee00_snp30_ucode88_fmc01"),
            format!("Turin:{}:bl02_tee02_snp08_ucode123", "ab".repeat(8)),
        ] {
            assert!(parse_guest_chip(&bad).is_err(), "{bad}");
        }
        assert!(guest_chips(&[genoa(), genoa()], None).is_err());
        let many: Vec<_> = (0..17)
            .map(|i| genoa().replace("ucode88", &format!("ucode{:02}", i + 10)))
            .collect();
        assert!(matches!(guest_chips(&many, None), Err(Usage::Bad(_))));
        assert!(guest_chips(&many[..16], None).is_ok());
    }

    #[test]
    fn the_usage_names_no_test_option() {
        let mut cmd = Cli::command();
        let top = cmd.render_long_help().to_string();
        let run = cmd
            .find_subcommand_mut("run")
            .unwrap()
            .render_long_help()
            .to_string();
        for text in [top, run] {
            assert!(!text.contains("--certs"));
            assert!(!text.to_lowercase().contains(&["tc", "g"].concat()));
        }
    }
}
