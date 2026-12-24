//! Command-line parsing for the launcher.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use triton_attest::{Product, Tcb};

use crate::cache::Want;
use crate::platform::{parse_product, tcb_prefix};
use crate::qemu::Role;

pub const DEFAULT_CACHE: &str = "/var/cache/triton-kbs-launch";
/// Guest chips when no `--guest-chip` is given, separated by commas or white space.
pub const GUEST_CHIPS_ENV: &str = "TRITON_KBS_GUEST_CHIPS";

pub const USAGE: &str = "\
usage: triton-kbs-launch run --image DIR [--disk FILE] [options]
       triton-kbs-launch certs [--cache DIR] [--device PATH] [--product NAME]
       triton-kbs-launch blob --vcek FILE --ask FILE --ark FILE -o FILE

run options:
  --image DIR          the kbs-image folder; every file must match its SHA256SUMS
  --disk FILE          the raw data disk; default $TRITON_KBS_DISK
  --series LABEL       the series label, such as a; default $TRITON_KBS_SERIES. A blank disk
                       needs it: genesis binds it for good. On a later boot it is only
                       compared with the series of the disk.
  --adopt FILE         finish a handoff: boot the copy of the sender's data disk with the
                       adoption file that `triton kbs handoff` wrote
  --receive            start a handoff receiver. It has no data disk and holds no identity. It
                       powers off after it accepted one.
  --memory MIB         guest memory; default 2048
  --host-port PORT     the host port forwarded to the public listener; default 443
  --bind ADDR          the IPv4 address for --host-port; default all. A receiver has no public
                       listener and ignores both.
  --handoff-port PORT  the port on 127.0.0.1 forwarded to the handoff listener; default 444.
                       No option binds it to another address.
  --qemu PATH          default qemu-system-x86_64
  --tcb-interval SECS  seconds between REPORTED_TCB checks; default 300
  --dry-run            print the QEMU command and exit
  --cache DIR          the certificate cache; default $TRITON_KBS_CACHE or /var/cache/triton-kbs-launch
  --device PATH        default /dev/sev
  --product NAME       Milan, Genoa or Turin; default from CPUID
  --guest-chip P:HWID:TCB
                       a chip that guests attest from, for example
                       Genoa:<128 hex digits>:bl10_tee00_snp30_ucode88; repeat for more chips;
                       default $TRITON_KBS_GUEST_CHIPS. Turin uses 16 hex digits and _fmcNN.

certs prints the path of the verified certificate table for this chip and TCB.
blob writes a certificate table from DER or PEM files.

Exit codes: 0 clean guest power-off, 1 launcher error, 2 usage, 70 guest failure,
75 REPORTED_TCB changed (the new VCEK is cached), 128+N stopped by signal N,
other values are QEMU's exit code.";

/// A usage problem, or a request for help.
#[derive(Debug, PartialEq, Eq)]
pub enum Usage {
    Help,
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

/// Flags by name, after `--name=value` and `-o` are normalised.
pub struct Flags(BTreeMap<&'static str, Option<String>>);

/// Parses `args` against `spec`: each flag name and whether it takes a value.
pub fn flags(args: &[String], spec: &[(&'static str, bool)]) -> Result<Flags, Usage> {
    let mut out = BTreeMap::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if arg == "-h" || arg == "--help" {
            return Err(Usage::Help);
        }
        let arg = if arg == "-o" {
            "--output"
        } else {
            arg.as_str()
        };
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_owned())),
            _ => (arg, None),
        };
        let Some(&(key, takes)) = name
            .strip_prefix("--")
            .and_then(|n| spec.iter().find(|(k, _)| *k == n))
        else {
            return Err(Usage::Bad(format!("unrecognized argument: {arg}")));
        };
        let value = match (takes, inline) {
            (true, Some(v)) => Some(v),
            (true, None) => Some(
                it.next()
                    .cloned()
                    .ok_or_else(|| Usage::Bad(format!("--{key} needs a value")))?,
            ),
            (false, None) => None,
            (false, Some(_)) => return Err(Usage::Bad(format!("--{key} takes no value"))),
        };
        if out.insert(key, value).is_some() {
            return Err(Usage::Bad(format!("--{key} given twice")));
        }
    }
    Ok(Flags(out))
}

impl Flags {
    pub fn has(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.as_deref())
    }

    pub fn required(&self, key: &str) -> Result<String, Usage> {
        self.get(key)
            .map(str::to_owned)
            .ok_or_else(|| Usage::Bad(format!("--{key} is required")))
    }

    pub fn number<T: std::str::FromStr>(&self, key: &str, default: T) -> Result<T, Usage> {
        match self.get(key) {
            None => Ok(default),
            Some(v) => v
                .parse()
                .map_err(|_| Usage::Bad(format!("--{key} {v}: not a valid number"))),
        }
    }

    pub fn bind(&self) -> Result<Option<Ipv4Addr>, Usage> {
        match self.get("bind") {
            None | Some("") => Ok(None),
            Some(v) => v
                .parse()
                .map(Some)
                .map_err(|_| Usage::Bad(format!("--bind {v}: not an IPv4 address"))),
        }
    }
}

const COMMON: [(&str, bool); 3] = [("cache", true), ("device", true), ("product", true)];
const RUN: [(&str, bool); 12] = [
    ("image", true),
    ("disk", true),
    ("adopt", true),
    ("receive", false),
    ("series", true),
    ("memory", true),
    ("host-port", true),
    ("handoff-port", true),
    ("bind", true),
    ("qemu", true),
    ("tcb-interval", true),
    ("dry-run", false),
];

fn common(f: &Flags) -> Result<Common, Usage> {
    let product = f
        .get("product")
        .map(|p| parse_product(p).map_err(|e| Usage::Bad(e.0)))
        .transpose()?;
    Ok(Common {
        cache: f
            .get("cache")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("TRITON_KBS_CACHE").map(PathBuf::from))
            .unwrap_or_else(|| DEFAULT_CACHE.into()),
        device: f.get("device").unwrap_or("/dev/sev").into(),
        product,
    })
}

/// The role of the VM: `--receive`, else the data disk with an optional `--adopt`. The disk is
/// `--disk`, else `$TRITON_KBS_DISK`. A receiver ignores the environment and refuses the flags.
pub fn role(f: &Flags) -> Result<Role, Usage> {
    role_from(f, std::env::var_os("TRITON_KBS_DISK").map(PathBuf::from))
}

fn role_from(f: &Flags, env: Option<PathBuf>) -> Result<Role, Usage> {
    if f.has("receive") {
        if let Some(flag) = ["disk", "adopt"].into_iter().find(|n| f.has(n)) {
            return Err(Usage::Bad(format!(
                "--receive takes no --{flag}: a receiver has no data disk"
            )));
        }
        return Ok(Role::Receive);
    }
    let disk = f
        .get("disk")
        .map(PathBuf::from)
        .or(env)
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| Usage::Bad("no data disk: pass --disk or set TRITON_KBS_DISK".into()))?;
    let adopt = f.get("adopt").map(PathBuf::from);
    if adopt.as_ref().is_some_and(|p| p.as_os_str().is_empty()) {
        return Err(Usage::Bad("--adopt needs a file".into()));
    }
    Ok(Role::Hold { disk, adopt })
}

/// The series label: `--series`, else `$TRITON_KBS_SERIES`. A malformed label is a usage error.
pub fn series(f: &Flags) -> Result<Option<String>, Usage> {
    series_from(f.get("series"), std::env::var("TRITON_KBS_SERIES").ok())
}

fn series_from(flag: Option<&str>, env: Option<String>) -> Result<Option<String>, Usage> {
    let Some(label) = flag.map(str::to_owned).or(env.filter(|l| !l.is_empty())) else {
        return Ok(None);
    };
    triton_attest::series::check_label(&label).map_err(|e| Usage::Bad(format!("--series: {e}")))?;
    Ok(Some(label))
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

/// Splits the values of the repeatable flag `--name` from the other arguments.
pub fn take_repeated(args: &[String], name: &str) -> Result<(Vec<String>, Vec<String>), Usage> {
    let flag = format!("--{name}");
    let (mut values, mut rest) = (Vec::new(), Vec::new());
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if *arg == flag {
            values.push(
                it.next()
                    .cloned()
                    .ok_or_else(|| Usage::Bad(format!("{flag} needs a value")))?,
            );
        } else if let Some(v) = arg.strip_prefix(&flag).and_then(|r| r.strip_prefix('=')) {
            values.push(v.to_owned());
        } else {
            rest.push(arg.clone());
        }
    }
    Ok((values, rest))
}

pub fn parse(args: &[String]) -> Result<Command, Usage> {
    let (cmd, rest) = args.split_first().ok_or(Usage::Help)?;
    match cmd.as_str() {
        "-h" | "--help" => Err(Usage::Help),
        "blob" => {
            let f = flags(
                rest,
                &[
                    ("vcek", true),
                    ("ask", true),
                    ("ark", true),
                    ("output", true),
                ],
            )?;
            Ok(Command::Blob {
                vcek: f.required("vcek")?.into(),
                ask: f.required("ask")?.into(),
                ark: f.required("ark")?.into(),
                output: f.required("output")?.into(),
            })
        }
        "certs" => Ok(Command::Certs(common(&flags(rest, &COMMON)?)?)),
        "run" => {
            let spec: Vec<_> = RUN.iter().chain(COMMON.iter()).copied().collect();
            let (chips, rest) = take_repeated(rest, "guest-chip")?;
            let f = flags(&rest, &spec)?;
            let env = std::env::var(GUEST_CHIPS_ENV).ok();
            let secs: f64 = f.number("tcb-interval", 300.0)?;
            if !(secs.is_finite() && secs > 0.0 && secs < 1e7) {
                return Err(Usage::Bad("--tcb-interval must be positive".into()));
            }
            Ok(Command::Run(Run {
                common: common(&f)?,
                image: f.required("image")?.into(),
                role: role(&f)?,
                series: series(&f)?,
                memory: f.number("memory", 2048)?,
                host_port: f.number("host-port", 443)?,
                handoff_port: f.number("handoff-port", 444)?,
                bind: f.bind()?,
                qemu: f.get("qemu").unwrap_or("qemu-system-x86_64").into(),
                tcb_interval: Duration::from_secs_f64(secs),
                dry_run: f.has("dry-run"),
                guest_chips: guest_chips(&chips, env.as_deref())?,
            }))
        }
        other => Err(Usage::Bad(format!("unknown command {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn run_parses_with_defaults() {
        let Command::Run(r) = parse(&args("run --image /i --disk /d --product Milan")).unwrap()
        else {
            panic!()
        };
        assert_eq!(r.image, PathBuf::from("/i"));
        assert_eq!(r.role, hold("/d", None));
        assert_eq!((r.memory, r.host_port, r.bind), (2048, 443, None));
        assert_eq!(r.handoff_port, 444);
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
    }

    fn hold(disk: &str, adopt: Option<&str>) -> Role {
        Role::Hold {
            disk: disk.into(),
            adopt: adopt.map(PathBuf::from),
        }
    }

    #[test]
    fn the_role_comes_from_the_flags_then_the_environment() {
        let role = |s: &str, env: Option<&str>| {
            let spec = [("disk", true), ("adopt", true), ("receive", false)];
            role_from(&flags(&args(s), &spec).unwrap(), env.map(PathBuf::from))
        };
        assert_eq!(role("", Some("/e")).unwrap(), hold("/e", None));
        assert_eq!(role("--disk /d", Some("/e")).unwrap(), hold("/d", None));
        assert_eq!(
            role("--adopt /a", Some("/e")).unwrap(),
            hold("/e", Some("/a"))
        );
        // A receiver on a host whose environment names the disk of a holder leaves it alone.
        assert_eq!(role("--receive", Some("/e")).unwrap(), Role::Receive);
        for bad in ["", "--adopt /a", "--receive --disk /d"] {
            assert!(role(bad, None).is_err(), "{bad}");
        }
        assert!(role("", Some("")).is_err());
    }

    #[test]
    fn the_series_label_comes_from_the_flag_then_the_environment() {
        let Command::Run(r) = parse(&args("run --image /i --disk /d --series b2")).unwrap() else {
            panic!()
        };
        assert_eq!(r.series.as_deref(), Some("b2"));
        let env = |v: &str| Some(v.to_owned());
        assert_eq!(series_from(None, None).unwrap(), None);
        assert_eq!(series_from(None, env("")).unwrap(), None);
        assert_eq!(series_from(None, env("a")).unwrap().as_deref(), Some("a"));
        let both = series_from(Some("b"), env("a")).unwrap();
        assert_eq!(both.as_deref(), Some("b"));
        for bad in ["A", "a b", "a,file=/etc/passwd", "kbs-a"] {
            assert!(
                matches!(series_from(None, env(bad)), Err(Usage::Bad(_))),
                "{bad}"
            );
            assert!(
                matches!(series_from(Some(bad), None), Err(Usage::Bad(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn bad_usage_fails() {
        for bad in [
            "run --image /i --disk /d --certs /x",
            "run --image /i --disk /d --series A",
            "run --image /i --disk /d --series a-b",
            "run --image /i --disk /d --series a,string=b",
            "run --image /i --disk /d --series a23456789",
            "run --image /i --disk /d --series",
            "run --image /i --disk /d --series=",
            "run --disk /d",
            "run --image /i --disk=",
            "run --image /i --receive --disk /d",
            "run --image /i --receive --adopt /a",
            "run --image /i --receive=yes",
            "run --image /i --disk /d --adopt=",
            "run --image /i --disk /d --image /j",
            "run --image /i --disk /d --memory lots",
            "run --image /i --disk /d --bind ::1",
            "run --image /i --disk /d --tcb-interval 0",
            "run --image /i --disk /d --product Rome",
            "run --image",
            "frob",
            "blob --vcek a --ask b",
        ] {
            assert!(matches!(parse(&args(bad)), Err(Usage::Bad(_))), "{bad}");
        }
        assert_eq!(parse(&args("run --help")), Err(Usage::Help));
        assert_eq!(parse(&[]), Err(Usage::Help));
    }

    fn genoa() -> String {
        format!("Genoa:{}:bl10_tee00_snp30_ucode88", "ab".repeat(64))
    }

    #[test]
    fn guest_chips_parse_and_repeat() {
        let turin = format!(
            "Turin:{}:bl02_tee02_snp08_ucode123_fmc01",
            "1e550a8ee5cf9f4d"
        );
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
        assert_eq!(
            r.guest_chips[0].tcb,
            Tcb {
                bootloader: 10,
                tee: 0,
                snp: 30,
                microcode: 88,
                fmc: None
            }
        );
        assert_eq!(r.guest_chips[1].hw_id.len(), 8);
        assert_eq!(r.guest_chips[1].tcb.fmc, Some(1));
        assert_eq!(r.guest_chips[1].tcb.microcode, 123);
    }

    #[test]
    fn guest_chips_come_from_the_environment_unless_flags_give_them() {
        let env = format!(" {},\n{} ", genoa(), genoa().replace("snp30", "snp31"));
        assert_eq!(guest_chips(&[], Some(&env)).unwrap().len(), 2);
        assert!(guest_chips(&[], Some(" , ")).unwrap().is_empty());
        assert!(guest_chips(&[], None).unwrap().is_empty());
        let flags = vec![genoa()];
        assert_eq!(guest_chips(&flags, Some("junk")).unwrap().len(), 1);
    }

    #[test]
    fn bad_guest_chips_fail() {
        let hw = "ab".repeat(64);
        for bad in [
            format!("Genoa:{hw}"),
            format!("Genoa:{hw}:bl10_tee00_snp30_ucode88:x"),
            format!("Rome:{hw}:bl10_tee00_snp30_ucode88"),
            format!("Genoa:{}:bl10_tee00_snp30_ucode88", "ab".repeat(8)),
            format!("Genoa:{}:bl10_tee00_snp30_ucode88", "00".repeat(64)),
            format!("Genoa:{}:bl10_tee00_snp30_ucode88", "AB".repeat(64)),
            format!("Genoa:{hw}:bl10_tee00_snp30_ucode88_fmc01"),
            format!("Genoa:{hw}:bl10_tee00_snp30"),
            format!("Genoa:{hw}:bl1_tee00_snp30_ucode88"),
            format!("Genoa:{hw}:bl10_tee00_snp300_ucode88"),
            format!("Genoa:{hw}:tee00_bl10_snp30_ucode88"),
            format!("Turin:{}:bl02_tee02_snp08_ucode123", "ab".repeat(8)),
            format!("Turin:{hw}:bl02_tee02_snp08_ucode123_fmc01"),
        ] {
            assert!(parse_guest_chip(&bad).is_err(), "{bad}");
        }
        let twice = vec![genoa(), genoa()];
        assert!(guest_chips(&twice, None).is_err());
        let many: Vec<_> = (0..17)
            .map(|i| genoa().replace("ucode88", &format!("ucode{:02}", i + 10)))
            .collect();
        assert!(matches!(guest_chips(&many, None), Err(Usage::Bad(_))));
        assert!(guest_chips(&many[..16], None).is_ok());
        assert!(matches!(
            parse(&args("run --image /i --disk /d --guest-chip")),
            Err(Usage::Bad(_))
        ));
    }

    #[test]
    fn blob_takes_dash_o() {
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
    fn the_usage_names_no_test_option() {
        assert!(!USAGE.contains("--certs"));
        assert!(!USAGE.to_lowercase().contains(&["tc", "g"].concat()));
    }
}
