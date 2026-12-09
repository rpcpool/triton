//! Command-line parsing for the launcher.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use triton_attest::Product;

use crate::platform::parse_product;

pub const DEFAULT_CACHE: &str = "/var/cache/triton-kbs-launch";

pub const USAGE: &str = "\
usage: triton-kbs-launch run --image DIR [--disk FILE] [options]
       triton-kbs-launch certs [--cache DIR] [--device PATH] [--product NAME]
       triton-kbs-launch blob --vcek FILE --ask FILE --ark FILE -o FILE

run options:
  --image DIR          the kbs-image folder; every file must match its SHA256SUMS
  --disk FILE          the raw data disk; default $TRITON_KBS_DISK
  --memory MIB         guest memory; default 2048
  --host-port PORT     the host port forwarded to the guest listener; default 443
  --bind ADDR          the IPv4 address for the forwarded port; default all
  --qemu PATH          default qemu-system-x86_64
  --tcb-interval SECS  seconds between REPORTED_TCB checks; default 300
  --dry-run            print the QEMU command and exit
  --cache DIR          the certificate cache; default $TRITON_KBS_CACHE or /var/cache/triton-kbs-launch
  --device PATH        default /dev/sev
  --product NAME       Milan, Genoa or Turin; default from CPUID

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
    pub disk: Option<PathBuf>,
    pub memory: u32,
    pub host_port: u16,
    pub bind: Option<Ipv4Addr>,
    pub qemu: String,
    pub tcb_interval: Duration,
    pub dry_run: bool,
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
const RUN: [(&str, bool); 8] = [
    ("image", true),
    ("disk", true),
    ("memory", true),
    ("host-port", true),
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

/// The data disk: `--disk`, else `$TRITON_KBS_DISK`.
pub fn disk(f: &Flags) -> Option<PathBuf> {
    f.get("disk")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("TRITON_KBS_DISK").map(PathBuf::from))
        .filter(|p| !p.as_os_str().is_empty())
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
            let f = flags(rest, &spec)?;
            let secs: f64 = f.number("tcb-interval", 300.0)?;
            if !(secs.is_finite() && secs > 0.0 && secs < 1e7) {
                return Err(Usage::Bad("--tcb-interval must be positive".into()));
            }
            Ok(Command::Run(Run {
                common: common(&f)?,
                image: f.required("image")?.into(),
                disk: disk(&f),
                memory: f.number("memory", 2048)?,
                host_port: f.number("host-port", 443)?,
                bind: f.bind()?,
                qemu: f.get("qemu").unwrap_or("qemu-system-x86_64").into(),
                tcb_interval: Duration::from_secs_f64(secs),
                dry_run: f.has("dry-run"),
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
        assert_eq!(r.disk, Some("/d".into()));
        assert_eq!((r.memory, r.host_port, r.bind), (2048, 443, None));
        assert_eq!(r.tcb_interval, Duration::from_secs(300));
        assert_eq!(r.common.product, Some(Product::Milan));
        assert_eq!(r.common.device, PathBuf::from("/dev/sev"));
        assert!(!r.dry_run);
        let Command::Run(r) = parse(&args(
            "run --image=/i --bind 127.0.0.1 --host-port 8443 --tcb-interval 0.5 --dry-run",
        ))
        .unwrap() else {
            panic!()
        };
        assert_eq!(r.bind, Some(Ipv4Addr::LOCALHOST));
        assert_eq!(r.host_port, 8443);
        assert_eq!(r.tcb_interval, Duration::from_millis(500));
        assert!(r.dry_run);
    }

    #[test]
    fn bad_usage_fails() {
        for bad in [
            "run --image /i --certs /x",
            "run --disk /d",
            "run --image /i --image /j",
            "run --image /i --memory lots",
            "run --image /i --bind ::1",
            "run --image /i --tcb-interval 0",
            "run --image /i --product Rome",
            "run --image",
            "frob",
            "blob --vcek a --ask b",
        ] {
            assert!(matches!(parse(&args(bad)), Err(Usage::Bad(_))), "{bad}");
        }
        assert_eq!(parse(&args("run --help")), Err(Usage::Help));
        assert_eq!(parse(&[]), Err(Usage::Help));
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
